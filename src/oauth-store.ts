// アプリ向けのトークンの台帳の形と、台帳の決まりの見本（試験用・開発用のメモリ上の実装）。規格書 第18章。
// 本物の台帳（データベース・account ハブ）は、同じ決まりで作り、同じ試験（test/oauth-store.test.ts）を通す。
// 台帳が保存するのは、認可コード・リフレッシュトークンの SHA-256（小文字の 16 進）だけ。値そのものは受け取らない。

/** 台帳に届かない・設定が足りない（通さずに止める側。失効にはしない） */
export type StoreDown = { code: "unreachable" } | { code: "not_configured" };

export interface CodeIssueInput {
  person: string;
  client: string;
  redirect: string;
  /** code_challenge（S256 の 43 字） */
  challenge: string;
  codeSha: string;
  /** コードの有効（秒） */
  ttl: number;
  /** 招待の受け取り用のスコープ（`invite_accept`）のログインで、Google が確かめたメールの SHA-256（email_sha256 クレーム。規格書 第18章）。コードと一緒にだけ持ち、交換で返したら持たない */
  emailSha256?: string;
}

export interface CodeRedeemInput {
  codeSha: string;
  client: string;
  /** アプリ ID（アプリの登録の `app`） */
  app: string;
  redirect: string;
  /** code_verifier から作った S256 の値。台帳は、コードに結びつけた challenge と比べる */
  challenge: string;
  /** 新しいリフレッシュトークンの SHA-256 */
  refreshSha: string;
  /** リフレッシュの有効（秒） */
  ttl: number;
}

export interface RefreshInput {
  /** いま使われたリフレッシュトークンの SHA-256 */
  refreshSha: string;
  client: string;
  /** 入れ替える新しいリフレッシュトークンの SHA-256 */
  newSha: string;
  ttl: number;
}

export type RevokeInput = { client: string; refreshSha: string } | { client: string; grant: string };

/**
 * 交換・更新の結果。
 * invalid＝知らない・期限切れ・食い違い。reuse＝使い終えたものの再利用（接続は失効済み）。
 * no_person＝いない人・止まっている人。
 */
export type TokenGrantResult =
  | { code: "ok"; person: string; grant: string; app?: string; /** 認可コードの交換の時だけ。コードと一緒に預かった email_sha256 */ emailSha256?: string }
  | { code: "invalid" | "reuse" | "no_person" | "bad_input" }
  | StoreDown;

export interface AppTokenStore {
  /** 認可コードを預かる。人がいなければ no_person */
  issueCode(i: CodeIssueInput): Promise<{ code: "ok" | "no_person" | "bad_input" } | StoreDown>;
  /** コードを一度だけ交換し、接続を作って最初のリフレッシュを預かる */
  redeemCode(i: CodeRedeemInput): Promise<TokenGrantResult>;
  /** リフレッシュを入れ替える。使い終えたものが来たら、接続のリフレッシュをすべて失効（reuse） */
  refresh(i: RefreshInput): Promise<TokenGrantResult>;
  /** 接続を失効する（リフレッシュの系列ごと）。知らないものにも ok */
  revoke(i: RevokeInput): Promise<{ code: "ok" | "bad_input" } | StoreDown>;
}

const SHA_RE = /^[0-9a-f]{64}$/;

interface CodeRow {
  person: string;
  client: string;
  redirect: string;
  challenge: string;
  expires: number;
  used: boolean;
  grant?: string;
  emailSha256?: string;
}
interface RefreshRow {
  grant: string;
  expires: number;
  used: boolean;
}
interface GrantRow {
  person: string;
  client: string;
  app: string;
  revoked: boolean;
}

export interface MemoryAppTokenStore extends AppTokenStore {
  /** 人を登録する（既定は有効） */
  addPerson(person: string): void;
  /** 人を止める（以後の発行・更新は no_person） */
  stopPerson(person: string): void;
  /** 接続がまだ有効か（試験用） */
  grantActive(grant: string): boolean;
}

/** メモリ上の台帳。決まりの見本であり、本番には使わない（再起動で消える）。`now` はミリ秒の時計 */
export function createMemoryAppTokenStore(opts: { now?: () => number } = {}): MemoryAppTokenStore {
  const now = opts.now ?? Date.now;
  const people = new Map<string, boolean>();
  const codes = new Map<string, CodeRow>();
  const refreshes = new Map<string, RefreshRow>();
  const grants = new Map<string, GrantRow>();
  const sec = () => Math.floor(now() / 1000);

  const revokeGrant = (g: string): void => {
    const row = grants.get(g);
    if (row) row.revoked = true;
  };
  const active = (person: string): boolean => people.get(person) === true;

  return {
    addPerson: (p) => void people.set(p, true),
    stopPerson: (p) => void people.set(p, false),
    grantActive: (g) => grants.get(g)?.revoked === false,

    async issueCode(i) {
      if (!SHA_RE.test(i.codeSha) || !i.person || !i.client || !i.redirect || !i.challenge || !(i.ttl > 0)) return { code: "bad_input" };
      if (!active(i.person)) return { code: "no_person" };
      if (codes.has(i.codeSha)) return { code: "bad_input" };
      if (i.emailSha256 !== undefined && !SHA_RE.test(i.emailSha256)) return { code: "bad_input" };
      codes.set(i.codeSha, { person: i.person, client: i.client, redirect: i.redirect, challenge: i.challenge, expires: sec() + i.ttl, used: false, emailSha256: i.emailSha256 });
      return { code: "ok" };
    },

    async redeemCode(i) {
      if (!SHA_RE.test(i.codeSha) || !SHA_RE.test(i.refreshSha) || !i.client || !i.app || !i.redirect || !i.challenge || !(i.ttl > 0)) return { code: "bad_input" };
      const row = codes.get(i.codeSha);
      if (!row) return { code: "invalid" };
      if (row.used) {
        // 使い終えたコードの再利用：そのコードで作った接続を失効する
        if (row.grant) revokeGrant(row.grant);
        return { code: "reuse" };
      }
      // 交換を試した時点で使い終わり（値が違っても元に戻さない）
      row.used = true;
      if (row.expires <= sec() || row.client !== i.client || row.redirect !== i.redirect || row.challenge !== i.challenge) return { code: "invalid" };
      if (!active(row.person)) return { code: "no_person" };
      if (refreshes.has(i.refreshSha)) return { code: "bad_input" };
      const grant = crypto.randomUUID();
      grants.set(grant, { person: row.person, client: row.client, app: i.app, revoked: false });
      refreshes.set(i.refreshSha, { grant, expires: sec() + i.ttl, used: false });
      row.grant = grant;
      // email_sha256 は交換で 1 回だけ返し、持ち続けない
      const emailSha256 = row.emailSha256;
      row.emailSha256 = undefined;
      return emailSha256 ? { code: "ok", person: row.person, grant, emailSha256 } : { code: "ok", person: row.person, grant };
    },

    async refresh(i) {
      if (!SHA_RE.test(i.refreshSha) || !SHA_RE.test(i.newSha) || !i.client || !(i.ttl > 0) || i.refreshSha === i.newSha) return { code: "bad_input" };
      const row = refreshes.get(i.refreshSha);
      if (!row) return { code: "invalid" };
      const g = grants.get(row.grant);
      if (!g || g.client !== i.client) return { code: "invalid" };
      if (row.used) {
        // 使い終えたリフレッシュの再利用：同じ接続のリフレッシュをすべて失効する
        revokeGrant(row.grant);
        return { code: "reuse" };
      }
      if (g.revoked || row.expires <= sec()) return { code: "invalid" };
      if (!active(g.person)) return { code: "no_person" };
      if (refreshes.has(i.newSha)) return { code: "bad_input" };
      row.used = true;
      refreshes.set(i.newSha, { grant: row.grant, expires: sec() + i.ttl, used: false });
      return { code: "ok", person: g.person, grant: row.grant, app: g.app };
    },

    async revoke(i) {
      if ("refreshSha" in i) {
        if (!SHA_RE.test(i.refreshSha)) return { code: "bad_input" };
        const row = refreshes.get(i.refreshSha);
        const g = row ? grants.get(row.grant) : undefined;
        if (row && g && g.client === i.client) revokeGrant(row.grant);
        return { code: "ok" };
      }
      if (!i.grant) return { code: "bad_input" };
      const g = grants.get(i.grant);
      if (g && g.client === i.client) revokeGrant(i.grant);
      return { code: "ok" };
    },
  };
}
