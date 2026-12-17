// アプリ側のクライアント（Web・Node.js 用）。規格書 第18章「アプリ側のクライアント」。
// OAuth 2.0 の認可コード＋PKCE（S256）。公開クライアント（client_secret なし）。システムのブラウザで認可の画面を開く（開く処理は呼び出し側）。
// リフレッシュは同時に 1 本だけ・新しい値を先に保存してから使う・invalid_grant なら保存を消してログインからやり直す。
// Swift は HubOAuthClient、Kotlin は OAuthClient が同じ動きをする。標準の Web Crypto だけを使う（外部部品なし）。
// トークン・verifier・state の値は、ログにも例外の文にも入れない。

import { toBase64Url } from "./crypto.ts";
import { pkceChallenge } from "./oauth.ts";

/** 保存するトークン。有効期限（expiresAt）はミリ秒 */
export interface StoredTokens {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
}

/** トークンの置き場所（iPhone は Keychain、Android は Keystore で包んだ保存、Web は HttpOnly の Cookie かメモリ）。set が終わるまで、新しい値は使わない */
export interface TokenStorage {
  get(): Promise<StoredTokens | null>;
  set(tokens: StoredTokens): Promise<void>;
  clear(): Promise<void>;
}

/** メモリだけの置き場所（試験・Node.js の短い作業用。再起動で消える） */
export function createMemoryTokenStorage(): TokenStorage {
  let v: StoredTokens | null = null;
  return {
    get: async () => (v ? { ...v } : null),
    set: async (t) => void (v = { ...t }),
    clear: async () => void (v = null),
  };
}

/** 保存したトークンが使えない（取り直しが invalid_grant・保存が無い）。ログインからやり直す */
export class ReauthRequired extends Error {
  constructor() {
    super("ログインからやり直してください");
    this.name = "ReauthRequired";
  }
}

/** 認可の応答が正しくない（state・iss の不一致、エラーの付いた戻り、など）。原因の名前だけを持つ */
export class AuthorizationError extends Error {
  readonly reason: string;
  constructor(reason: string) {
    super(`認可に失敗しました（${reason}）`);
    this.name = "AuthorizationError";
    this.reason = reason;
  }
}

/** 台帳・出す側に届かない・一時的な失敗。保存したトークンは消さない。再試行してよい */
export class TemporaryFailure extends Error {
  constructor() {
    super("出す側に届きませんでした。あとでやり直してください");
    this.name = "TemporaryFailure";
  }
}

export interface AppTokenClientOptions {
  /** 出す側のアドレス（`https://` ＋ ホスト。手元の開発の localhost だけ http 可）。`iss` と一致を確かめる */
  issuer: string;
  clientId: string;
  /** 戻り先（出す側に登録したものと完全に同じ） */
  redirectUri: string;
  storage: TokenStorage;
  fetch?: typeof fetch;
  /** ミリ秒の時計 */
  now?: () => number;
  /** 期限の何ミリ秒前から取り直すか（既定 60 秒） */
  skewMs?: number;
}

/** 認可の開始。`url` をシステムのブラウザで開き、戻り先の URL を finishAuthorization に渡す。`verifier`・`state` は戻るまで持つ（保存してよい置き場所に） */
export interface PendingAuthorization {
  url: string;
  state: string;
  verifier: string;
}

export interface AppTokenClient {
  /** scope は規格書 第18章の APP_SCOPES だけ（招待の受け取り用のスコープは invite_accept） */
  startAuthorization(opts?: { forceLogin?: boolean; scope?: string }): Promise<PendingAuthorization>;
  /** 戻り先で受けた URL を渡す。state・iss を確かめてからコードを交換し、トークンを保存する */
  finishAuthorization(pending: PendingAuthorization, callbackUrl: string): Promise<void>;
  /** 使えるアクセストークンを返す（期限が近ければ取り直す）。無ければ ReauthRequired */
  accessToken(): Promise<string>;
  /** 失効を呼んでから、保存したトークンを消す。呼べなくても、手元のトークンは必ず消す */
  signOut(): Promise<void>;
}

function checkIssuer(issuer: string): string {
  let u: URL;
  try {
    u = new URL(issuer);
  } catch {
    throw new Error("issuer の形が正しくありません");
  }
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (!(u.protocol === "https:" || (u.protocol === "http:" && local)) || u.pathname !== "/" || u.search || u.hash || u.username) {
    throw new Error("issuer は https のアドレスにしてください（手元の開発の localhost だけ http 可）");
  }
  return u.origin;
}

export function createAppTokenClient(opts: AppTokenClientOptions): AppTokenClient {
  const issuer = checkIssuer(opts.issuer);
  const doFetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
  const now = opts.now ?? Date.now;
  const skew = opts.skewMs ?? 60_000;
  const { storage, clientId, redirectUri } = opts;
  const random = (n: number) => toBase64Url(crypto.getRandomValues(new Uint8Array(n)));

  async function post(path: string, form: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
    let res: Response;
    try {
      res = await doFetch(`${issuer}${path}`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
        body: new URLSearchParams(form).toString(),
        // 転送は追わない（規格書 第18章「アプリ側のクライアント」8）。redirect: "error" は Cloudflare Workers（workerd）が送る前に例外にするため、
        // "manual" で受けて、転送の応答（ブラウザでは opaqueredirect）は届かなかった扱いにする
        redirect: "manual",
      });
    } catch {
      throw new TemporaryFailure();
    }
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) throw new TemporaryFailure();
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    return { status: res.status, body: body && typeof body === "object" ? body : {} };
  }

  /** 応答の形を確かめてから、保存する。新しいリフレッシュトークンは、保存が終わってから使う */
  async function saveFrom(body: Record<string, unknown>): Promise<StoredTokens> {
    const at = body.access_token, rt = body.refresh_token, exp = body.expires_in;
    if (typeof at !== "string" || typeof rt !== "string" || typeof exp !== "number" || !(exp > 0) || body.token_type !== "Bearer") throw new TemporaryFailure();
    const tokens: StoredTokens = { accessToken: at, refreshToken: rt, expiresAt: now() + exp * 1000 };
    await storage.set(tokens);
    return tokens;
  }

  function fail(status: number, body: Record<string, unknown>): never {
    if (status === 400 && body.error === "invalid_grant") throw new AuthorizationError("invalid_grant");
    if (status === 400 && typeof body.error === "string") throw new AuthorizationError(body.error);
    throw new TemporaryFailure();
  }

  // リフレッシュは同時に 1 本だけ（並べて送ると、自分の再利用を検知して接続が失効する）
  let inflight: Promise<StoredTokens> | null = null;
  function refreshOnce(refreshToken: string): Promise<StoredTokens> {
    inflight ??= (async () => {
      try {
        const r = await post("/app/token", { grant_type: "refresh_token", client_id: clientId, refresh_token: refreshToken });
        if (r.status === 200) return await saveFrom(r.body);
        if (r.status === 400 && r.body.error === "invalid_grant") {
          await storage.clear();
          throw new ReauthRequired();
        }
        throw new TemporaryFailure();
      } finally {
        inflight = null;
      }
    })();
    return inflight;
  }

  return {
    async startAuthorization(o = {}) {
      const verifier = random(32);
      const state = random(16);
      const u = new URL(`${issuer}/app/authorize`);
      u.searchParams.set("response_type", "code");
      u.searchParams.set("client_id", clientId);
      u.searchParams.set("redirect_uri", redirectUri);
      u.searchParams.set("code_challenge", await pkceChallenge(verifier));
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("state", state);
      if (o.forceLogin) u.searchParams.set("prompt", "login");
      if (o.scope) u.searchParams.set("scope", o.scope);
      return { url: u.toString(), state, verifier };
    },

    async finishAuthorization(pending, callbackUrl) {
      let q: URLSearchParams;
      try {
        q = new URL(callbackUrl).searchParams;
      } catch {
        throw new AuthorizationError("invalid_callback");
      }
      // 取り違えの攻撃を防ぐ：state と iss の両方が合うときだけ進む
      if (q.get("state") !== pending.state) throw new AuthorizationError("state_mismatch");
      if (q.get("iss") !== issuer) throw new AuthorizationError("iss_mismatch");
      const error = q.get("error");
      if (error) throw new AuthorizationError(error.length <= 40 && /^[a-z_]+$/.test(error) ? error : "error");
      const code = q.get("code");
      if (!code) throw new AuthorizationError("no_code");
      const r = await post("/app/token", { grant_type: "authorization_code", client_id: clientId, code, redirect_uri: redirectUri, code_verifier: pending.verifier });
      if (r.status !== 200) fail(r.status, r.body);
      await saveFrom(r.body);
    },

    async accessToken() {
      const cur = await storage.get();
      if (!cur) throw new ReauthRequired();
      if (cur.expiresAt - skew > now()) return cur.accessToken;
      return (await refreshOnce(cur.refreshToken)).accessToken;
    },

    async signOut() {
      const cur = await storage.get();
      try {
        if (cur) await post("/app/revoke", { client_id: clientId, token: cur.refreshToken });
      } catch {
        // 呼べなくても、手元のトークンは必ず消す
      } finally {
        await storage.clear();
      }
    },
  };
}
