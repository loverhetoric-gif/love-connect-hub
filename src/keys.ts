// キーの置き場所と参照。規格書 第20章。
// エンベロープ・定義書・記録に書くのは参照（置き場所の名前）だけ。値は使う瞬間にサーバーだけが取り出す。
//  - env:名前 … サーバーのシークレット（Cloudflare の Secrets など）。署名用・暗号化用のキーはここだけに置く
//  - ut:カテゴリ … UnderTalk の代理実行。サーバーも値を見ない（UnderTalk が送る直前に付ける）

import { fromBase64Url, importSealKey, importSigningKey, sha256Hex } from "./crypto.ts";

export type KeyStore = "env" | "ut";

export interface KeyRef {
  store: KeyStore;
  name: string;
}

const ENV_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const UT_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;

/** キーの参照を読む。形が違えば例外（動かす前に止める） */
export function parseKeyRef(ref: string): KeyRef {
  const i = ref.indexOf(":");
  const store = i > 0 ? ref.slice(0, i) : "";
  const name = i > 0 ? ref.slice(i + 1) : "";
  if (store === "env" && ENV_RE.test(name)) return { store, name };
  if (store === "ut" && UT_RE.test(name)) return { store, name };
  throw new Error(`キーの参照の形が正しくありません（env:大文字の名前 か ut:カテゴリ）：${ref.slice(0, 80)}`);
}

/** サーバーのシークレットを名前で読む（Cloudflare Workers なら env[名前]）。値を記録に出さない */
export type SecretReader = (name: string) => string | undefined;

export interface CompanyKeysOptions {
  /** シークレットの読み方 */
  read: SecretReader;
  /**
   * 会社ごとの署名用のキーの参照（env: だけ）。先頭が今のキーで、署名に使う。
   * 2 つ目以降はローテーションの途中のキーで、確かめるときだけ使う。
   */
  signing: Readonly<Record<string, readonly string[]>>;
  /** 会社ごとの暗号化用のキーの参照（env: だけ）。先頭で暗号化し、開くときは全部を試す */
  seal?: Readonly<Record<string, readonly string[]>>;
}

export interface CompanyKeys {
  /** 署名に使う今のキー（無ければ undefined） */
  signingKey(co: string): Promise<CryptoKey | undefined>;
  /** 確かめるときに使うキー（今のキー＋ローテーションの途中のキー） */
  verifyKeys(co: string): Promise<CryptoKey[]>;
  /** 暗号化に使う今のキー */
  sealKey(co: string): Promise<CryptoKey | undefined>;
  /** 開くときに使うキー */
  openKeys(co: string): Promise<CryptoKey[]>;
}

function envOnly(refs: readonly string[], what: string): string[] {
  return refs.map((r) => {
    const k = parseKeyRef(r);
    if (k.store !== "env") throw new Error(`${what}はサーバーのシークレット（env:）にだけ置けます：${r}`);
    return k.name;
  });
}

/**
 * 会社ごとの署名用・暗号化用のキーを、参照から読み込む。
 * 読み込んだキーは覚えておき、シークレットが変わったときだけ読み直す（ローテーションに追従する）。
 * 値の形：base64url（署名用は 32 バイト以上、暗号化用はちょうど 32 バイト）。
 */
export function createCompanyKeys(opts: CompanyKeysOptions): CompanyKeys {
  // 参照の形は、作るときに全部確かめる
  const signing = new Map(Object.entries(opts.signing).map(([co, refs]) => [co, envOnly(refs, "署名用のキー")]));
  const seal = new Map(Object.entries(opts.seal ?? {}).map(([co, refs]) => [co, envOnly(refs, "暗号化用のキー")]));
  const cache = new Map<string, { fp: string; key: CryptoKey }>();

  async function load(name: string, kind: "sign" | "seal"): Promise<CryptoKey | undefined> {
    const raw = opts.read(name);
    if (raw === undefined || raw === "") return undefined;
    // 値そのものは覚えず、ハッシュで「変わったか」だけを見る
    const fp = await sha256Hex(`${kind}|${raw}`);
    const hit = cache.get(`${kind}|${name}`);
    if (hit && hit.fp === fp) return hit.key;
    let bytes: Uint8Array;
    try {
      bytes = fromBase64Url(raw.trim());
    } catch {
      throw new Error(`シークレットの形が正しくありません（base64url）：${name}`);
    }
    const key = kind === "sign" ? await importSigningKey(bytes) : await importSealKey(bytes);
    bytes.fill(0);
    cache.set(`${kind}|${name}`, { fp, key });
    return key;
  }

  async function all(names: readonly string[] | undefined, kind: "sign" | "seal"): Promise<CryptoKey[]> {
    const out: CryptoKey[] = [];
    for (const n of names ?? []) {
      const k = await load(n, kind);
      if (k) out.push(k);
    }
    return out;
  }

  return {
    async signingKey(co) {
      const first = signing.get(co)?.[0];
      return first ? load(first, "sign") : undefined;
    },
    verifyKeys: (co) => all(signing.get(co), "sign"),
    async sealKey(co) {
      const first = seal.get(co)?.[0];
      return first ? load(first, "seal") : undefined;
    },
    openKeys: (co) => all(seal.get(co), "seal"),
  };
}

/**
 * 代理実行のインターフェース（UnderTalk など）。サーバーは値を見ずに、許可された操作だけを頼む。
 * コアライブラリは形だけを決める。UnderTalk へのつなぎ方のサンプルは examples/undertalk.ts。
 */
export interface KeyBroker {
  call(category: string, op: string, args: Record<string, unknown>): Promise<unknown>;
}

/** 参照が ut: なら代理実行のインターフェースへ渡す。env: のキーを外へ渡す道は作らない */
export async function callWithKey(
  ref: string,
  broker: KeyBroker,
  op: string,
  args: Record<string, unknown>,
): Promise<unknown> {
  const k = parseKeyRef(ref);
  if (k.store !== "ut") throw new Error("代理実行に使えるのは ut: の参照だけです");
  return broker.call(k.name, op, args);
}
