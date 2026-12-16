// 認証の型の一覧（台帳）。規格書 第25章。
// 外部のクラウドサービスへ送るとき、API キー・トークンの値に触るのは、ここの「認証の型」の部品だけ。
// 型は 1 つずつ小さな部品にして名前で登録し、プラグは名前で選ぶ。一覧に無い名前のプラグは、宣言を組む時の検査で落とす。
// 値は記録・エラーに出さない（エラーの文は決まった文だけにする。JSON の読み違いの文にも値の一部が出るため、包んで投げ直す）。

import { fromBase64Url, sha256Hex, toBase64Url } from "./crypto.ts";

/** プラグの宣言に書く認証の指定。type が型の名前、ほかは型ごとの設定（値ではない） */
export interface AuthConfig {
  type: string;
  [k: string]: unknown;
}

/** 認証の型が使う一時トークンの覚え場所（送り手の部品 1 つごと。モジュールの共有の場所には置かない） */
export interface TokenCache {
  get(key: string, now: number): string | undefined;
  set(key: string, value: string, until: number): void;
  clear(): void;
}

export function createTokenCache(): TokenCache {
  const m = new Map<string, { value: string; until: number }>();
  return {
    get(key, now) {
      const hit = m.get(key);
      if (!hit) return undefined;
      if (hit.until <= now) {
        m.delete(key);
        return undefined;
      }
      return hit.value;
    },
    set(key, value, until) {
      m.set(key, { value, until });
    },
    clear: () => m.clear(),
  };
}

export interface AuthContext {
  /** API キー・トークンの値（env: から読んだ物）。認証の型の中だけで使う */
  secret: string;
  cfg: AuthConfig;
  /** 送り先 */
  url: URL;
  now: () => number;
  /** 一時トークンを取りに行く時の通信 */
  fetch: (req: Request) => Promise<Response>;
  cache: TokenCache;
}

export interface AuthType {
  readonly name: string;
  /** API キーの置き場所（key）が要るか */
  readonly needsKey: boolean;
  /** 宣言の設定の検査。問題があれば日本語の文を返す（値は扱わない） */
  check?(cfg: AuthConfig): string | undefined;
  /** この型が付ける見出しの名前（小文字）。送り手が同じ名前の見出しを付けてきたら捨てる */
  headerName(cfg: AuthConfig): string;
  /** 付ける見出し（名前は小文字）。失敗は AuthError で投げる */
  headers(ctx: AuthContext): Promise<Record<string, string>>;
}

/** 認証の失敗。文は決まった文だけ（値を含めない） */
export class AuthError extends Error {
  readonly code: "BAD_SECRET" | "TOKEN_FAILED";
  readonly status: number;
  constructor(code: "BAD_SECRET" | "TOKEN_FAILED", message: string, status = 0) {
    super(message);
    this.name = "AuthError";
    this.code = code;
    this.status = status;
  }
}

export type AuthRegistry = ReadonlyMap<string, AuthType>;

const encoder = new TextEncoder();

// ---- 共通の小さな道具 ----

/** 見出しに入れられない文字（改行など）を含む値は、値を出さずに断る */
function headerSafe(v: string, what: string): string {
  if (/[\r\n\0]/.test(v)) throw new AuthError("BAD_SECRET", `${what}に見出しに入れられない文字があります`);
  return v;
}

/** 秘密の値を JSON として読む。失敗の文に値の一部が出ないよう、決まった文で投げ直す */
function secretJson(secret: string, what: string): Record<string, unknown> {
  let o: unknown;
  try {
    o = JSON.parse(secret);
  } catch {
    throw new AuthError("BAD_SECRET", `${what}が JSON の形ではありません`);
  }
  if (typeof o !== "object" || o === null || Array.isArray(o)) throw new AuthError("BAD_SECRET", `${what}が JSON の形ではありません`);
  return o as Record<string, unknown>;
}

function str(o: Record<string, unknown>, k: string): string | undefined {
  const v = o[k];
  return typeof v === "string" && v !== "" ? v : undefined;
}

/** PEM（.p8・サービスアカウントの private_key）から DER を取り出す。\n を文字で書いた値も受ける */
function pemToDer(pem: string, what: string): Uint8Array {
  const body = pem
    .replace(/\\[nr]/g, "\n")
    .replace(/-----(BEGIN|END)[^-]*-----/g, "")
    .replace(/\s+/g, "");
  try {
    const bin = atob(body);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    if (out.length === 0) throw new Error();
    return out;
  } catch {
    throw new AuthError("BAD_SECRET", `${what}の鍵の形が正しくありません`);
  }
}

function b64urlJson(o: unknown): string {
  return toBase64Url(encoder.encode(JSON.stringify(o)));
}

type Bytes = Uint8Array;
interface Subtle {
  importKey(f: "pkcs8", k: Bytes, a: RsaHashedImportParams | EcKeyImportParams, x: boolean, u: KeyUsage[]): Promise<CryptoKey>;
  importKey(f: "jwk", k: JsonWebKey, a: EcKeyImportParams, x: boolean, u: KeyUsage[]): Promise<CryptoKey>;
  sign(a: AlgorithmIdentifier | EcdsaParams, k: CryptoKey, d: Bytes): Promise<ArrayBuffer>;
}
const subtle = globalThis.crypto.subtle as unknown as Subtle;

async function importKeyOrFail(p: Promise<CryptoKey>, what: string): Promise<CryptoKey> {
  try {
    return await p;
  } catch {
    throw new AuthError("BAD_SECRET", `${what}の鍵を読み込めません`);
  }
}

/** 署名入りトークン（JWT）を作る。ES256 の署名は Web Crypto の r||s（JWS の形）のまま使う */
async function signJwt(header: Record<string, unknown>, claims: Record<string, unknown>, key: CryptoKey): Promise<string> {
  const input = `${b64urlJson(header)}.${b64urlJson(claims)}`;
  const alg: AlgorithmIdentifier | EcdsaParams =
    header.alg === "RS256" ? { name: "RSASSA-PKCS1-v1_5" } : { name: "ECDSA", hash: "SHA-256" };
  const sig = new Uint8Array(await subtle.sign(alg, key, encoder.encode(input)));
  return `${input}.${toBase64Url(sig)}`;
}

/** 覚え場所の名前。値そのものは覚えず、ハッシュで「入れ直されたか」を見る（入れ直すと前のトークンは使わない） */
async function cacheKey(type: string, secret: string, extra: string): Promise<string> {
  return `${type}|${extra}|${await sha256Hex(`${type}|${secret}`)}`;
}

async function readToken(resp: Response, what: string): Promise<{ token: string; expiresIn: number; refresh?: string }> {
  if (resp.status < 200 || resp.status > 299) throw new AuthError("TOKEN_FAILED", `${what}の一時トークンを取れませんでした`, resp.status);
  let o: Record<string, unknown>;
  try {
    o = (await resp.json()) as Record<string, unknown>;
  } catch {
    throw new AuthError("TOKEN_FAILED", `${what}の一時トークンの返事が読めません`, resp.status);
  }
  const token = typeof o.access_token === "string" ? o.access_token : "";
  if (!token) throw new AuthError("TOKEN_FAILED", `${what}の一時トークンの返事が読めません`, resp.status);
  const ei = typeof o.expires_in === "number" && o.expires_in > 0 ? o.expires_in : 3600;
  const refresh = typeof o.refresh_token === "string" && o.refresh_token ? o.refresh_token : undefined;
  return refresh ? { token: headerSafe(token, what), expiresIn: ei, refresh } : { token: headerSafe(token, what), expiresIn: ei };
}

/** 期限の手前で入れ替える余裕（秒） */
const MARGIN_SEC = 300;

function untilOf(now: number, expiresInSec: number): number {
  return now + Math.max(30, expiresInSec - MARGIN_SEC) * 1000;
}

const HEADER_NAME_RE = /^[a-z0-9-]{1,64}$/;

// ---- 1. none：認証なし ----

const none: AuthType = {
  name: "none",
  needsKey: false,
  headerName: () => "authorization",
  headers: async () => ({}),
};

// ---- 2. header：決めた見出しに値をそのまま付ける（今の header:名前） ----

const header: AuthType = {
  name: "header",
  needsKey: true,
  check(cfg) {
    if (typeof cfg.name !== "string" || !HEADER_NAME_RE.test(cfg.name)) return "見出しの名前（name）は小文字の英数字と - です";
    if (cfg.prefix !== undefined && (typeof cfg.prefix !== "string" || /[\r\n]/.test(cfg.prefix))) return "prefix は改行の無い文字列です";
    return undefined;
  },
  headerName: (cfg) => String(cfg.name),
  async headers({ secret, cfg }) {
    const prefix = typeof cfg.prefix === "string" ? cfg.prefix : "";
    return { [String(cfg.name)]: headerSafe(prefix + secret, "API キー") };
  },
};

// ---- 3. bearer：Authorization: Bearer <値> ----

const bearer: AuthType = {
  name: "bearer",
  needsKey: true,
  headerName: () => "authorization",
  async headers({ secret }) {
    return { authorization: `Bearer ${headerSafe(secret, "API キー")}` };
  },
};

// ---- 4. basic：値は「利用者名:パスワード」。Authorization: Basic <base64> ----

const basic: AuthType = {
  name: "basic",
  needsKey: true,
  headerName: () => "authorization",
  async headers({ secret }) {
    if (!secret.includes(":")) throw new AuthError("BAD_SECRET", "basic の値は「利用者名:パスワード」の形です");
    return { authorization: `Basic ${btoa(String.fromCharCode(...encoder.encode(headerSafe(secret, "API キー"))))}` };
  },
};

// ---- 5. google-sa：Google のサービスアカウントから一時トークン（今の google:範囲） ----

const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GOOGLE_SCOPE_RE = /^https:\/\/www\.googleapis\.com\/auth\/[a-z0-9._-]+(?: https:\/\/www\.googleapis\.com\/auth\/[a-z0-9._-]+)*$/;

const googleSa: AuthType = {
  name: "google-sa",
  needsKey: true,
  check(cfg) {
    if (typeof cfg.scope !== "string" || !GOOGLE_SCOPE_RE.test(cfg.scope)) return "範囲（scope）は https://www.googleapis.com/auth/… です（複数は空白で区切る）";
    return undefined;
  },
  headerName: () => "authorization",
  async headers({ secret, cfg, now, fetch, cache }) {
    const scope = String(cfg.scope);
    const ck = await cacheKey("google-sa", secret, scope);
    const hit = cache.get(ck, now());
    if (hit) return { authorization: `Bearer ${hit}` };
    const sa = secretJson(secret, "サービスアカウント");
    const email = str(sa, "client_email");
    const pem = str(sa, "private_key");
    if (!email || !pem) throw new AuthError("BAD_SECRET", "サービスアカウントに client_email・private_key がありません");
    const key = await importKeyOrFail(
      subtle.importKey("pkcs8", pemToDer(pem, "サービスアカウント"), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]),
      "サービスアカウント",
    );
    const iat = Math.floor(now() / 1000);
    const jwt = await signJwt({ alg: "RS256", typ: "JWT" }, { iss: email, scope, aud: GOOGLE_TOKEN_URL, iat, exp: iat + 3600 }, key);
    const resp = await fetch(
      new Request(GOOGLE_TOKEN_URL, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt }).toString(),
        redirect: "manual",
      }),
    );
    const t = await readToken(resp, "Google");
    cache.set(ck, t.token, untilOf(now(), t.expiresIn));
    return { authorization: `Bearer ${t.token}` };
  },
};

// ---- 6. jwt-es256：Apple の .p8 で署名入りトークン（APNs・App Store Connect。今の apns） ----
// 設定：iss（発行者。APNs はチーム ID）・kid（鍵の ID）・aud（App Store Connect など、相手が求める時だけ）・
//       ttlSec（aud がある時の有効期間。既定 1200 秒）・typ（見出しの typ。相手が求める時だけ）・
//       scheme（既定 bearer）・header（既定 authorization）。
// 値：.p8 の PEM。または今の apns と同じ JSON {"keyId","teamId","key"}（issuerId も可）。設定が先、JSON は補い。

const ID_RE = /^[A-Za-z0-9-]{1,64}$/;

const jwtEs256: AuthType = {
  name: "jwt-es256",
  needsKey: true,
  check(cfg) {
    for (const k of ["iss", "kid", "aud", "typ"] as const) {
      if (cfg[k] !== undefined && (typeof cfg[k] !== "string" || !/^[A-Za-z0-9._:/-]{1,128}$/.test(cfg[k] as string))) return `${k} の形が正しくありません`;
    }
    if (cfg.ttlSec !== undefined && !(Number.isInteger(cfg.ttlSec) && (cfg.ttlSec as number) >= 60 && (cfg.ttlSec as number) <= 3600)) return "ttlSec は 60〜3600 の整数です";
    if (cfg.scheme !== undefined && (typeof cfg.scheme !== "string" || !/^[A-Za-z]{1,20}$/.test(cfg.scheme))) return "scheme の形が正しくありません";
    if (cfg.header !== undefined && (typeof cfg.header !== "string" || !HEADER_NAME_RE.test(cfg.header))) return "header は小文字の英数字と - です";
    return undefined;
  },
  headerName: (cfg) => (typeof cfg.header === "string" ? cfg.header : "authorization"),
  async headers({ secret, cfg, now, cache }) {
    const headerName = typeof cfg.header === "string" ? cfg.header : "authorization";
    const scheme = typeof cfg.scheme === "string" ? cfg.scheme : "bearer";
    const ck = await cacheKey("jwt-es256", secret, `${cfg.iss ?? ""}|${cfg.kid ?? ""}|${cfg.aud ?? ""}`);
    const hit = cache.get(ck, now());
    if (hit) return { [headerName]: `${scheme} ${hit}` };

    let pem = secret;
    let iss = typeof cfg.iss === "string" ? cfg.iss : undefined;
    let kid = typeof cfg.kid === "string" ? cfg.kid : undefined;
    if (secret.trimStart().startsWith("{")) {
      const o = secretJson(secret, "署名の鍵");
      pem = str(o, "key") ?? "";
      iss ??= str(o, "teamId") ?? str(o, "issuerId");
      kid ??= str(o, "keyId");
    }
    if (!pem.includes("PRIVATE KEY")) throw new AuthError("BAD_SECRET", "署名の鍵（.p8）の形が正しくありません");
    if (!iss || !ID_RE.test(iss) || !kid || !ID_RE.test(kid)) throw new AuthError("BAD_SECRET", "発行者（iss）と鍵の ID（kid）が要ります");
    const key = await importKeyOrFail(
      subtle.importKey("pkcs8", pemToDer(pem, "署名"), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]),
      "署名",
    );
    const iat = Math.floor(now() / 1000);
    const head: Record<string, unknown> = { alg: "ES256", kid };
    if (typeof cfg.typ === "string") head.typ = cfg.typ;
    const claims: Record<string, unknown> = { iss, iat };
    let until = now() + 3000_000; // APNs：同じトークンを 20〜60 分の間に使い回す（50 分）
    if (typeof cfg.aud === "string") {
      const ttl = typeof cfg.ttlSec === "number" ? cfg.ttlSec : 1200;
      claims.exp = iat + ttl;
      claims.aud = cfg.aud;
      until = now() + Math.max(30, ttl - 60) * 1000;
    }
    const jwt = await signJwt(head, claims, key);
    cache.set(ck, jwt, until);
    return { [headerName]: `${scheme} ${jwt}` };
  },
};

// ---- 7. vapid：Web Push の送り手の証明（RFC 8292。今の vapid） ----
// 値：JSON {"publicKey"（65 バイトの公開鍵の base64url）,"privateKey"（32 バイトの d の base64url）,"subject"（https: か mailto:）}

const vapid: AuthType = {
  name: "vapid",
  needsKey: true,
  headerName: () => "authorization",
  async headers({ secret, url, now, cache }) {
    const aud = url.origin;
    const ck = await cacheKey("vapid", secret, aud);
    const hit = cache.get(ck, now());
    if (hit) return { authorization: hit };
    const o = secretJson(secret, "VAPID の鍵");
    const pub = str(o, "publicKey");
    const priv = str(o, "privateKey");
    const sub = str(o, "subject");
    if (!pub || !priv || !sub || !/^(https:\/\/\S+|mailto:[^\s@]+@[^\s@]+)$/.test(sub)) {
      throw new AuthError("BAD_SECRET", "VAPID の鍵に publicKey・privateKey・subject（https: か mailto:）が要ります");
    }
    let raw: Uint8Array;
    try {
      raw = fromBase64Url(pub);
      fromBase64Url(priv);
    } catch {
      throw new AuthError("BAD_SECRET", "VAPID の鍵の形が正しくありません（base64url）");
    }
    if (raw.length !== 65 || raw[0] !== 4) throw new AuthError("BAD_SECRET", "VAPID の公開鍵の形が正しくありません");
    const key = await importKeyOrFail(
      subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x: toBase64Url(raw.subarray(1, 33)), y: toBase64Url(raw.subarray(33, 65)), d: priv, ext: false },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"],
      ),
      "VAPID",
    );
    const iat = Math.floor(now() / 1000);
    const jwt = await signJwt({ typ: "JWT", alg: "ES256" }, { aud, exp: iat + 12 * 3600, sub }, key);
    const value = `vapid t=${jwt}, k=${pub}`;
    cache.set(ck, value, now() + 3000_000);
    return { authorization: value };
  },
};

// ---- 8. oauth-refresh：リフレッシュトークンから一時トークン ----
// 設定：tokenUrl（https）・clientAuth（body＝本文に client_id・client_secret／basic＝Authorization: Basic。既定 body）・scope（任意）。
// 値：リフレッシュトークンそのもの、または JSON {"refresh_token","client_id","client_secret"}。
// 相手が入れ替え型（使うたびに新しいリフレッシュトークンを返す）の時、新しい物はこの部品の中だけで覚える。
// env: へは書き戻さない（書き戻すのは HeavyWorker の仕事）。

const oauthRefresh: AuthType = {
  name: "oauth-refresh",
  needsKey: true,
  check(cfg) {
    if (typeof cfg.tokenUrl !== "string") return "tokenUrl が要ります";
    let u: URL;
    try {
      u = new URL(cfg.tokenUrl);
    } catch {
      return "tokenUrl の形が正しくありません";
    }
    if (u.protocol !== "https:") return "tokenUrl は https にしてください";
    if (cfg.clientAuth !== undefined && cfg.clientAuth !== "body" && cfg.clientAuth !== "basic") return "clientAuth は body か basic です";
    if (cfg.scope !== undefined && (typeof cfg.scope !== "string" || /[\r\n]/.test(cfg.scope))) return "scope の形が正しくありません";
    return undefined;
  },
  headerName: () => "authorization",
  async headers({ secret, cfg, now, fetch, cache }) {
    const tokenUrl = String(cfg.tokenUrl);
    const ck = await cacheKey("oauth-refresh", secret, tokenUrl);
    const hit = cache.get(ck, now());
    if (hit) return { authorization: `Bearer ${hit}` };
    let refresh = secret;
    let clientId: string | undefined;
    let clientSecret: string | undefined;
    if (secret.trimStart().startsWith("{")) {
      const o = secretJson(secret, "リフレッシュトークン");
      refresh = str(o, "refresh_token") ?? "";
      clientId = str(o, "client_id");
      clientSecret = str(o, "client_secret");
    }
    // 入れ替え型の相手が前に返した新しいリフレッシュトークン
    refresh = cache.get(`${ck}|rt`, Number.MAX_SAFE_INTEGER - 1) ?? refresh;
    if (!refresh) throw new AuthError("BAD_SECRET", "リフレッシュトークンがありません");
    const form = new URLSearchParams({ grant_type: "refresh_token", refresh_token: refresh });
    if (typeof cfg.scope === "string") form.set("scope", cfg.scope);
    const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded", accept: "application/json" };
    if (clientId) {
      if (cfg.clientAuth === "basic") {
        headers.authorization = `Basic ${btoa(String.fromCharCode(...encoder.encode(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret ?? "")}`)))}`;
      } else {
        form.set("client_id", clientId);
        if (clientSecret) form.set("client_secret", clientSecret);
      }
    }
    const resp = await fetch(new Request(tokenUrl, { method: "POST", headers, body: form.toString(), redirect: "manual" }));
    const t = await readToken(resp, "OAuth");
    if (t.refresh) cache.set(`${ck}|rt`, t.refresh, Number.MAX_SAFE_INTEGER);
    cache.set(ck, t.token, untilOf(now(), t.expiresIn));
    return { authorization: `Bearer ${t.token}` };
  },
};

/** 最初の 8 種 */
export const DEFAULT_AUTH_TYPES: AuthRegistry = authRegistry([none, header, bearer, basic, googleSa, jwtEs256, vapid, oauthRefresh]);

/** 認証の型の一覧を作る。アプリが型を足すときは、既定の一覧に足した物を渡す（同じ名前は断る） */
export function authRegistry(types: readonly AuthType[], base?: AuthRegistry): AuthRegistry {
  const m = new Map<string, AuthType>(base ?? []);
  for (const t of types) {
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(t.name)) throw new Error(`認証の型の名前が正しくありません：${t.name}`);
    if (m.has(t.name)) throw new Error(`認証の型の名前が重なっています：${t.name}`);
    m.set(t.name, t);
  }
  return m;
}

/**
 * 今の N.S Connection の宣言（auth の文字列）を、認証の型の指定に読み替える。読めない物は undefined。
 *   header:名前 → header ／ google:範囲 → google-sa ／ apns → jwt-es256 ／ vapid → vapid
 * 型の名前だけ（bearer など）も、その型の指定として読む。
 */
export function legacyAuth(s: string): AuthConfig | undefined {
  if (s.startsWith("header:")) return { type: "header", name: s.slice(7).toLowerCase() };
  if (s.startsWith("google:")) return { type: "google-sa", scope: s.slice(7) };
  if (s === "apns") return { type: "jwt-es256" };
  if (/^[a-z][a-z0-9-]{0,31}$/.test(s)) return { type: s };
  return undefined;
}
