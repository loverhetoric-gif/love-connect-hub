// アプリ向けのトークンを出す側。規格書 第18章「アプリ向けのトークンを出すエンドポイント（OAuth 2.0）」。
// OAuth 2.0 の認可コード（RFC 6749）＋ PKCE（RFC 7636。S256 だけ）・公開クライアント・ネイティブアプリ向け（RFC 8252）・
// 失効（RFC 7009）・メタデータ（RFC 8414）・応答の iss（RFC 9207）・リフレッシュの入れ替えと再利用の検知（RFC 9700）・JWT の形（RFC 9068）。
// 新しいアプリがログイン・アプリ向けのトークンを持つときは、必ずこの部品を使う（独自に作らない）。
// 特定のアプリには依存しない。ログインの方法（Cookie など）と台帳（保存先）は、呼び出し側が hooks と store で渡す。
// 標準の Web Crypto だけを使う（外部部品なし）。トークン・コード・verifier・キーの値は、応答にもログにも出さない。

import { sha256Hex, toBase64Url } from "./crypto.ts";
import { buildJwks, signJwt, verifyOwnJwt, type AppPublicJwk, type SigningKey } from "./oauth-jwt.ts";
import type { AppTokenStore, TokenGrantResult } from "./oauth-store.ts";

// ---- 形の決まり ----

const CLIENT_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const APP_ID_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
/** S256 の code_challenge は、SHA-256（32 バイト）の base64url で 43 字 */
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
/** RFC 7636 §4.1：43〜128 字・使える文字は ALPHA / DIGIT / - . _ ~ */
const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
/** 認可コード・リフレッシュトークン：乱数 32 バイトの base64url（43 字） */
const OPAQUE_RE = /^[A-Za-z0-9_-]{43}$/;
/** 認可コード：43 字。登録で auth_time を許したアプリだけ、後ろに「.本人確認の時刻（秒）」が付く。台帳はコード全体の SHA-256 で照らすので、時刻を書き換えたコードは通らない */
const CODE_RE = /^[A-Za-z0-9_-]{43}(?:\.([1-9][0-9]{0,10}))?$/;
/** 本人確認の時刻で許す、サーバーの間の時計のずれ（秒） */
const AUTH_TIME_SKEW = 5;
const STATE_MAX = 512;
const BODY_MAX = 4096;
export const MAX_CLIENTS = 50;
export const MAX_REDIRECT_URIS = 10;

/** 値の根拠は規格書 第18章。アクセス 1 時間・リフレッシュ 30 日・認可コード 60 秒 */
export const DEFAULT_ACCESS_TTL = 3600;
export const DEFAULT_REFRESH_TTL = 2592000;
export const DEFAULT_CODE_TTL = 60;
/** 第18章：アクセストークンの有効期間の上限（1 時間）。これを超える設定では出さない */
export const ACCESS_TTL_MAX = 3600;
export const ACCESS_TTL_MIN = 60;
export const REFRESH_TTL_MIN = 60;
/** 400 日 */
export const REFRESH_TTL_MAX = 34560000;
export const CODE_TTL_MIN = 10;
export const CODE_TTL_MAX = 600;

/** OAuth のエラー名（RFC 6749・RFC 6750）。これ以外の名前は出さない */
export type OAuthError =
  | "invalid_request"
  | "invalid_client"
  | "invalid_grant"
  | "unsupported_grant_type"
  | "unsupported_response_type"
  | "access_denied"
  | "invalid_scope"
  | "server_error"
  | "temporarily_unavailable";

/** アプリの登録（秘密ではない） */
export interface AppClient {
  /** client_id */
  id: string;
  /** アプリ ID（台帳の「使ったアプリ」の名前） */
  app: string;
  /** アクセストークンの宛先（aud） */
  aud: string;
  /** 戻り先（完全一致） */
  redirectUris: string[];
  /** このアプリに許す scope（規格書 第18章の APP_SCOPES だけ）。無ければ scope は使えない */
  scopes?: string[];
  /** 認可コードの交換で出すアクセストークンに auth_time クレーム（本人が最後にログインを通った時刻）を付けるか。省略は付けない（規格書 第18章） */
  authTime?: boolean;
}

/**
 * 認可の要求に付けられる scope（規格書 第18章）。決まった名前だけ。
 * invite_accept＝招待の受け取り用のスコープ。今のログイン状態で素通りさせず、必ずログイン（Google）を通し、
 * Google が確かめたメール（email_verified）があれば、その回のアクセストークンにだけ email_sha256 クレームを足す。
 */
export const APP_SCOPES = Object.freeze({ INVITE_ACCEPT: "invite_accept" });
const KNOWN_SCOPES: readonly string[] = [APP_SCOPES.INVITE_ACCEPT];
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

// ---- PKCE ----

/** code_verifier から S256 の code_challenge を作る（アプリ側もこの規則で作る） */
export async function pkceChallenge(verifier: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}

/** code_challenge の形（S256 の 43 字） */
export function isCodeChallenge(v: unknown): v is string {
  return typeof v === "string" && CHALLENGE_RE.test(v);
}

/** code_verifier の形（RFC 7636 §4.1） */
export function isCodeVerifier(v: unknown): v is string {
  return typeof v === "string" && VERIFIER_RE.test(v);
}

// ---- 戻り先・アプリの登録 ----

const FORBIDDEN_SCHEMES = ["javascript", "data", "file", "blob", "vbscript", "about"];

/** 戻り先：https（Universal Links・App Links。フラグメント・認証情報なし）か、逆ドメイン形式（ドットを含む）のスキームだけ（RFC 8252 §7）。http・javascript などは登録できない */
export function validRedirectUri(v: unknown): v is string {
  if (typeof v !== "string" || v.length < 1 || v.length > 512 || v.includes("#")) return false;
  try {
    const u = new URL(v);
    if (u.protocol === "https:") return u.username === "" && u.password === "";
    const scheme = u.protocol.slice(0, -1);
    return /^[a-z][a-z0-9+.-]*$/.test(scheme) && scheme.includes(".") && !FORBIDDEN_SCHEMES.includes(scheme);
  } catch {
    return false;
  }
}

/** アプリの登録（JSON。`[{client_id, app, aud, redirect_uris[]}]`）を読む。1 件でも形が違えば null（何も出さない） */
export function parseClients(json: string | undefined): AppClient[] | null {
  if (!json) return null;
  try {
    return checkClients(JSON.parse(json) as unknown);
  } catch {
    return null;
  }
}

function checkClients(a: unknown): AppClient[] | null {
  if (!Array.isArray(a) || a.length === 0 || a.length > MAX_CLIENTS) return null;
  const out: AppClient[] = [];
  for (const it of a as Record<string, unknown>[]) {
    const uris = it?.redirect_uris;
    if (typeof it?.client_id !== "string" || !CLIENT_ID_RE.test(it.client_id)) return null;
    if (typeof it.app !== "string" || !APP_ID_RE.test(it.app)) return null;
    if (typeof it.aud !== "string" || it.aud.length < 1 || it.aud.length > 200) return null;
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > MAX_REDIRECT_URIS || !uris.every(validRedirectUri)) return null;
    const scopes = it.scopes === undefined ? [] : it.scopes;
    if (!Array.isArray(scopes) || !scopes.every((x) => typeof x === "string" && KNOWN_SCOPES.includes(x))) return null;
    if (it.auth_time !== undefined && typeof it.auth_time !== "boolean") return null;
    if (out.some((c) => c.id === it.client_id)) return null;
    out.push({ id: it.client_id, app: it.app, aud: it.aud, redirectUris: [...(uris as string[])], ...(scopes.length ? { scopes: [...new Set(scopes as string[])] } : {}), ...(it.auth_time === true ? { authTime: true } : {}) });
  }
  return out;
}

/** 設定値の秒数を読む。未設定なら既定、設定があるのに範囲外・不正なら null（出さない） */
export function parseTtl(v: string | number | undefined, def: number, min: number, max: number): number | null {
  if (v === undefined || v === "") return def;
  const n = typeof v === "number" ? v : /^[0-9]{1,9}$/.test(v.trim()) ? Number(v.trim()) : Number.NaN;
  return Number.isInteger(n) && n >= min && n <= max ? n : null;
}

// ---- 出す側 ----

/** 認可の要求（検証済み）。ログインを挟むとき、呼び出し側が預かり、戻ったら続きに渡す */
export interface AuthorizeFlow {
  client: string;
  redirect: string;
  challenge: string;
  state: string | null;
  /** 要求の scope（APP_SCOPES のどれか）。無ければ null か省く。預けて、戻ったら同じ値を渡す */
  scope?: string | null;
}

/**
 * hooks.person の答え。emailSha256 は scope が invite_accept の時だけ使う（Google が確かめたメールの SHA-256。google-email-v1 の正規化）。
 * authTime は、本人が最後に出す側のログイン（Google）を通り終えた時刻（秒）。登録で auth_time を許したアプリの時だけ使う。
 * ログインを通り終えた所で控えた値だけを渡し、認可の要求を受けた時刻で代えない。分からなければ渡さない
 */
export type AuthorizePerson = string | { person: string; emailSha256?: string | null; authTime?: number | null };

export interface AppTokenHooks {
  /** いまログインしている人を返す（無ければ null）。forceLogin は `prompt=login` か scope `invite_accept` の最初の 1 回。scope は要求の scope */
  person(request: Request, o: { forceLogin: boolean; scope: string | null }): Promise<AuthorizePerson | null>;
  /** ログインを始める応答を返す。検証済みの要求（flow）を預け、ログインの後に `authorize(request, { resume: flow })` を呼ぶ。reason が `no_person` なら、ログイン状態を捨ててから */
  startLogin(flow: AuthorizeFlow, o: { request: Request; reason: "login" | "no_person" }): Promise<Response>;
  /** 認可の終わり（コードを出した・断った）の応答を加工する（預けたものを片付ける Cookie など）。省いてよい */
  finish?(res: Response, event: "issued" | "denied" | "denied_no_person", o: { request: Request }): Response;
}

export interface AppTokenServerOptions {
  /** 出す側のアドレス（`https://` ＋ ホスト。末尾の `/` なし）。`iss` になる */
  issuer: string;
  clients: readonly AppClient[];
  signingKey: SigningKey;
  /** 前の公開キー（キーの入れ替えの間だけ） */
  previousKeys?: readonly AppPublicJwk[];
  store: AppTokenStore;
  hooks: AppTokenHooks;
  /** 秒。範囲は第18章 */
  ttl?: { access?: number; refresh?: number; code?: number };
  /** ミリ秒の時計 */
  now?: () => number;
  /** 記録（トークン・コード・キーの値は渡さない）。省くと何も記録しない */
  log?: (event: Record<string, string>) => void;
}

export interface AppTokenServer {
  authorize(request: Request, opts?: { resume?: AuthorizeFlow }): Promise<Response>;
  token(request: Request): Promise<Response>;
  revoke(request: Request): Promise<Response>;
  jwks(): Response;
  metadata(): Response;
  /** 5 つのエンドポイントの道筋で振り分ける。道筋が違えば null（呼び出し側が続きを決める）。resume はログインから戻ったときに渡す */
  handle(request: Request): Promise<Response | null>;
}

export class AppTokenConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AppTokenConfigError";
  }
}

export const APP_TOKEN_PATHS = {
  authorize: "/app/authorize",
  token: "/app/token",
  revoke: "/app/revoke",
  jwks: "/.well-known/jwks.json",
  metadata: "/.well-known/oauth-authorization-server",
} as const;

export function createAppTokenServer(opts: AppTokenServerOptions): AppTokenServer {
  if (!/^https:\/\/[^/]+$/.test(opts.issuer)) throw new AppTokenConfigError("issuer は https:// ＋ ホスト（末尾の / なし）にしてください");
  const clients = checkClients(opts.clients.map((c) => ({ client_id: c.id, app: c.app, aud: c.aud, redirect_uris: c.redirectUris, ...(c.scopes ? { scopes: c.scopes } : {}), ...(c.authTime !== undefined ? { auth_time: c.authTime } : {}) })));
  if (!clients) throw new AppTokenConfigError("アプリの登録の形が正しくありません");
  const access = parseTtl(opts.ttl?.access, DEFAULT_ACCESS_TTL, ACCESS_TTL_MIN, ACCESS_TTL_MAX);
  const refresh = parseTtl(opts.ttl?.refresh, DEFAULT_REFRESH_TTL, REFRESH_TTL_MIN, REFRESH_TTL_MAX);
  const codeTtl = parseTtl(opts.ttl?.code, DEFAULT_CODE_TTL, CODE_TTL_MIN, CODE_TTL_MAX);
  if (access === null || refresh === null || codeTtl === null) throw new AppTokenConfigError("有効期間の設定が範囲外です（アクセスは 60 秒〜1 時間）");
  const jwks = buildJwks(opts.signingKey, opts.previousKeys ?? []);
  if (!jwks) throw new AppTokenConfigError("公開キーの kid が重なっています");
  const publicKeys = jwks.keys;
  const { issuer, store, hooks } = opts;
  const now = opts.now ?? Date.now;
  const log = opts.log ?? (() => {});

  const json = (status: number, body: Record<string, unknown>): Response => Response.json(body, { status });
  const noStore = (res: Response): Response => {
    res.headers.set("cache-control", "no-store");
    res.headers.set("pragma", "no-cache");
    return res;
  };
  const oauthError = (status: number, error: OAuthError, description?: string): Response =>
    noStore(json(status, description ? { error, error_description: description } : { error }));
  const redirect = (location: string): Response => new Response(null, { status: 302, headers: { location } });
  const randomToken = (bytes: number): string => toBase64Url(crypto.getRandomValues(new Uint8Array(bytes)));
  const clientOf = (id: string | null): AppClient | undefined => clients.find((c) => c.id === id);

  // ── /app/authorize ──────────────────────────────────────────────
  async function authorize(request: Request, o: { resume?: AuthorizeFlow } = {}): Promise<Response> {
    if (request.method !== "GET") return oauthError(405, "invalid_request");
    const q = new URL(request.url).searchParams;
    const resume = o.resume;
    const p: { client: string | null; redirect: string | null; challenge: string | null; state: string | null; scope: string | null } = resume
      ? { client: resume.client, redirect: resume.redirect, challenge: resume.challenge, state: resume.state, scope: resume.scope ?? null }
      : { client: q.get("client_id"), redirect: q.get("redirect_uri"), challenge: q.get("code_challenge"), state: q.get("state"), scope: q.get("scope") };
    // client_id と redirect_uri が確かめられないときは、戻り先へ返さず、画面に直接エラーを返す（RFC 6749 §4.1.2.1）
    const client = clientOf(p.client);
    if (!client || p.redirect === null || !client.redirectUris.includes(p.redirect)) return oauthError(400, "invalid_request", "client_id_or_redirect_uri");
    const redirectUri = p.redirect;
    const finish = (res: Response, event: "issued" | "denied" | "denied_no_person"): Response => (hooks.finish ? hooks.finish(res, event, { request }) : res);
    const back = (params: Record<string, string>, event: "issued" | "denied" | "denied_no_person"): Response => {
      const u = new URL(redirectUri);
      for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
      if (p.state !== null) u.searchParams.set("state", p.state);
      u.searchParams.set("iss", issuer);
      return finish(noStore(redirect(u.toString())), event);
    };
    if (p.state !== null && (p.state.length > STATE_MAX || /[\u0000-\u001f]/.test(p.state))) {
      // state が正しくないときは、state を付けずに返す
      p.state = null;
      return back({ error: "invalid_request" }, "denied");
    }
    if (!resume) {
      if (q.get("response_type") !== "code") return back({ error: "unsupported_response_type" }, "denied");
      // PKCE は必須。S256 だけ（plain は受け付けない）
      if (q.get("code_challenge_method") !== "S256" || !isCodeChallenge(p.challenge)) return back({ error: "invalid_request" }, "denied");
    }
    // scope は決まった名前で、このアプリに許した物だけ（RFC 6749 §4.1.2.1 の invalid_scope）。空は無いのと同じ
    const scope = p.scope === "" ? null : p.scope;
    if (scope !== null && !(client.scopes ?? []).includes(scope)) return back({ error: "invalid_scope" }, "denied");
    const inviteAccept = scope === APP_SCOPES.INVITE_ACCEPT;
    const flow: AuthorizeFlow = { client: client.id, redirect: redirectUri, challenge: p.challenge as string, state: p.state, ...(scope !== null ? { scope } : {}) };
    // 招待の受け取り用のスコープ：今のログイン状態で素通りさせず、必ずログインを通す（その回に Google が確かめたメールだけを使うため）
    const got0 = await hooks.person(request, { forceLogin: !resume && (q.get("prompt") === "login" || inviteAccept), scope });
    const person = typeof got0 === "string" ? got0 : got0 ? got0.person : null;
    const emailSha256 = inviteAccept && got0 && typeof got0 === "object" && typeof got0.emailSha256 === "string" && SHA256_HEX_RE.test(got0.emailSha256) ? got0.emailSha256 : undefined;
    if (!person) {
      // ログインしていない：戻ってきても同じなら、断る
      if (resume) return back({ error: "access_denied" }, "denied");
      return hooks.startLogin(flow, { request, reason: "login" });
    }
    // 本人確認の時刻：許したアプリだけ。先の時刻（サーバーの間の時計のずれ 5 秒を超える物）・形の違う値は付けない（使う側は「無い」として断る）
    const at = client.authTime && got0 && typeof got0 === "object" ? got0.authTime : null;
    const authTime = typeof at === "number" && Number.isInteger(at) && at > 0 && at <= Math.floor(now() / 1000) + AUTH_TIME_SKEW ? at : null;
    const code = randomToken(32) + (authTime !== null ? `.${authTime}` : "");
    const got = await store.issueCode({ person, client: client.id, redirect: redirectUri, challenge: flow.challenge, codeSha: await sha256Hex(code), ttl: codeTtl!, ...(emailSha256 ? { emailSha256 } : {}) });
    if (got.code === "ok") return back({ code }, "issued");
    // 止まっている人：ログイン状態を捨てて、ログインからやり直す（戻ってきても同じなら、断る）
    if (got.code === "no_person") {
      if (resume) return back({ error: "access_denied" }, "denied_no_person");
      return hooks.startLogin(flow, { request, reason: "no_person" });
    }
    log({ at: "app_authorize", store: got.code });
    return back({ error: got.code === "bad_input" ? "server_error" : "temporarily_unavailable" }, "denied");
  }

  // ── /app/token ──────────────────────────────────────────────────
  /** application/x-www-form-urlencoded だけ。同じ項目が 2 回あれば断る（RFC 6749 §3.2）。長すぎれば読まない */
  async function readForm(request: Request): Promise<URLSearchParams | null> {
    if (request.method !== "POST") return null;
    if (!(request.headers.get("content-type") ?? "").toLowerCase().startsWith("application/x-www-form-urlencoded")) return null;
    const text = await request.text();
    if (text.length > BODY_MAX) return null;
    const f = new URLSearchParams(text);
    const seen = new Set<string>();
    for (const k of f.keys()) {
      if (seen.has(k)) return null;
      seen.add(k);
    }
    return f;
  }

  async function mint(client: AppClient, person: string, grant: string, nowSec: number, once: { emailSha256?: string; authTime?: number } = {}): Promise<string> {
    // once：認可コードの交換の時だけ付けるクレーム（リフレッシュでは付けない）。email_sha256 は招待の受け取り用のスコープ、auth_time は登録で許したアプリだけ
    return signJwt(opts.signingKey, { iss: issuer, sub: person, aud: client.aud, exp: nowSec + access!, iat: nowSec, jti: randomToken(12), client_id: client.id, gid: grant, ...(once.emailSha256 ? { email_sha256: once.emailSha256 } : {}), ...(once.authTime !== undefined ? { auth_time: once.authTime } : {}) });
  }

  async function token(request: Request): Promise<Response> {
    if (request.method !== "POST") return oauthError(405, "invalid_request");
    const f = await readForm(request);
    if (!f) return oauthError(400, "invalid_request");
    const client = clientOf(f.get("client_id"));
    if (!client) return oauthError(400, "invalid_client");
    const nowSec = Math.floor(now() / 1000);
    const grantType = f.get("grant_type");
    const refreshToken = randomToken(32);
    let got: TokenGrantResult;
    let authTime: number | undefined;
    if (grantType === "authorization_code") {
      const code = f.get("code"), verifier = f.get("code_verifier"), redirectUri = f.get("redirect_uri");
      if (!code || !verifier || !redirectUri) return oauthError(400, "invalid_request");
      const shape = CODE_RE.exec(code);
      if (!shape || !isCodeVerifier(verifier) || !client.redirectUris.includes(redirectUri)) return oauthError(400, "invalid_grant");
      got = await store.redeemCode({
        codeSha: await sha256Hex(code),
        client: client.id,
        app: client.app,
        redirect: redirectUri,
        challenge: await pkceChallenge(verifier),
        refreshSha: await sha256Hex(refreshToken),
        ttl: refresh!,
      });
      // コード全体の SHA-256 が台帳と合った時だけ使われる（合わなければ下で断る）
      if (client.authTime && shape[1] !== undefined) authTime = Number(shape[1]);
    } else if (grantType === "refresh_token") {
      const old = f.get("refresh_token");
      if (!old) return oauthError(400, "invalid_request");
      if (!OPAQUE_RE.test(old)) return oauthError(400, "invalid_grant");
      got = await store.refresh({ refreshSha: await sha256Hex(old), client: client.id, newSha: await sha256Hex(refreshToken), ttl: refresh! });
    } else {
      return oauthError(400, "unsupported_grant_type");
    }
    if (got.code !== "ok") {
      if (got.code === "unreachable" || got.code === "not_configured") return oauthError(503, "temporarily_unavailable");
      if (got.code === "reuse") log({ at: "app_token", reuse: String(grantType) });
      return oauthError(400, got.code === "bad_input" ? "invalid_request" : "invalid_grant");
    }
    const emailSha256 = grantType === "authorization_code" && typeof got.emailSha256 === "string" && SHA256_HEX_RE.test(got.emailSha256) && (client.scopes ?? []).includes(APP_SCOPES.INVITE_ACCEPT) ? got.emailSha256 : undefined;
    const accessToken = await mint(client, got.person, got.grant, nowSec, { emailSha256, authTime });
    return noStore(json(200, { access_token: accessToken, token_type: "Bearer", expires_in: access, refresh_token: refreshToken }));
  }

  // ── /app/revoke（RFC 7009：知らないトークンにも 200）──────────────
  async function revoke(request: Request): Promise<Response> {
    if (request.method !== "POST") return oauthError(405, "invalid_request");
    const f = await readForm(request);
    if (!f) return oauthError(400, "invalid_request");
    const client = clientOf(f.get("client_id"));
    if (!client) return oauthError(400, "invalid_client");
    const t = f.get("token");
    if (!t) return oauthError(400, "invalid_request");
    let r: { code: string };
    if (t.split(".").length === 3) {
      // アクセストークン：自分の署名が合い、この client 宛てのものだけ、接続（gid）を失効する
      const c = await verifyOwnJwt(t, publicKeys);
      if (!c || c.iss !== issuer || c.client_id !== client.id || typeof c.gid !== "string") return noStore(json(200, {}));
      r = await store.revoke({ client: client.id, grant: c.gid });
    } else if (OPAQUE_RE.test(t)) {
      r = await store.revoke({ client: client.id, refreshSha: await sha256Hex(t) });
    } else {
      return noStore(json(200, {}));
    }
    if (r.code === "unreachable" || r.code === "not_configured") return oauthError(503, "temporarily_unavailable");
    return noStore(json(200, {}));
  }

  // ── 公開キーの一覧・メタデータ ──────────────────────────────────
  const cached = (res: Response): Response => {
    res.headers.set("cache-control", "public, max-age=300");
    return res;
  };
  const jwksResponse = (): Response => cached(json(200, { keys: publicKeys }));
  const metadataResponse = (): Response =>
    cached(
      json(200, {
        issuer,
        authorization_endpoint: `${issuer}${APP_TOKEN_PATHS.authorize}`,
        token_endpoint: `${issuer}${APP_TOKEN_PATHS.token}`,
        revocation_endpoint: `${issuer}${APP_TOKEN_PATHS.revoke}`,
        jwks_uri: `${issuer}${APP_TOKEN_PATHS.jwks}`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        authorization_response_iss_parameter_supported: true,
      }),
    );

  async function handle(request: Request): Promise<Response | null> {
    switch (new URL(request.url).pathname) {
      case APP_TOKEN_PATHS.authorize:
        return authorize(request);
      case APP_TOKEN_PATHS.token:
        return token(request);
      case APP_TOKEN_PATHS.revoke:
        return revoke(request);
      case APP_TOKEN_PATHS.jwks:
        return request.method === "GET" ? jwksResponse() : oauthError(405, "invalid_request");
      case APP_TOKEN_PATHS.metadata:
        return request.method === "GET" ? metadataResponse() : oauthError(405, "invalid_request");
      default:
        return null;
    }
  }

  return { authorize, token, revoke, jwks: jwksResponse, metadata: metadataResponse, handle };
}
