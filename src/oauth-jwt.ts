// アプリ向けのアクセストークン（JWT・ES256）の署名と、公開キーの一覧（JWKS）。規格書 第18章。
// 検証する側（アプリ側のサーバー）は、第18章の createTokenVerifier に公開キーの一覧を渡すだけ。
// 署名キーは秘密の値（ES256 の JWK。kid と d が必須）。リポジトリ・ログ・チャットに出さない。標準の Web Crypto だけを使う。

import { fromBase64Url, toBase64Url } from "./crypto.ts";

const enc = new TextEncoder();
const dec = new TextDecoder();
const KID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const B64U_43 = /^[A-Za-z0-9_-]{43}$/;
/** 前の公開キーを並べられる数（キーの入れ替えの間だけ） */
export const MAX_PREVIOUS_KEYS = 4;
/** 受け付けるトークンの長さ（第18章と同じ） */
const TOKEN_MAX = 8192;

/** 公開してよいキーの中身（d を含まない） */
export interface AppPublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid: string;
  alg: "ES256";
  use: "sig";
}

export interface SigningKey {
  kid: string;
  key: CryptoKey;
  publicJwk: AppPublicJwk;
}

function toPublic(j: Record<string, unknown>): AppPublicJwk | null {
  if (j.kty !== "EC" || j.crv !== "P-256" || typeof j.x !== "string" || typeof j.y !== "string") return null;
  if (!B64U_43.test(j.x) || !B64U_43.test(j.y)) return null;
  if (typeof j.kid !== "string" || !KID_RE.test(j.kid)) return null;
  return { kty: "EC", crv: "P-256", x: j.x, y: j.y, kid: j.kid, alg: "ES256", use: "sig" };
}

/** 署名キー（秘密の JWK の JSON）を読む。形が違う・kid が無い・d が無い・曲線が違うなら null（出さない） */
export async function loadSigningKey(json: string | undefined): Promise<SigningKey | null> {
  if (!json) return null;
  try {
    const j = JSON.parse(json) as Record<string, unknown>;
    const pub = toPublic(j);
    if (!pub || typeof j.d !== "string" || !B64U_43.test(j.d)) return null;
    const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: pub.x, y: pub.y, d: j.d }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    return { kid: pub.kid, key, publicJwk: pub };
  } catch {
    return null;
  }
}

/** 前の公開キーの一覧（キーの入れ替えの間だけ。JSON の配列）。秘密の値（d）が混ざっていても捨てる。壊れていれば null。未設定なら空 */
export function parsePreviousJwks(json: string | undefined): AppPublicJwk[] | null {
  if (!json) return [];
  try {
    const a = JSON.parse(json) as unknown;
    if (!Array.isArray(a) || a.length > MAX_PREVIOUS_KEYS) return null;
    const out: AppPublicJwk[] = [];
    for (const it of a) {
      const p = it && typeof it === "object" ? toPublic(it as Record<string, unknown>) : null;
      if (!p || out.some((o) => o.kid === p.kid)) return null;
      out.push(p);
    }
    return out;
  } catch {
    return null;
  }
}

/** 公開キーの一覧（jwks.json の中身）。いまのキーが先頭、前のキーがその後。kid が重なれば作らない（null） */
export function buildJwks(sk: SigningKey, previous: readonly AppPublicJwk[]): { keys: AppPublicJwk[] } | null {
  const keys = [sk.publicJwk, ...previous];
  if (new Set(keys.map((k) => k.kid)).size !== keys.length) return null;
  return { keys };
}

/** 署名する。ECDSA の署名は Web Crypto が出す r‖s（64 バイト）のままが JWS の形。ヘッダは `typ: at+jwt`（RFC 9068） */
export async function signJwt(sk: SigningKey, claims: Record<string, unknown>): Promise<string> {
  const head = toBase64Url(enc.encode(JSON.stringify({ alg: "ES256", typ: "at+jwt", kid: sk.kid })));
  const body = toBase64Url(enc.encode(JSON.stringify(claims)));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, sk.key, enc.encode(`${head}.${body}`)));
  return `${head}.${body}.${toBase64Url(sig)}`;
}

function parseSegment(t: string): Record<string, unknown> | null {
  try {
    const v = JSON.parse(dec.decode(fromBase64Url(t))) as unknown;
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** 自分が出したトークンの署名だけを確かめて、中身を返す（失効のエンドポイントが、アクセストークンで接続を指されたときに使う。期限は見ない）。合わなければ null */
export async function verifyOwnJwt(token: string, keys: readonly AppPublicJwk[]): Promise<Record<string, unknown> | null> {
  if (token.length > TOKEN_MAX) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [h, p, s] = parts as [string, string, string];
  const head = parseSegment(h);
  let sig: Uint8Array;
  try {
    sig = fromBase64Url(s);
  } catch {
    return null;
  }
  if (!head || head.alg !== "ES256" || typeof head.kid !== "string" || sig.byteLength !== 64) return null;
  const jwk = keys.find((k) => k.kid === head.kid);
  if (!jwk) return null;
  const pub = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig as unknown as BufferSource, enc.encode(`${h}.${p}`));
  return ok ? parseSegment(p) : null;
}

/** 署名キーを新しく作る（開発・試験用。本番のキーは出す側のシークレットに置く）。秘密の JWK と、公開してよい JWK を返す */
export async function generateSigningJwk(kid: string): Promise<{ privateJwk: Record<string, string>; publicJwk: AppPublicJwk }> {
  if (!KID_RE.test(kid)) throw new Error("kid の形が正しくありません");
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const j = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as Record<string, string>;
  const privateJwk = { kty: "EC", crv: "P-256", x: j.x!, y: j.y!, d: j.d!, kid };
  const publicJwk = toPublic(privateJwk)!;
  return { privateJwk, publicJwk };
}
