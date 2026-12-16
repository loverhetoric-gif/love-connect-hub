import { test } from "node:test";
import assert from "node:assert/strict";
import { AuthError, createTokenCache, DEFAULT_AUTH_TYPES, fromBase64Url, toBase64Url, type AuthConfig } from "../src/index.ts";

const T0 = 1_760_000_000_000;
const subtle = globalThis.crypto.subtle;
const dec = new TextDecoder();

function pem(der: ArrayBuffer): string {
  const b = btoa(String.fromCharCode(...new Uint8Array(der)));
  return `-----BEGIN PRIVATE KEY-----\n${b.match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

function parts(jwt: string) {
  const [h, c, s] = jwt.split(".");
  return {
    header: JSON.parse(dec.decode(fromBase64Url(h!))),
    claims: JSON.parse(dec.decode(fromBase64Url(c!))),
    input: new TextEncoder().encode(`${h}.${c}`) as Uint8Array<ArrayBuffer>,
    sig: fromBase64Url(s!) as Uint8Array<ArrayBuffer>,
  };
}

function ctx(type: string, cfg: AuthConfig, secret: string, over: { fetch?: (r: Request) => Promise<Response>; url?: string; now?: () => number; cache?: ReturnType<typeof createTokenCache> } = {}) {
  return DEFAULT_AUTH_TYPES.get(type)!.headers({
    secret,
    cfg,
    url: new URL(over.url ?? "https://api.example.com/x"),
    now: over.now ?? (() => T0),
    fetch: over.fetch ?? (async () => new Response("", { status: 500 })),
    cache: over.cache ?? createTokenCache(),
  });
}

test("9 種が一覧にある（最初の 8 種と form-login）", () => {
  assert.deepEqual([...DEFAULT_AUTH_TYPES.keys()], ["none", "header", "bearer", "basic", "google-sa", "jwt-es256", "vapid", "oauth-refresh", "form-login"]);
});

test("none・header・bearer・basic", async () => {
  assert.deepEqual(await ctx("none", { type: "none" }, ""), {});
  assert.deepEqual(await ctx("header", { type: "header", name: "x-api-key" }, "abc"), { "x-api-key": "abc" });
  assert.deepEqual(await ctx("header", { type: "header", name: "authorization", prefix: "Token " }, "abc"), { authorization: "Token abc" });
  assert.deepEqual(await ctx("bearer", { type: "bearer" }, "abc"), { authorization: "Bearer abc" });
  assert.deepEqual(await ctx("basic", { type: "basic" }, "user:pä"), { authorization: `Basic ${btoa("user:pÃ¤")}` });
  await assert.rejects(ctx("basic", { type: "basic" }, "nocolon"), AuthError);
  // 改行入りの値は、値を出さずに断る
  await assert.rejects(ctx("bearer", { type: "bearer" }, "ab\r\nX-Evil: 1"), (e: Error) => e instanceof AuthError && !e.message.includes("Evil"));
});

test("google-sa：サービスアカウントの署名入りトークンで一時トークンを取り、期限まで使い回す。入れ直すと取り直す", async () => {
  const pair = await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  // 今の宣言と同じく、改行を \n の文字で書いた値も受ける
  const sa = JSON.stringify({ client_email: "svc@proj.iam.gserviceaccount.com", private_key: pem(await subtle.exportKey("pkcs8", pair.privateKey)).replace(/\n/g, "\\n") });
  const calls: Request[] = [];
  let now = T0;
  const cache = createTokenCache();
  const fetch = async (r: Request) => {
    calls.push(r.clone());
    return Response.json({ access_token: `tok${calls.length}`, expires_in: 3600 });
  };
  const cfg = { type: "google-sa", scope: "https://www.googleapis.com/auth/firebase.messaging" };
  assert.deepEqual(await ctx("google-sa", cfg, sa, { fetch, cache, now: () => now }), { authorization: "Bearer tok1" });
  now += 50 * 60_000;
  assert.deepEqual(await ctx("google-sa", cfg, sa, { fetch, cache, now: () => now }), { authorization: "Bearer tok1" });
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.url, "https://oauth2.googleapis.com/token");
  const form = new URLSearchParams(await calls[0]!.text());
  assert.equal(form.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
  const j = parts(form.get("assertion")!);
  assert.deepEqual(j.header, { alg: "RS256", typ: "JWT" });
  assert.equal(j.claims.iss, "svc@proj.iam.gserviceaccount.com");
  assert.equal(j.claims.scope, cfg.scope);
  assert.equal(j.claims.aud, "https://oauth2.googleapis.com/token");
  assert.equal(j.claims.exp - j.claims.iat, 3600);
  assert.ok(await subtle.verify("RSASSA-PKCS1-v1_5", pair.publicKey, j.sig, j.input));
  // 期限の手前（残り 5 分）で取り直す
  now += 6 * 60_000;
  assert.deepEqual(await ctx("google-sa", cfg, sa, { fetch, cache, now: () => now }), { authorization: "Bearer tok2" });
  // 入れ直した値では前のトークンを使わない
  const sa2 = JSON.stringify({ ...JSON.parse(sa), client_email: "other@proj.iam.gserviceaccount.com" });
  assert.deepEqual(await ctx("google-sa", cfg, sa2, { fetch, cache, now: () => now }), { authorization: "Bearer tok3" });
  // 相手が断ったときは TOKEN_FAILED（状態番号つき）
  await assert.rejects(ctx("google-sa", cfg, sa, { fetch: async () => new Response("no", { status: 400 }) }), (e: AuthError) => e.code === "TOKEN_FAILED" && e.status === 400);
  await assert.rejects(ctx("google-sa", cfg, "{not json SECRET"), (e: AuthError) => e.code === "BAD_SECRET" && !e.message.includes("SECRET"));
});

test("jwt-es256：今の apns の JSON（APNs）と、設定で書く App Store Connect の形", async () => {
  const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const p8 = pem(await subtle.exportKey("pkcs8", pair.privateKey));
  const cache = createTokenCache();
  const legacy = JSON.stringify({ keyId: "ABC123DEFG", teamId: "TEAM123456", key: p8 });
  const h = await ctx("jwt-es256", { type: "jwt-es256" }, legacy, { cache });
  assert.match(h.authorization!, /^bearer /);
  const j = parts(h.authorization!.slice(7));
  assert.deepEqual(j.header, { alg: "ES256", kid: "ABC123DEFG" });
  assert.deepEqual(j.claims, { iss: "TEAM123456", iat: Math.floor(T0 / 1000) });
  assert.ok(await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pair.publicKey, j.sig, j.input));
  // 50 分のあいだ使い回す
  assert.deepEqual(await ctx("jwt-es256", { type: "jwt-es256" }, legacy, { cache, now: () => T0 + 49 * 60_000 }), h);
  assert.notDeepEqual(await ctx("jwt-es256", { type: "jwt-es256" }, legacy, { cache, now: () => T0 + 51 * 60_000 }), h);

  // 設定で発行者・秘密鍵の ID・相手を書く（値は .p8 の PEM だけ）
  const cfg = { type: "jwt-es256", iss: "57246542-96fe-1a63-e053-0824d011072a", kid: "2X9R4HXF34", aud: "appstoreconnect-v1", typ: "JWT", ttlSec: 1200, scheme: "Bearer" };
  const a = await ctx("jwt-es256", cfg, p8);
  assert.match(a.authorization!, /^Bearer /);
  const k = parts(a.authorization!.slice(7));
  assert.deepEqual(k.header, { alg: "ES256", kid: "2X9R4HXF34", typ: "JWT" });
  assert.equal(k.claims.aud, "appstoreconnect-v1");
  assert.equal(k.claims.exp - k.claims.iat, 1200);
  await assert.rejects(ctx("jwt-es256", { type: "jwt-es256" }, p8), (e: AuthError) => e.code === "BAD_SECRET");
  assert.equal(DEFAULT_AUTH_TYPES.get("jwt-es256")!.check!({ type: "jwt-es256", ttlSec: 99999 }), "ttlSec は 60〜3600 の整数です");
});

test("vapid：vapid t=…, k=… を、相手のオリジンを aud にして付ける", async () => {
  const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await subtle.exportKey("jwk", pair.privateKey);
  const pub = toBase64Url(new Uint8Array(await subtle.exportKey("raw", pair.publicKey)));
  const secret = JSON.stringify({ publicKey: pub, privateKey: jwk.d, subject: "mailto:ops@example.com" });
  const h = await ctx("vapid", { type: "vapid" }, secret, { url: "https://fcm.googleapis.com/fcm/send/abc" });
  const m = /^vapid t=([^,]+), k=(.+)$/.exec(h.authorization!);
  assert.ok(m);
  assert.equal(m![2], pub);
  const j = parts(m![1]!);
  assert.deepEqual(j.header, { typ: "JWT", alg: "ES256" });
  assert.equal(j.claims.aud, "https://fcm.googleapis.com");
  assert.equal(j.claims.sub, "mailto:ops@example.com");
  assert.equal(j.claims.exp, Math.floor(T0 / 1000) + 12 * 3600);
  assert.ok(await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pair.publicKey, j.sig, j.input));
  await assert.rejects(ctx("vapid", { type: "vapid" }, JSON.stringify({ publicKey: pub, privateKey: jwk.d, subject: "nope" })), AuthError);
});

test("oauth-refresh：リフレッシュトークンで一時トークンを取り、入れ替え型の新しい値はこの部品の中だけで覚える", async () => {
  const forms: URLSearchParams[] = [];
  const auths: (string | null)[] = [];
  let now = T0;
  const cache = createTokenCache();
  const fetch = async (r: Request) => {
    forms.push(new URLSearchParams(await r.text()));
    auths.push(r.headers.get("authorization"));
    return Response.json({ access_token: `at${forms.length}`, expires_in: 600, refresh_token: `rt${forms.length + 1}` });
  };
  const cfg = { type: "oauth-refresh", tokenUrl: "https://auth.example.com/token", clientAuth: "basic" };
  const secret = JSON.stringify({ refresh_token: "rt1", client_id: "cid", client_secret: "cs" });
  assert.deepEqual(await ctx("oauth-refresh", cfg, secret, { fetch, cache, now: () => now }), { authorization: "Bearer at1" });
  assert.equal(forms[0]!.get("grant_type"), "refresh_token");
  assert.equal(forms[0]!.get("refresh_token"), "rt1");
  assert.equal(forms[0]!.get("client_id"), null);
  assert.equal(auths[0], `Basic ${btoa("cid:cs")}`);
  now += 301_000;
  assert.deepEqual(await ctx("oauth-refresh", cfg, secret, { fetch, cache, now: () => now }), { authorization: "Bearer at2" });
  assert.equal(forms[1]!.get("refresh_token"), "rt2");
  // 本文で送る形（既定）・値がリフレッシュトークンだけの形
  await ctx("oauth-refresh", { type: "oauth-refresh", tokenUrl: "https://auth.example.com/token" }, "plainrt", { fetch });
  assert.equal(forms[2]!.get("refresh_token"), "plainrt");
  assert.equal(DEFAULT_AUTH_TYPES.get("oauth-refresh")!.check!({ type: "oauth-refresh", tokenUrl: "http://a.example.com" }), "tokenUrl は https にしてください");
});
