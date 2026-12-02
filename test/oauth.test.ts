import { test } from "node:test";
import assert from "node:assert/strict";
import {
  type AppClient,
  type AuthorizeFlow,
  type MemoryAppTokenStore,
  AppTokenConfigError,
  createAppTokenServer,
  createMemoryAppTokenStore,
  createTokenVerifier,
  generateSigningJwk,
  isCodeChallenge,
  isCodeVerifier,
  loadSigningKey,
  parseClients,
  parsePreviousJwks,
  parseTtl,
  pkceChallenge,
  sha256Hex,
  signJwt,
  toBase64Url,
  validRedirectUri,
  verifyOwnJwt,
} from "../src/index.ts";

import { type Rig, APP, ISSUER, PERSON, T0, authorizeUrl, claimsOf, form, getCode, makeRig, verifierOf } from "./oauth-rig.ts";

const redeem = (rig: Rig, code: string, verifier: string, over: Record<string, string> = {}) =>
  rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "authorization_code", client_id: APP.id, code, redirect_uri: APP.redirectUris[0]!, code_verifier: verifier, ...over })));

// ───────────────────────── 形の検査 ─────────────────────────

test("PKCE：S256 の値は RFC 7636 の例と一致する。形の検査（challenge 43 字・verifier 43〜128 字）", async () => {
  assert.equal(await pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  assert.ok(isCodeChallenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
  assert.ok(!isCodeChallenge("short") && !isCodeChallenge(undefined) && !isCodeChallenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c="));
  assert.ok(isCodeVerifier("a".repeat(43)) && isCodeVerifier("a".repeat(128)) && isCodeVerifier("a-._~".repeat(9)));
  assert.ok(!isCodeVerifier("a".repeat(42)) && !isCodeVerifier("a".repeat(129)) && !isCodeVerifier("a".repeat(42) + " "));
});

test("戻り先：https か逆ドメインのスキームだけ。http・javascript・フラグメント・認証情報・ドットなしは登録できない", () => {
  for (const ok of ["https://hw.example/cb", "com.example.app:/cb", "com.example.app://cb", "https://hw.example/a?b=1"]) assert.ok(validRedirectUri(ok), ok);
  for (const ng of ["http://hw.example/cb", "javascript:alert(1)", "data:text/html,x", "myapp:/cb", "https://u:p@hw.example/cb", "https://hw.example/cb#x", "", "x".repeat(513), "com.example.app:/cb#f", "file:///a", 5, null]) {
    assert.ok(!validRedirectUri(ng as unknown), String(ng));
  }
});

test("アプリの登録：1 件でも不正・重複・空・上限超えなら全体を断る", () => {
  const ok = { client_id: "a-1", app: "a", aud: "a", redirect_uris: ["com.example.a:/cb"] };
  assert.equal(parseClients(JSON.stringify([ok]))?.length, 1);
  assert.deepEqual(parseClients(JSON.stringify([ok]))?.[0], { id: "a-1", app: "a", aud: "a", redirectUris: ["com.example.a:/cb"] });
  const bad = (o: object) => parseClients(JSON.stringify([ok, { ...ok, client_id: "b-2", ...o }]));
  assert.equal(bad({}) !== null, true);
  assert.equal(bad({ client_id: "A B" }), null);
  assert.equal(bad({ client_id: "a-1" }), null);
  assert.equal(bad({ app: "X" }), null);
  assert.equal(bad({ aud: "" }), null);
  assert.equal(bad({ redirect_uris: [] }), null);
  assert.equal(bad({ redirect_uris: ["http://x/cb"] }), null);
  assert.equal(bad({ redirect_uris: Array(11).fill("com.example.a:/cb") }), null);
  assert.equal(parseClients("[]"), null);
  assert.equal(parseClients("{"), null);
  assert.equal(parseClients(undefined), null);
  assert.equal(parseClients(JSON.stringify(Array.from({ length: 51 }, (_, i) => ({ ...ok, client_id: `c${i}` })))), null);
});

test("有効期間の設定：アクセスは 1 時間を超えられない。範囲外・不正は null", () => {
  assert.equal(parseTtl(undefined, 3600, 60, 3600), 3600);
  assert.equal(parseTtl("", 3600, 60, 3600), 3600);
  assert.equal(parseTtl("600", 3600, 60, 3600), 600);
  assert.equal(parseTtl("3601", 3600, 60, 3600), null);
  assert.equal(parseTtl("59", 3600, 60, 3600), null);
  assert.equal(parseTtl("1e3", 3600, 60, 3600), null);
  assert.equal(parseTtl("-5", 3600, 60, 3600), null);
});

test("設定が足りない・壊れている出す側は作れない（何も出さない）", async () => {
  const rig = await makeRig();
  const base = { issuer: ISSUER, clients: [APP], signingKey: (await loadSigningKey(rig.jwkJson))!, store: rig.store, hooks: { person: async () => null, startLogin: async () => new Response() } };
  createAppTokenServer(base);
  assert.throws(() => createAppTokenServer({ ...base, issuer: "http://account.example" }), AppTokenConfigError);
  assert.throws(() => createAppTokenServer({ ...base, issuer: "https://account.example/" }), AppTokenConfigError);
  assert.throws(() => createAppTokenServer({ ...base, clients: [] }), AppTokenConfigError);
  assert.throws(() => createAppTokenServer({ ...base, ttl: { access: 3601 } }), AppTokenConfigError);
  assert.throws(() => createAppTokenServer({ ...base, ttl: { code: 601 } }), AppTokenConfigError);
  assert.throws(() => createAppTokenServer({ ...base, previousKeys: [base.signingKey.publicJwk] }), AppTokenConfigError);
  assert.equal(await loadSigningKey(undefined), null);
  assert.equal(await loadSigningKey("{}"), null);
  const pub = JSON.parse(rig.jwkJson);
  delete pub.d;
  assert.equal(await loadSigningKey(JSON.stringify(pub)), null, "d の無いキーは署名に使えない");
  assert.equal(await loadSigningKey(JSON.stringify({ ...JSON.parse(rig.jwkJson), kid: undefined })), null, "kid が無ければ断る");
  assert.equal(await loadSigningKey(JSON.stringify({ ...JSON.parse(rig.jwkJson), crv: "P-384" })), null);
});

// ───────────────────────── 認可 ─────────────────────────

test("認可：登録外の client_id・redirect_uri は、戻り先へ返さず 400（コードも出さない）", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  for (const over of [{ client_id: "nope" }, { redirect_uri: "com.example.heavyworker:/cb2" }, { redirect_uri: "com.example.heavyworker:/cb/" }, { redirect_uri: null }, { client_id: null }]) {
    const res = await rig.server.authorize(new Request(await authorizeUrl(v, over)));
    assert.equal(res.status, 400, JSON.stringify(over));
    assert.equal(res.headers.get("location"), null);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(((await res.json()) as { error: string }).error, "invalid_request");
  }
});

test("認可：PKCE は S256 だけ。plain・challenge なし・形違い・response_type 違いは、戻り先へエラーで返す（state・iss つき）", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  const cases: [Record<string, string | null | undefined>, string][] = [
    [{ code_challenge_method: "plain" }, "invalid_request"],
    [{ code_challenge_method: null }, "invalid_request"],
    [{ code_challenge: null }, "invalid_request"],
    [{ code_challenge: "abc" }, "invalid_request"],
    [{ response_type: "token" }, "unsupported_response_type"],
    [{ state: "x".repeat(513) }, "invalid_request"],
    [{ state: "a\nb" }, "invalid_request"],
  ];
  for (const [over, error] of cases) {
    const res = await rig.server.authorize(new Request(await authorizeUrl(v, over)));
    assert.equal(res.status, 302, JSON.stringify(over));
    const loc = new URL(res.headers.get("location")!);
    assert.equal(loc.protocol, "com.example.heavyworker:");
    assert.equal(loc.searchParams.get("error"), error);
    assert.equal(loc.searchParams.get("code"), null);
    assert.equal(loc.searchParams.get("iss"), ISSUER);
    if (!over.state) assert.equal(loc.searchParams.get("state"), "st-1");
    else assert.equal(loc.searchParams.get("state"), null, "正しくない state は返さない");
  }
});

test("認可：ログイン済みなら続けてコードを出す。state・iss つき・no-store。台帳に渡るのはコードの SHA-256 だけ", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  const res = await rig.server.authorize(new Request(await authorizeUrl(v)));
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const loc = new URL(res.headers.get("location")!);
  assert.equal(loc.protocol, "com.example.heavyworker:");
  assert.equal(loc.searchParams.get("state"), "st-1");
  assert.equal(loc.searchParams.get("iss"), ISSUER);
  assert.match(loc.searchParams.get("code")!, /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(rig.finished, ["issued"]);
  // 別々の認可は別のコード
  const c2 = await getCode(rig, v);
  assert.notEqual(c2, loc.searchParams.get("code"));
});

test("認可：ログインしていなければログインへ（検証済みの要求を渡す）。戻ったら続けて出す。戻っても未ログインなら access_denied", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  rig.session.person = null;
  const res = await rig.server.authorize(new Request(await authorizeUrl(v)));
  assert.equal(res.headers.get("location"), "/auth/login");
  assert.equal(rig.flows.length, 1);
  const { flow, reason } = rig.flows[0]!;
  assert.equal(reason, "login");
  assert.deepEqual(flow, { client: APP.id, redirect: APP.redirectUris[0], challenge: await pkceChallenge(v), state: "st-1" });
  // ログイン後：預けた要求で続ける。クエリは見ない（差し替えられない）
  rig.session.person = PERSON;
  const cont = await rig.server.authorize(new Request(`${ISSUER}/app/authorize?client_id=evil&redirect_uri=https://evil.example/&code_challenge=x`), { resume: flow });
  const loc = new URL(cont.headers.get("location")!);
  assert.equal(loc.protocol, "com.example.heavyworker:");
  assert.ok(loc.searchParams.get("code"));
  // 戻っても未ログイン
  rig.session.person = null;
  const denied = await rig.server.authorize(new Request(`${ISSUER}/app/authorize`), { resume: flow });
  assert.equal(new URL(denied.headers.get("location")!).searchParams.get("error"), "access_denied");
  assert.deepEqual(rig.finished.slice(-1), ["denied"]);
});

test("認可：prompt=login ならログイン済みでもログインへ。ログインから戻ったときの要求は、登録を引き直して確かめる", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  const res = await rig.server.authorize(new Request(await authorizeUrl(v, { prompt: "login" })));
  assert.equal(res.headers.get("location"), "/auth/login");
  // 預けた要求が登録外（登録が変わった）なら、続きでも出さない
  const bad = await rig.server.authorize(new Request(`${ISSUER}/app/authorize`), { resume: { ...rig.flows[0]!.flow, redirect: "https://evil.example/cb" } });
  assert.equal(bad.status, 400);
});

test("認可：止まっている人はログイン状態を捨ててやり直し（no_person）。戻っても同じなら access_denied。接続の数に上限は無い", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  rig.store.stopPerson(PERSON);
  const res = await rig.server.authorize(new Request(await authorizeUrl(v)));
  assert.equal(res.headers.get("location"), "/auth/login");
  assert.equal(rig.flows[0]!.reason, "no_person");
  const denied = await rig.server.authorize(new Request(`${ISSUER}/app/authorize`), { resume: rig.flows[0]!.flow });
  assert.equal(new URL(denied.headers.get("location")!).searchParams.get("error"), "access_denied");
  assert.deepEqual(rig.finished.slice(-1), ["denied_no_person"]);
  rig.store.addPerson(PERSON);
  for (let i = 0; i < 30; i++) {
    const code = await getCode(rig, v);
    assert.equal((await redeem(rig, code, v)).status, 200, `${i} 本目の接続`);
  }
});

test("認可：台帳に届かなければ temporarily_unavailable で戻す（コードは出さない）", async () => {
  const rig = await makeRig();
  const down = { ...rig.store, issueCode: async () => ({ code: "unreachable" as const }) };
  const sk = (await loadSigningKey(rig.jwkJson))!;
  const server = createAppTokenServer({ issuer: ISSUER, clients: [APP], signingKey: sk, store: down, hooks: { person: async () => PERSON, startLogin: async () => new Response() }, log: (e) => rig.logs.push(e) });
  const loc = new URL((await server.authorize(new Request(await authorizeUrl(verifierOf())))).headers.get("location")!);
  assert.equal(loc.searchParams.get("error"), "temporarily_unavailable");
  assert.equal(loc.searchParams.get("code"), null);
  assert.deepEqual(rig.logs.at(-1), { at: "app_authorize", store: "unreachable" });
});

// ───────────────────────── トークン ─────────────────────────

test("トークン：コードを交換できる。アクセスは ES256 の JWT（1 時間）。createTokenVerifier が受け取る（iss・aud・kid・期限・有効期間の上限）", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  const code = await getCode(rig, v);
  const res = await redeem(rig, code, v);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(res.headers.get("pragma"), "no-cache");
  const body = (await res.json()) as Record<string, unknown>;
  assert.deepEqual(Object.keys(body).sort(), ["access_token", "expires_in", "refresh_token", "token_type"]);
  assert.equal(body.token_type, "Bearer");
  assert.equal(body.expires_in, 3600);
  assert.match(body.refresh_token as string, /^[A-Za-z0-9_-]{43}$/);
  const at = body.access_token as string;
  const h = claimsOf(at, 0), p = claimsOf(at);
  assert.deepEqual(h, { alg: "ES256", typ: "at+jwt", kid: "k1" });
  assert.equal(p.iss, ISSUER);
  assert.equal(p.sub, PERSON);
  assert.equal(p.aud, "heavyworker");
  assert.equal(p.client_id, APP.id);
  assert.equal(p.exp - p.iat, 3600);
  assert.equal(p.iat, T0 / 1000);
  assert.match(p.jti, /^[A-Za-z0-9_-]{16}$/);
  assert.match(p.gid, /^[0-9a-f-]{36}$/);
  // アプリ側のサーバー：公開キーの一覧を渡すだけで検証できる
  const jwks = (await (await rig.fetch(`${ISSUER}/.well-known/jwks.json`)).json()) as { keys: never[] };
  const verifier = createTokenVerifier({ issuer: ISSUER, audience: "heavyworker", jwks: async () => jwks, now: () => rig.clock.ms });
  const r = await verifier.verify(at);
  assert.equal(r.ok, true);
  if (r.ok) assert.equal(r.claims.sub, PERSON);
  // 宛先違い・期限切れは通らない
  const other = createTokenVerifier({ issuer: ISSUER, audience: "other-app", jwks: async () => jwks, now: () => rig.clock.ms });
  assert.equal((await other.verify(at)).ok, false);
  rig.clock.ms += 3601_000 + 31_000;
  assert.equal((await verifier.verify(at)).ok, false);
});

test("トークン：verifier 違い・戻り先違い・client 違い・知らないコード・期限切れは invalid_grant。同じコードの二度目は、接続を失効", async () => {
  const rig = await makeRig({ clients: [APP, { id: "other", app: "other", aud: "other", redirectUris: ["com.example.other:/cb"] }] });
  const v = verifierOf();
  const err = async (res: Response) => ((await res.json()) as { error: string }).error;
  // verifier 違い：試した時点でコードは使い終わり
  let code = await getCode(rig, v);
  assert.equal(await err(await redeem(rig, code, verifierOf())), "invalid_grant");
  assert.equal(await err(await redeem(rig, code, v)), "invalid_grant", "違う値で試したあとは、正しい値でも通らない");
  // 戻り先違い
  code = await getCode(rig, v);
  assert.equal(await err(await redeem(rig, code, v, { redirect_uri: APP.redirectUris[1]! })), "invalid_grant");
  // 登録外の戻り先
  code = await getCode(rig, v);
  assert.equal(await err(await redeem(rig, code, v, { redirect_uri: "https://evil.example/cb" })), "invalid_grant");
  // 別の client が横取りしようとする
  code = await getCode(rig, v);
  assert.equal(await err(await redeem(rig, code, v, { client_id: "other", redirect_uri: "com.example.other:/cb" })), "invalid_grant");
  // 知らないコード・形の違うコード
  assert.equal(await err(await redeem(rig, "A".repeat(43), v)), "invalid_grant");
  assert.equal(await err(await redeem(rig, "short", v)), "invalid_grant");
  // 期限切れ（60 秒）
  code = await getCode(rig, v);
  rig.clock.ms += 61_000;
  assert.equal(await err(await redeem(rig, code, v)), "invalid_grant");
  // 二度目の交換：1 度目で作った接続も失効する
  code = await getCode(rig, v);
  const first = (await (await redeem(rig, code, v)).json()) as { refresh_token: string };
  assert.equal(await err(await redeem(rig, code, v)), "invalid_grant");
  assert.deepEqual(rig.logs.at(-1), { at: "app_token", reuse: "authorization_code" });
  const r = await rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: first.refresh_token })));
  assert.equal(await err(r), "invalid_grant", "コードの再利用で、接続ごと失効している");
});

test("トークン：形の決まり（POST・form だけ・同じ項目の重複は断る・長すぎる本文は読まない・必須項目・知らない grant_type）", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  const code = await getCode(rig, v);
  const base = { grant_type: "authorization_code", client_id: APP.id, code, redirect_uri: APP.redirectUris[0]!, code_verifier: v };
  const post = (init: RequestInit) => rig.server.token(new Request(`${ISSUER}/app/token`, init));
  const err = async (res: Response) => ((await res.json()) as { error: string }).error;
  assert.equal((await rig.server.token(new Request(`${ISSUER}/app/token`))).status, 405);
  assert.equal(await err(await post({ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(base) })), "invalid_request");
  assert.equal(await err(await post(form(base, "&code=again"))), "invalid_request", "同じ項目が 2 回");
  assert.equal(await err(await post(form(base, `&x=${"a".repeat(5000)}`))), "invalid_request", "長すぎる本文");
  assert.equal(await err(await post(form({ ...base, client_id: "nope" }))), "invalid_client");
  assert.equal(await err(await post(form({ ...base, grant_type: "password" }))), "unsupported_grant_type");
  assert.equal(await err(await post(form({ ...base, grant_type: "client_credentials" }))), "unsupported_grant_type");
  for (const drop of ["code", "code_verifier", "redirect_uri"]) {
    const { [drop]: _x, ...rest } = base as Record<string, string>;
    assert.equal(await err(await post(form(rest))), "invalid_request", drop);
  }
  // 短すぎる verifier（43 字未満）は PKCE の形違い
  assert.equal(await err(await post(form({ ...base, code_verifier: "short" }))), "invalid_grant");
  // 応答の no-store はエラーにも付く
  const res = await post(form({ ...base, grant_type: "password" }));
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal((await post(form(base))).status, 200, "ここまでの失敗でコードは使われていない（形の検査で止まる）");
});

test("更新：使うたびに入れ替わる。古いものの再利用は、同じ接続の最新まで全部失効", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  const t1 = (await (await redeem(rig, await getCode(rig, v), v)).json()) as { refresh_token: string; access_token: string };
  const refresh = (rt: string, client = APP.id) => rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: client, refresh_token: rt })));
  const r2 = await refresh(t1.refresh_token);
  assert.equal(r2.status, 200);
  const t2 = (await r2.json()) as { refresh_token: string; access_token: string };
  assert.notEqual(t2.refresh_token, t1.refresh_token);
  assert.notEqual(t2.access_token, t1.access_token);
  const t3 = (await (await refresh(t2.refresh_token)).json()) as { refresh_token: string };
  // t1 を再利用（盗まれたものを使われた）→ 失効
  const reuse = await refresh(t1.refresh_token);
  assert.equal(reuse.status, 400);
  assert.equal(((await reuse.json()) as { error: string }).error, "invalid_grant");
  assert.deepEqual(rig.logs.at(-1), { at: "app_token", reuse: "refresh_token" });
  assert.equal(((await (await refresh(t3.refresh_token)).json()) as { error: string }).error, "invalid_grant", "最新のものも失効している");
  // 別の接続は影響を受けない
  const other = (await (await redeem(rig, await getCode(rig, v), v)).json()) as { refresh_token: string };
  assert.equal((await refresh(other.refresh_token)).status, 200);
});

test("更新：期限は使うたびに延びる（30 日）。期限切れ・形違い・知らない・別の client・止まっている人は invalid_grant。台帳に届かなければ 503（失効にはしない）", async () => {
  const rig = await makeRig({ clients: [APP, { id: "other", app: "other", aud: "other", redirectUris: ["com.example.other:/cb"] }] });
  const v = verifierOf();
  const refresh = (rt: string, client = APP.id) => rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: client, refresh_token: rt })));
  const err = async (res: Response) => ((await res.json()) as { error: string }).error;
  let t = (await (await redeem(rig, await getCode(rig, v), v)).json()) as { refresh_token: string };
  for (let i = 0; i < 3; i++) {
    rig.clock.ms += 20 * 86400_000; // 20 日ごと：延びていなければ 30 日で切れる
    const r = await refresh(t.refresh_token);
    assert.equal(r.status, 200, `${i} 回目`);
    t = (await r.json()) as { refresh_token: string };
  }
  assert.equal(await err(await refresh(t.refresh_token, "other")), "invalid_grant", "別の client では使えない");
  assert.equal(await err(await refresh("short")), "invalid_grant");
  assert.equal(await err(await refresh("A".repeat(43))), "invalid_grant");
  const none = await rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id })));
  assert.equal(await err(none), "invalid_request");
  // 止まっている人
  rig.store.stopPerson(PERSON);
  assert.equal(await err(await refresh(t.refresh_token)), "invalid_grant");
  rig.store.addPerson(PERSON);
  // 台帳に届かない
  const sk = (await loadSigningKey(rig.jwkJson))!;
  const down = createAppTokenServer({ issuer: ISSUER, clients: [APP], signingKey: sk, hooks: { person: async () => null, startLogin: async () => new Response() }, store: { ...rig.store, refresh: async () => ({ code: "unreachable" }), redeemCode: async () => ({ code: "not_configured" }) } });
  for (const body of ([{ grant_type: "refresh_token", client_id: APP.id, refresh_token: t.refresh_token }, { grant_type: "authorization_code", client_id: APP.id, code: "A".repeat(43), redirect_uri: APP.redirectUris[0]!, code_verifier: v }] as Record<string, string>[])) {
    const res = await down.token(new Request(`${ISSUER}/app/token`, form(body)));
    assert.equal(res.status, 503);
    assert.equal(await err(res), "temporarily_unavailable");
  }
  assert.equal((await refresh(t.refresh_token)).status, 200, "届かなかった間に失効にはなっていない");
  // 期限切れ
  const last = (await (await refresh(t.refresh_token)).json().catch(() => ({}))) as { refresh_token?: string };
  void last;
  const x = (await (await redeem(rig, await getCode(rig, v), v)).json()) as { refresh_token: string };
  rig.clock.ms += 31 * 86400_000;
  assert.equal(await err(await refresh(x.refresh_token)), "invalid_grant");
});

test("有効期間の設定：アクセスは短くできる。リフレッシュ・コードの設定が効く", async () => {
  const rig = await makeRig({ ttl: { access: 600, refresh: 3600, code: 10 } });
  const v = verifierOf();
  const code = await getCode(rig, v);
  const body = (await (await redeem(rig, code, v)).json()) as { expires_in: number; refresh_token: string };
  assert.equal(body.expires_in, 600);
  rig.clock.ms += 3601_000;
  const r = await rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: body.refresh_token })));
  assert.equal(r.status, 400, "リフレッシュは 1 時間で切れる");
  const c2 = await getCode(rig, v);
  rig.clock.ms += 11_000;
  assert.equal((await redeem(rig, c2, v)).status, 400, "コードは 10 秒で切れる");
});

// ───────────────────────── 失効・公開キー・メタデータ ─────────────────────────

test("失効：リフレッシュでもアクセストークンでも接続を失効する。知らないトークンにも 200。他の client のトークンでは何も起きない", async () => {
  const rig = await makeRig({ clients: [APP, { id: "other", app: "other", aud: "other", redirectUris: ["com.example.other:/cb"] }] });
  const v = verifierOf();
  const revoke = (o: Record<string, string>) => rig.server.revoke(new Request(`${ISSUER}/app/revoke`, form(o)));
  const refresh = (rt: string) => rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: rt })));
  const mk = async () => (await (await redeem(rig, await getCode(rig, v), v)).json()) as { refresh_token: string; access_token: string };
  // リフレッシュで
  let t = await mk();
  const res = await revoke({ client_id: APP.id, token: t.refresh_token });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal((await refresh(t.refresh_token)).status, 400);
  // アクセストークンで（接続の gid を引く）
  t = await mk();
  assert.equal((await revoke({ client_id: APP.id, token: t.access_token })).status, 200);
  assert.equal((await refresh(t.refresh_token)).status, 400);
  // 他の client のトークンでは失効しない
  t = await mk();
  assert.equal((await revoke({ client_id: "other", token: t.refresh_token })).status, 200);
  assert.equal((await revoke({ client_id: "other", token: t.access_token })).status, 200);
  assert.equal((await refresh(t.refresh_token)).status, 200, "他の client からは失効できない");
  // 知らない・壊れたトークンにも 200
  for (const token of ["A".repeat(43), "x.y.z", "abc", "A".repeat(3000)]) assert.equal((await revoke({ client_id: APP.id, token })).status, 200);
  // 形の決まり
  assert.equal((await revoke({ client_id: "nope", token: "A".repeat(43) })).status, 400);
  assert.equal((await revoke({ client_id: APP.id })).status, 400);
  assert.equal((await rig.server.revoke(new Request(`${ISSUER}/app/revoke`))).status, 405);
  // 台帳に届かなければ 503
  const sk = (await loadSigningKey(rig.jwkJson))!;
  const down = createAppTokenServer({ issuer: ISSUER, clients: [APP], signingKey: sk, hooks: { person: async () => null, startLogin: async () => new Response() }, store: { ...rig.store, revoke: async () => ({ code: "unreachable" }) } });
  assert.equal((await down.revoke(new Request(`${ISSUER}/app/revoke`, form({ client_id: APP.id, token: "A".repeat(43) })))).status, 503);
});

test("失効：偽の署名・期限切れの自分のトークンの扱い（署名が合うものだけが接続を指せる。期限は見ない）", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  const t = (await (await redeem(rig, await getCode(rig, v), v)).json()) as { refresh_token: string; access_token: string };
  // 別のキーで署名した偽のトークン（同じ kid・同じ中身）
  const evil = await loadSigningKey(JSON.stringify((await generateSigningJwk("k1")).privateJwk));
  const claims = claimsOf(t.access_token);
  const forged = await signJwt(evil!, claims);
  const res = await rig.server.revoke(new Request(`${ISSUER}/app/revoke`, form({ client_id: APP.id, token: forged })));
  assert.equal(res.status, 200);
  assert.equal((await rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: t.refresh_token })))).status, 200, "偽のトークンでは失効しない");
  // 期限が切れた自分のトークンでも、接続は失効できる
  rig.clock.ms += 2 * 3600_000;
  const t2 = (await (await rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: (await (await redeem(rig, await getCode(rig, v), v)).json() as { refresh_token: string }).refresh_token })))).json()) as { access_token: string; refresh_token: string };
  rig.clock.ms += 2 * 3600_000;
  await rig.server.revoke(new Request(`${ISSUER}/app/revoke`, form({ client_id: APP.id, token: t2.access_token })));
  assert.equal((await rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: t2.refresh_token })))).status, 400);
});

test("公開キーの一覧：公開してよい値だけ（d なし）。入れ替えの間は前のキーも並べ、前のキーで出したトークンの失効も通る", async () => {
  const old = await generateSigningJwk("k0");
  const rig = await makeRig({ previous: JSON.stringify([{ ...old.privateJwk }]) });
  const res = rig.server.jwks();
  assert.equal(res.headers.get("cache-control"), "public, max-age=300");
  const text = await res.text();
  assert.ok(!text.includes('"d"'), "秘密の値が混ざらない");
  const { keys } = JSON.parse(text) as { keys: { kid: string; alg: string; use: string }[] };
  assert.deepEqual(keys.map((k) => k.kid), ["k1", "k0"]);
  assert.ok(keys.every((k) => k.alg === "ES256" && k.use === "sig"));
  // 前のキーで署名したトークン
  const oldKey = (await loadSigningKey(JSON.stringify(old.privateJwk)))!;
  const v = verifierOf();
  const t = (await (await redeem(rig, await getCode(rig, v), v)).json()) as { refresh_token: string };
  const viaRefresh = (await (await rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: t.refresh_token })))).json()) as { access_token: string };
  const gid = claimsOf(viaRefresh.access_token).gid as string;
  const oldToken = await signJwt(oldKey, { iss: ISSUER, sub: PERSON, aud: "heavyworker", exp: 9e9, iat: 1, client_id: APP.id, gid });
  assert.ok(await verifyOwnJwt(oldToken, keys as never), "前のキーの署名が検証できる");
  assert.equal((await rig.server.revoke(new Request(`${ISSUER}/app/revoke`, form({ client_id: APP.id, token: oldToken })))).status, 200);
  // 秘密の値が混ざった「前のキー」の指定は、d を捨てる。kid が重なれば出さない
  assert.ok(!JSON.stringify(parsePreviousJwks(JSON.stringify([old.privateJwk]))).includes('"d"'));
  assert.equal(parsePreviousJwks(JSON.stringify([old.privateJwk, old.privateJwk])), null);
  assert.equal(parsePreviousJwks("{"), null);
  assert.equal(parsePreviousJwks(JSON.stringify(Array(5).fill(old.privateJwk))), null);
  assert.deepEqual(parsePreviousJwks(undefined), []);
});

test("メタデータ（RFC 8414）：S256 だけ・client 認証なし・iss を返す。道筋の振り分け", async () => {
  const rig = await makeRig();
  const res = rig.server.metadata();
  assert.equal(res.headers.get("cache-control"), "public, max-age=300");
  assert.deepEqual(await res.json(), {
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/app/authorize`,
    token_endpoint: `${ISSUER}/app/token`,
    revocation_endpoint: `${ISSUER}/app/revoke`,
    jwks_uri: `${ISSUER}/.well-known/jwks.json`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    authorization_response_iss_parameter_supported: true,
  });
  assert.equal((await rig.fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).status, 200);
  assert.equal((await rig.fetch(`${ISSUER}/.well-known/oauth-authorization-server`, { method: "POST" })).status, 405);
  assert.equal((await rig.fetch(`${ISSUER}/other`)).status, 404);
  assert.equal(await rig.server.handle(new Request(`${ISSUER}/other`)), null);
  assert.equal((await rig.server.authorize(new Request(`${ISSUER}/app/authorize`, { method: "POST" }))).status, 405);
});

test("トークンの値・キーの値は、記録にもエラーにも出ない", async () => {
  const rig = await makeRig();
  const v = verifierOf();
  const code = await getCode(rig, v);
  const first = await redeem(rig, code, v);
  const t = (await first.json()) as { refresh_token: string; access_token: string };
  await redeem(rig, code, v); // 再利用
  await rig.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: t.refresh_token })));
  const all = JSON.stringify(rig.logs);
  for (const secret of [code, v, t.refresh_token, t.access_token, JSON.parse(rig.jwkJson).d, await sha256Hex(code)]) assert.ok(!all.includes(secret));
  const bad = await (await redeem(rig, code, v)).text();
  for (const secret of [code, v, t.refresh_token, t.access_token]) assert.ok(!bad.includes(secret));
});
