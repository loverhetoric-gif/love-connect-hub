// 招待の受け取り用のスコープ（invite_accept）と email_sha256 クレーム。規格書 第18章（Version 2.5.21）
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  type AppClient,
  type AuthorizeFlow,
  APP_SCOPES,
  createAppTokenClient,
  createAppTokenServer,
  createMemoryAppTokenStore,
  generateSigningJwk,
  loadSigningKey,
  parseClients,
} from "../src/index.ts";
import { ISSUER, PERSON, T0, authorizeUrl, claimsOf, form, verifierOf } from "./oauth-rig.ts";

const SHA = "a".repeat(64);
const INVITE_APP: AppClient = { id: "pleats-web", app: "pleats", aud: "pleats", redirectUris: ["https://pleats.example/cb"], scopes: [APP_SCOPES.INVITE_ACCEPT] };
const PLAIN_APP: AppClient = { id: "heavyworker-ios", app: "heavyworker", aud: "heavyworker", redirectUris: ["com.example.heavyworker:/cb"] };

async function rig(emailSha: string | null) {
  const clock = { ms: T0 };
  const store = createMemoryAppTokenStore({ now: () => clock.ms });
  store.addPerson(PERSON);
  const { privateJwk } = await generateSigningJwk("k1");
  const sk = (await loadSigningKey(JSON.stringify(privateJwk)))!;
  const seen: { forceLogin: boolean; scope: string | null }[] = [];
  const flows: AuthorizeFlow[] = [];
  const server = createAppTokenServer({
    issuer: ISSUER,
    clients: [INVITE_APP, PLAIN_APP],
    signingKey: sk,
    store,
    now: () => clock.ms,
    hooks: {
      person: async (_r, o) => {
        seen.push(o);
        if (o.forceLogin) return null;
        return o.scope === APP_SCOPES.INVITE_ACCEPT ? { person: PERSON, emailSha256: emailSha } : PERSON;
      },
      startLogin: async (flow) => {
        flows.push(flow);
        return new Response(null, { status: 302, headers: { location: "/auth/login" } });
      },
    },
  });
  return { server, seen, flows, clock };
}

const url = (verifier: string, client: AppClient, over: Record<string, string | null> = {}) =>
  authorizeUrl(verifier, { client_id: client.id, redirect_uri: client.redirectUris[0]!, ...over });

async function redeem(server: ReturnType<typeof createAppTokenServer>, client: AppClient, code: string, verifier: string) {
  const res = await server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "authorization_code", client_id: client.id, code, redirect_uri: client.redirectUris[0]!, code_verifier: verifier })));
  assert.equal(res.status, 200);
  return (await res.json()) as { access_token: string; refresh_token: string };
}

test("スコープ：ログイン済みでも必ずログインを通す。戻ったら Google が確かめたメールの SHA-256 をクレームに足す（交換の時だけ）", async () => {
  const r = await rig(SHA);
  const v = verifierOf();
  const first = await r.server.authorize(new Request(await url(v, INVITE_APP, { scope: "invite_accept" })));
  assert.equal(first.headers.get("location"), "/auth/login", "今のログイン状態で素通りしない");
  assert.deepEqual(r.seen[0], { forceLogin: true, scope: "invite_accept" });
  assert.equal(r.flows[0]!.scope, "invite_accept", "預ける要求に scope が入る");
  const back = await r.server.authorize(new Request(`${ISSUER}/app/authorize?resume=1`), { resume: r.flows[0]! });
  const code = new URL(back.headers.get("location")!).searchParams.get("code")!;
  assert.ok(code);
  const t = await redeem(r.server, INVITE_APP, code, v);
  const c = claimsOf(t.access_token);
  assert.equal(c.email_sha256, SHA);
  assert.equal(c.sub, PERSON);
  // リフレッシュで出すトークンには付けない
  const rf = await r.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: INVITE_APP.id, refresh_token: t.refresh_token })));
  assert.equal(rf.status, 200);
  assert.equal(claimsOf(((await rf.json()) as { access_token: string }).access_token).email_sha256, undefined);
});

test("スコープ：Google がメールを確かめていない（emailSha256 なし）時は、クレームを足さない", async () => {
  const r = await rig(null);
  const v = verifierOf();
  await r.server.authorize(new Request(await url(v, INVITE_APP, { scope: "invite_accept" })));
  const back = await r.server.authorize(new Request(`${ISSUER}/app/authorize?resume=1`), { resume: r.flows[0]! });
  const code = new URL(back.headers.get("location")!).searchParams.get("code")!;
  assert.equal(claimsOf((await redeem(r.server, INVITE_APP, code, v)).access_token).email_sha256, undefined);
});

test("スコープの無い要求：今までどおり（ログイン済みなら素通り・クレームなし）。形の違う SHA は捨てる", async () => {
  const r = await rig("not-a-sha");
  const v = verifierOf();
  const res = await r.server.authorize(new Request(await url(v, INVITE_APP)));
  const code = new URL(res.headers.get("location")!).searchParams.get("code")!;
  assert.ok(code, "ログイン済みなら続けて出す");
  assert.deepEqual(r.seen[0], { forceLogin: false, scope: null });
  assert.equal(claimsOf((await redeem(r.server, INVITE_APP, code, v)).access_token).email_sha256, undefined);
});

test("スコープ：許していないアプリ・知らない scope は invalid_scope（戻り先へ。state・iss つき）", async () => {
  const r = await rig(SHA);
  for (const [client, scope] of [[PLAIN_APP, "invite_accept"], [INVITE_APP, "openid"]] as const) {
    const res = await r.server.authorize(new Request(await url(verifierOf(), client, { scope })));
    const loc = new URL(res.headers.get("location")!);
    assert.equal(loc.searchParams.get("error"), "invalid_scope");
    assert.equal(loc.searchParams.get("state"), "st-1");
    assert.equal(loc.searchParams.get("iss"), ISSUER);
  }
  assert.equal(r.seen.length, 0, "ログインの判定まで進まない");
});

test("アプリの登録：scopes は決まった名前だけ。無ければ scope を使えない", () => {
  const base = { client_id: "a", app: "a", aud: "a", redirect_uris: ["https://a.example/cb"] };
  assert.deepEqual(parseClients(JSON.stringify([{ ...base, scopes: ["invite_accept"] }]))![0]!.scopes, ["invite_accept"]);
  assert.equal(parseClients(JSON.stringify([base]))![0]!.scopes, undefined);
  assert.equal(parseClients(JSON.stringify([{ ...base, scopes: ["admin"] }])), null);
  assert.equal(parseClients(JSON.stringify([{ ...base, scopes: "invite_accept" }])), null);
});

test("台帳の見本：email_sha256 は交換で 1 回だけ返し、形が違えば預からない", async () => {
  const store = createMemoryAppTokenStore({ now: () => T0 });
  store.addPerson(PERSON);
  const base = { person: PERSON, client: "c", redirect: "https://a.example/cb", challenge: "x".repeat(43), ttl: 60 };
  assert.equal((await store.issueCode({ ...base, codeSha: "1".repeat(64), emailSha256: "bad" })).code, "bad_input");
  assert.equal((await store.issueCode({ ...base, codeSha: "2".repeat(64), emailSha256: SHA })).code, "ok");
  const got = await store.redeemCode({ codeSha: "2".repeat(64), client: "c", app: "c", redirect: base.redirect, challenge: base.challenge, refreshSha: "3".repeat(64), ttl: 60 });
  assert.equal(got.code === "ok" && got.emailSha256, SHA);
});

test("アプリ側：startAuthorization の scope が認可の URL に載る", async () => {
  const c = createAppTokenClient({ issuer: ISSUER, clientId: INVITE_APP.id, redirectUri: INVITE_APP.redirectUris[0]!, storage: { get: async () => null, set: async () => {}, clear: async () => {} } });
  const p = await c.startAuthorization({ scope: "invite_accept" });
  assert.equal(new URL(p.url).searchParams.get("scope"), "invite_accept");
  assert.equal(new URL((await c.startAuthorization()).url).searchParams.get("scope"), null);
});
