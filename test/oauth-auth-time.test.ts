// 本人確認の時刻（auth_time クレーム）。規格書 第18章（Version 2.24.0）
import { test } from "node:test";
import assert from "node:assert/strict";
import { type AppClient, type AuthorizeFlow, type AuthorizePerson, createAppTokenServer, createMemoryAppTokenStore, generateSigningJwk, loadSigningKey, parseClients } from "../src/index.ts";
import { ISSUER, PERSON, T0, authorizeUrl, claimsOf, form, verifierOf } from "./oauth-rig.ts";

const NOW = T0 / 1000;
const APP: AppClient = { id: "pleats-web", app: "pleats", aud: "pleats", redirectUris: ["https://pleats.example/cb"], authTime: true };
const PLAIN: AppClient = { id: "heavyworker-ios", app: "heavyworker", aud: "heavyworker", redirectUris: ["com.example.heavyworker:/cb"] };

async function rig(answer: AuthorizePerson) {
  const store = createMemoryAppTokenStore({ now: () => T0 });
  store.addPerson(PERSON);
  const { privateJwk } = await generateSigningJwk("k1");
  const session = { answer };
  const flows: AuthorizeFlow[] = [];
  const server = createAppTokenServer({
    issuer: ISSUER,
    clients: [APP, PLAIN],
    signingKey: (await loadSigningKey(JSON.stringify(privateJwk)))!,
    store,
    now: () => T0,
    hooks: {
      person: async (_r, o) => (o.forceLogin ? null : session.answer),
      startLogin: async (flow) => {
        flows.push(flow);
        return new Response(null, { status: 302, headers: { location: "/auth/login" } });
      },
    },
  });
  const issue = async (client: AppClient, v: string, resume?: AuthorizeFlow) => {
    const res = await server.authorize(new Request(await authorizeUrl(v, { client_id: client.id, redirect_uri: client.redirectUris[0]! })), resume ? { resume } : {});
    return new URL(res.headers.get("location")!).searchParams.get("code")!;
  };
  const redeem = (client: AppClient, code: string, v: string) =>
    server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "authorization_code", client_id: client.id, code, redirect_uri: client.redirectUris[0]!, code_verifier: v })));
  return { server, session, flows, issue, redeem };
}
const tokens = async (res: Response) => {
  assert.equal(res.status, 200);
  return (await res.json()) as { access_token: string; refresh_token: string };
};

test("許したアプリ：控えた時刻がコードの交換のトークンに付く。リフレッシュでは付かない", async () => {
  const r = await rig({ person: PERSON, authTime: NOW - 100 });
  const v = verifierOf(), code = await r.issue(APP, v);
  assert.match(code, new RegExp(`^[A-Za-z0-9_-]{43}\\.${NOW - 100}$`));
  const t = await tokens(await r.redeem(APP, code, v));
  assert.equal(claimsOf(t.access_token).auth_time, NOW - 100, "要求の時刻ではなく、控えた時刻");
  const rf = await tokens(await r.server.token(new Request(`${ISSUER}/app/token`, form({ grant_type: "refresh_token", client_id: APP.id, refresh_token: t.refresh_token }))));
  assert.equal("auth_time" in claimsOf(rf.access_token), false);
});

test("prompt=login の後に、ログインを通らず続きへ進んでも、前の時刻のまま（使う側が断れる）", async () => {
  const r = await rig({ person: PERSON, authTime: NOW - 5000 });
  const v = verifierOf();
  const first = await r.server.authorize(new Request(await authorizeUrl(v, { client_id: APP.id, redirect_uri: APP.redirectUris[0]!, prompt: "login" })));
  assert.equal(first.headers.get("location"), "/auth/login");
  const t = await tokens(await r.redeem(APP, await r.issue(APP, v, r.flows[0]!), v));
  assert.equal(claimsOf(t.access_token).auth_time, NOW - 5000);
});

test("コードの時刻を書き換える・外す・足すと invalid_grant", async () => {
  const r = await rig({ person: PERSON, authTime: NOW - 5000 });
  const v = verifierOf();
  for (const forge of [(c: string) => c.replace(/\.\d+$/, `.${NOW}`), (c: string) => c.slice(0, 43), (c: string) => `${c}0`, (c: string) => `${c}.1`]) {
    const res = await r.redeem(APP, forge(await r.issue(APP, v)), v);
    assert.equal(res.status, 400);
    assert.equal(((await res.json()) as { error: string }).error, "invalid_grant");
  }
  r.session.answer = PERSON;
  const plain = await r.issue(APP, v);
  assert.equal(plain.length, 43);
  assert.equal((await r.redeem(APP, `${plain}.${NOW}`, v)).status, 400, "時刻の無いコードに足しても通らない");
});

test("時刻が無い・形が違う・先の時刻（ずれ 5 秒を超える）は、付けずに出す", async () => {
  for (const answer of [PERSON, { person: PERSON }, ...[null, 0, -1, 1.5, Number.NaN, NOW + 6, "1800000000" as unknown as number].map((authTime) => ({ person: PERSON, authTime }))] as AuthorizePerson[]) {
    const r = await rig(answer);
    const v = verifierOf(), code = await r.issue(APP, v);
    assert.equal(code.length, 43, JSON.stringify(answer));
    assert.equal("auth_time" in claimsOf((await tokens(await r.redeem(APP, code, v))).access_token), false);
  }
});

test("許していないアプリ：コードもトークンも今までどおり", async () => {
  const r = await rig({ person: PERSON, authTime: NOW });
  const v = verifierOf(), code = await r.issue(PLAIN, v);
  assert.equal(code.length, 43);
  assert.deepEqual(Object.keys(claimsOf((await tokens(await r.redeem(PLAIN, code, v))).access_token)).sort(), ["aud", "client_id", "exp", "gid", "iat", "iss", "jti", "sub"]);
});

test("アプリの登録：auth_time は真偽値だけ", () => {
  const base = { client_id: "a", app: "a", aud: "a", redirect_uris: ["https://a.example/cb"] };
  assert.equal(parseClients(JSON.stringify([{ ...base, auth_time: true }]))![0]!.authTime, true);
  assert.equal(parseClients(JSON.stringify([{ ...base, auth_time: false }]))![0]!.authTime, undefined);
  assert.equal(parseClients(JSON.stringify([base]))![0]!.authTime, undefined);
  assert.equal(parseClients(JSON.stringify([{ ...base, auth_time: "true" }])), null);
});
