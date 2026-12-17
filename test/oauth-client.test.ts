import { test } from "node:test";
import assert from "node:assert/strict";
import {
  AuthorizationError,
  ReauthRequired,
  TemporaryFailure,
  createAppTokenClient,
  createMemoryTokenStorage,
  type StoredTokens,
  type TokenStorage,
} from "../src/index.ts";
import { type Rig, APP, ISSUER, makeRig } from "./oauth-rig.ts";

function setup(rig: Rig, over: { storage?: TokenStorage; fetch?: typeof fetch } = {}) {
  const storage = over.storage ?? createMemoryTokenStorage();
  const client = createAppTokenClient({ issuer: ISSUER, clientId: APP.id, redirectUri: APP.redirectUris[0]!, storage, fetch: over.fetch ?? rig.fetch, now: () => rig.clock.ms });
  return { storage, client };
}

/** 認可の URL を、出す側にそのまま渡して、戻り先の URL を受け取る（システムのブラウザの代わり） */
async function browse(rig: Rig, url: string): Promise<string> {
  const res = await rig.server.authorize(new Request(url));
  assert.equal(res.status, 302);
  return res.headers.get("location")!;
}

test("クライアント：認可 → 戻り先 → 交換で、トークンが保存される。PKCE（S256）・state が付く", async () => {
  const rig = await makeRig();
  const { client, storage } = setup(rig);
  const pending = await client.startAuthorization();
  const u = new URL(pending.url);
  assert.equal(u.origin + u.pathname, `${ISSUER}/app/authorize`);
  assert.equal(u.searchParams.get("response_type"), "code");
  assert.equal(u.searchParams.get("code_challenge_method"), "S256");
  assert.equal(u.searchParams.get("client_id"), APP.id);
  assert.equal(u.searchParams.get("redirect_uri"), APP.redirectUris[0]);
  assert.equal(u.searchParams.get("state"), pending.state);
  assert.ok(pending.verifier.length >= 43 && pending.verifier.length <= 128);
  assert.ok(!pending.url.includes(pending.verifier), "verifier は URL に入れない");
  await client.finishAuthorization(pending, await browse(rig, pending.url));
  const saved = (await storage.get())!;
  assert.ok(saved.accessToken && saved.refreshToken);
  assert.equal(saved.expiresAt, rig.clock.ms + 3600_000);
  assert.equal(await client.accessToken(), saved.accessToken);
  // 毎回別の verifier・state
  const again = await client.startAuthorization({ forceLogin: true });
  assert.notEqual(again.verifier, pending.verifier);
  assert.notEqual(again.state, pending.state);
  assert.equal(new URL(again.url).searchParams.get("prompt"), "login");
});

test("クライアント：state・iss が合わない戻り・エラーの付いた戻り・コードなしは、交換せずに断る", async () => {
  const rig = await makeRig();
  const { client, storage } = setup(rig);
  const pending = await client.startAuthorization();
  const back = new URL(await browse(rig, pending.url));
  let calls = 0;
  const counting = ((i: RequestInfo | URL, init?: RequestInit) => (calls++, rig.fetch(i, init))) as typeof fetch;
  const c2 = setup(rig, { storage, fetch: counting }).client;
  const mod = (k: string, v: string | null) => {
    const u = new URL(back);
    if (v === null) u.searchParams.delete(k);
    else u.searchParams.set(k, v);
    return u.toString();
  };
  const reason = async (url: string) => {
    try {
      await c2.finishAuthorization(pending, url);
    } catch (e) {
      assert.ok(e instanceof AuthorizationError);
      return e.reason;
    }
    return "ok";
  };
  assert.equal(await reason(mod("state", "other")), "state_mismatch");
  assert.equal(await reason(mod("state", null)), "state_mismatch");
  assert.equal(await reason(mod("iss", "https://evil.example")), "iss_mismatch");
  assert.equal(await reason(mod("iss", null)), "iss_mismatch");
  assert.equal(await reason(mod("code", null)), "no_code");
  assert.equal(await reason("not a url"), "invalid_callback");
  const denied = new URL(back);
  denied.searchParams.delete("code");
  denied.searchParams.set("error", "access_denied");
  assert.equal(await reason(denied.toString()), "access_denied");
  assert.equal(calls, 0, "交換は一度も送っていない");
  assert.equal(await storage.get(), null);
  assert.equal(await reason(back.toString()), "ok", "正しい戻りは通る");
});

test("クライアント：期限の 60 秒前から取り直す。リフレッシュは入れ替わり、新しい値が保存される", async () => {
  const rig = await makeRig();
  const { client, storage } = setup(rig);
  const p = await client.startAuthorization();
  await client.finishAuthorization(p, await browse(rig, p.url));
  const first = (await storage.get())!;
  rig.clock.ms += 3600_000 - 61_000;
  assert.equal(await client.accessToken(), first.accessToken, "まだ 60 秒より前");
  rig.clock.ms += 2_000;
  const second = await client.accessToken();
  assert.notEqual(second, first.accessToken);
  const saved = (await storage.get())!;
  assert.notEqual(saved.refreshToken, first.refreshToken);
  assert.equal(saved.accessToken, second);
});

test("クライアント：同時の取り直しは 1 本だけ（並べて送ると接続が失効する）", async () => {
  const rig = await makeRig();
  let tokenCalls = 0;
  const counting = ((i: RequestInfo | URL, init?: RequestInit) => {
    if (String(i).endsWith("/app/token")) tokenCalls++;
    return rig.fetch(i, init);
  }) as typeof fetch;
  const { client, storage } = setup(rig, { fetch: counting });
  const p = await client.startAuthorization();
  await client.finishAuthorization(p, await browse(rig, p.url));
  tokenCalls = 0;
  rig.clock.ms += 3600_000;
  const all = await Promise.all(Array.from({ length: 8 }, () => client.accessToken()));
  assert.equal(tokenCalls, 1);
  assert.equal(new Set(all).size, 1);
  // そのあとも続けて使える（接続は失効していない）
  rig.clock.ms += 3600_000;
  assert.ok(await client.accessToken());
  assert.ok((await storage.get())!.refreshToken);
});

test("クライアント：新しいリフレッシュトークンは、保存が終わってから使う（保存に失敗したら、アクセストークンを返さない）", async () => {
  const rig = await makeRig();
  const mem = createMemoryTokenStorage();
  const order: string[] = [];
  let failSet = false;
  const storage: TokenStorage = {
    get: () => mem.get(),
    clear: () => mem.clear(),
    set: async (t: StoredTokens) => {
      order.push("set");
      if (failSet) throw new Error("保存できない");
      await mem.set(t);
    },
  };
  const { client } = setup(rig, { storage });
  const p = await client.startAuthorization();
  await client.finishAuthorization(p, await browse(rig, p.url));
  const before = (await mem.get())!;
  rig.clock.ms += 3600_000;
  failSet = true;
  await assert.rejects(client.accessToken(), /保存できない/);
  assert.deepEqual(await mem.get(), before, "保存が失敗した間、古い値はそのまま");
  // 出す側はすでに入れ替えている：古いリフレッシュは再利用になる＝ログインからやり直し
  failSet = false;
  await assert.rejects(client.accessToken(), ReauthRequired);
  assert.equal(await mem.get(), null, "再利用を検知されたら、保存を消す");
});

test("クライアント：invalid_grant（失効・期限切れ）なら保存を消して ReauthRequired。届かない・5xx では消さない", async () => {
  const rig = await makeRig();
  const { client, storage } = setup(rig);
  const p = await client.startAuthorization();
  await client.finishAuthorization(p, await browse(rig, p.url));
  const kept = (await storage.get())!;
  rig.clock.ms += 3600_000;
  // 通信の失敗
  const offline = setup(rig, { storage, fetch: (async () => { throw new TypeError("offline"); }) as typeof fetch }).client;
  await assert.rejects(offline.accessToken(), TemporaryFailure);
  const five = setup(rig, { storage, fetch: (async () => new Response("{}", { status: 503 })) as typeof fetch }).client;
  await assert.rejects(five.accessToken(), TemporaryFailure);
  const html = setup(rig, { storage, fetch: (async () => new Response("<html>", { status: 502 })) as typeof fetch }).client;
  await assert.rejects(html.accessToken(), TemporaryFailure);
  const odd = setup(rig, { storage, fetch: (async () => new Response(JSON.stringify({ access_token: "x" }), { status: 200 })) as typeof fetch }).client;
  await assert.rejects(odd.accessToken(), TemporaryFailure, "形の違う成功の応答は保存しない");
  assert.deepEqual(await storage.get(), kept, "消えていない");
  // 失効（アプリの signOut ではなく、出す側で失効）
  rig.store.stopPerson((await import("./oauth-rig.ts")).PERSON);
  await assert.rejects(client.accessToken(), ReauthRequired);
  assert.equal(await storage.get(), null);
  await assert.rejects(client.accessToken(), ReauthRequired, "保存が無ければ ReauthRequired");
});

test("クライアント：signOut は失効を呼んでから消す。呼べなくても消す。失効した接続はもう取り直せない", async () => {
  const rig = await makeRig();
  const { client, storage } = setup(rig);
  const p = await client.startAuthorization();
  await client.finishAuthorization(p, await browse(rig, p.url));
  const old = (await storage.get())!;
  await client.signOut();
  assert.equal(await storage.get(), null);
  const r = await rig.server.token(new Request(`${ISSUER}/app/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: `grant_type=refresh_token&client_id=${APP.id}&refresh_token=${old.refreshToken}` }));
  assert.equal(r.status, 400, "出す側でも失効している");
  // 呼べないとき
  const p2 = await client.startAuthorization();
  await client.finishAuthorization(p2, await browse(rig, p2.url));
  const off = setup(rig, { storage, fetch: (async () => { throw new TypeError("offline"); }) as typeof fetch }).client;
  await off.signOut();
  assert.equal(await storage.get(), null, "手元のトークンは必ず消す");
});

test("クライアント：issuer は https だけ（手元の開発の localhost だけ http 可）。トークンの値は例外の文に出ない", async () => {
  const rig = await makeRig();
  const mk = (issuer: string) => createAppTokenClient({ issuer, clientId: APP.id, redirectUri: APP.redirectUris[0]!, storage: createMemoryTokenStorage(), fetch: rig.fetch });
  mk("https://account.example");
  mk("http://localhost:8787");
  mk("http://127.0.0.1:8787");
  for (const bad of ["http://account.example", "https://account.example/path", "ftp://x", "account.example", "https://u:p@account.example", "https://account.example?x=1"]) assert.throws(() => mk(bad), bad);
  const { client, storage } = setup(rig);
  const p = await client.startAuthorization();
  await client.finishAuthorization(p, await browse(rig, p.url));
  const t = (await storage.get())!;
  rig.clock.ms += 3600_000;
  rig.store.stopPerson((await import("./oauth-rig.ts")).PERSON);
  try {
    await client.accessToken();
  } catch (e) {
    const text = String((e as Error).message) + String((e as Error).stack);
    assert.ok(!text.includes(t.refreshToken) && !text.includes(t.accessToken));
  }
});

test("クライアント：redirect: \"error\" を断る fetch（Cloudflare Workers の workerd と同じ）の下でも、ログイン・取り直し・ログアウトが通る", async () => {
  const rig = await makeRig();
  const sent: (RequestRedirect | undefined)[] = [];
  const workerd = ((i: RequestInfo | URL, init?: RequestInit) => {
    sent.push(init?.redirect);
    if (init?.redirect === "error") throw new TypeError('Invalid redirect value, must be one of "follow" or "manual"');
    return rig.fetch(i, init);
  }) as typeof fetch;
  const { client, storage } = setup(rig, { fetch: workerd });
  const p = await client.startAuthorization();
  await client.finishAuthorization(p, await browse(rig, p.url));
  const first = (await storage.get())!;
  rig.clock.ms += 3600_000;
  assert.notEqual(await client.accessToken(), first.accessToken, "取り直せる");
  await client.signOut();
  assert.equal(await storage.get(), null);
  assert.ok(sent.length >= 3 && sent.every((r) => r === "manual"), "出す側への送信はすべて転送を追わない（manual）");
});

test("クライアント：出す側が転送を返したら、ついて行かずに TemporaryFailure。保存は消さない", async () => {
  const rig = await makeRig();
  const { client, storage } = setup(rig);
  const p = await client.startAuthorization();
  await client.finishAuthorization(p, await browse(rig, p.url));
  const kept = (await storage.get())!;
  rig.clock.ms += 3600_000;
  let followed = false;
  const moved = setup(rig, { storage, fetch: (async (i: RequestInfo | URL) => {
    if (String(i).startsWith("https://elsewhere.example")) followed = true;
    return new Response(null, { status: 302, headers: { location: "https://elsewhere.example/app/token" } });
  }) as typeof fetch }).client;
  await assert.rejects(moved.accessToken(), TemporaryFailure);
  const opaque = setup(rig, { storage, fetch: (async () => Object.defineProperty(new Response(null, { status: 200 }), "type", { value: "opaqueredirect" })) as typeof fetch }).client;
  await assert.rejects(opaque.accessToken(), TemporaryFailure, "ブラウザの opaqueredirect も転送として断る");
  assert.equal(followed, false, "転送先へは送らない");
  assert.deepEqual(await storage.get(), kept, "転送では保存を消さない");
});
