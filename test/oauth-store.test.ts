import { test } from "node:test";
import assert from "node:assert/strict";
import { type MemoryAppTokenStore, createMemoryAppTokenStore, sha256Hex } from "../src/index.ts";

const P = "11111111-1111-4111-8111-111111111111";
const sha = (s: string) => sha256Hex(s);
const CH = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

async function setup() {
  const clock = { ms: 1_800_000_000_000 };
  const store = createMemoryAppTokenStore({ now: () => clock.ms });
  store.addPerson(P);
  return { clock, store };
}
const issue = async (store: MemoryAppTokenStore, code: string) =>
  store.issueCode({ person: P, client: "c1", redirect: "com.example.a:/cb", challenge: CH, codeSha: await sha(code), ttl: 60 });
const redeem = async (store: MemoryAppTokenStore, code: string, refresh: string, over: object = {}) =>
  store.redeemCode({ codeSha: await sha(code), client: "c1", app: "a", redirect: "com.example.a:/cb", challenge: CH, refreshSha: await sha(refresh), ttl: 3600, ...over });
const rotate = async (store: MemoryAppTokenStore, old: string, next: string, client = "c1") =>
  store.refresh({ refreshSha: await sha(old), client, newSha: await sha(next), ttl: 3600 });

test("台帳（見本）：値は SHA-256（小文字の 16 進）だけ受け取る。形違いは bad_input。同じコードは二度預けられない", async () => {
  const { store } = await setup();
  assert.equal((await store.issueCode({ person: P, client: "c1", redirect: "x:/", challenge: CH, codeSha: "plain-code", ttl: 60 })).code, "bad_input");
  assert.equal((await store.issueCode({ person: P, client: "c1", redirect: "x:/", challenge: CH, codeSha: "A".repeat(64), ttl: 60 })).code, "bad_input", "大文字は受け付けない");
  assert.equal((await store.refresh({ refreshSha: "x", client: "c1", newSha: "y", ttl: 60 })).code, "bad_input");
  assert.equal((await store.revoke({ client: "c1", refreshSha: "x" })).code, "bad_input");
  assert.equal((await issue(store, "c")).code, "ok");
  assert.equal((await issue(store, "c")).code, "bad_input");
});

test("台帳（見本）：いない人・止まっている人には発行しない（no_person）。預けたあとに止まった人も交換できない", async () => {
  const { store } = await setup();
  assert.equal((await store.issueCode({ person: "22222222-2222-4222-8222-222222222222", client: "c1", redirect: "x:/", challenge: CH, codeSha: await sha("a"), ttl: 60 })).code, "no_person");
  await issue(store, "b");
  store.stopPerson(P);
  assert.equal((await issue(store, "c")).code, "no_person");
  assert.equal((await redeem(store, "b", "r1")).code, "no_person");
});

test("台帳（見本）：コードは一度だけ。違う値で試したら使い終わり。再利用は、そのコードで作った接続を失効", async () => {
  const { store } = await setup();
  await issue(store, "c1");
  assert.equal((await redeem(store, "c1", "r0", { client: "other" })).code, "invalid");
  assert.equal((await redeem(store, "c1", "r1")).code, "reuse", "試した時点で使い終わり。正しい値でも通らない");
  await issue(store, "c2");
  const ok = await redeem(store, "c2", "r2");
  assert.equal(ok.code, "ok");
  const grant = ok.code === "ok" ? ok.grant : "";
  assert.ok(store.grantActive(grant));
  assert.equal((await redeem(store, "c2", "r3")).code, "reuse");
  assert.ok(!store.grantActive(grant), "接続が失効した");
  assert.equal((await rotate(store, "r2", "r4")).code, "invalid", "失効した接続は更新できない");
  // 期限切れ・戻り先違い・challenge 違い
  await issue(store, "c3");
  assert.equal((await redeem(store, "c3", "r5", { redirect: "com.example.a:/other" })).code, "invalid");
  await issue(store, "c4");
  assert.equal((await redeem(store, "c4", "r6", { challenge: "A".repeat(43) })).code, "invalid");
});

test("台帳（見本）：コードの期限は ttl 秒（過ぎれば invalid）", async () => {
  const { clock, store } = await setup();
  await issue(store, "c");
  clock.ms += 60_000;
  assert.equal((await redeem(store, "c", "r1")).code, "invalid");
});

test("台帳（見本）：リフレッシュは入れ替わる。使い終えたものが来たら接続の全部を失効。期限は使うたびに延びる", async () => {
  const { clock, store } = await setup();
  await issue(store, "c");
  const first = await redeem(store, "c", "r1");
  assert.equal(first.code, "ok");
  const grant = first.code === "ok" ? first.grant : "";
  assert.deepEqual(await rotate(store, "r1", "r2"), { code: "ok", person: P, grant, app: "a" });
  clock.ms += 3000_000;
  assert.equal((await rotate(store, "r2", "r3")).code, "ok", "r2 は 3000 秒時点でまだ有効");
  clock.ms += 3000_000;
  assert.equal((await rotate(store, "r3", "r4")).code, "ok", "延びている（最初から数えると 6000 秒）");
  assert.equal((await rotate(store, "r1", "rX")).code, "reuse");
  assert.equal((await rotate(store, "r4", "r5")).code, "invalid", "最新のものも失効している");
  assert.equal((await rotate(store, "unknown", "r6")).code, "invalid");
  assert.equal((await store.refresh({ refreshSha: await sha("r4"), client: "c1", newSha: await sha("r4"), ttl: 60 })).code, "bad_input", "同じ値への入れ替えは受け付けない");
});

test("台帳（見本）：別の client のリフレッシュは使えない（接続は失効しない）。失効は接続ごと・知らないものにも ok", async () => {
  const { store } = await setup();
  await issue(store, "c");
  const first = await redeem(store, "c", "r1");
  const g = first.code === "ok" ? first.grant : "";
  assert.equal((await rotate(store, "r1", "r2", "c2")).code, "invalid");
  assert.equal((await rotate(store, "r1", "r2")).code, "ok");
  assert.equal((await store.revoke({ client: "c2", refreshSha: await sha("r2") })).code, "ok");
  assert.ok(store.grantActive(g), "他の client からは失効できない");
  assert.equal((await store.revoke({ client: "c1", grant: g })).code, "ok");
  assert.ok(!store.grantActive(g));
  assert.equal((await store.revoke({ client: "c1", grant: "unknown" })).code, "ok");
  assert.equal((await store.revoke({ client: "c1", refreshSha: await sha("never") })).code, "ok");
});
