import { test } from "node:test";
import assert from "node:assert/strict";
import { buildPlugTable, createWebhookHandler, DEFAULT_VERIFY_TYPES, type WebhookDelivery, type WebhookRecord } from "../src/index.ts";

const enc = new TextEncoder();

function verify(type: string, cfg: Record<string, unknown>, secret: string, headers: Record<string, string>, body: string, nowMs: number) {
  return DEFAULT_VERIFY_TYPES.get(type)!.verify({ secret, cfg: { type, key: "env:X", ...cfg }, headers: new Headers(headers), body: enc.encode(body), now: () => nowMs });
}

// Svix 方式の試験の値。秘密は試験の中で組み立てる作り物（本物の形の値をソースに書かない。規格書 第25章）。
// 期待する署名も、公開の説明（docs.svix.com/receiving/verifying-payloads/how-manual）の手順で試験の中で計算する：
// 署名シークレットは接頭辞の後ろを base64 で読んだバイト列にして使う。署名する中身は「番号.時刻.本文」、署名は HMAC-SHA256 の base64 に「v1,」を付けた物。
const SVIX_KEY = enc.encode("lch-test-only-".repeat(2));
const SVIX_PREFIX = ["wh", "sec", "_"].join("");
const SVIX = {
  secret: SVIX_PREFIX + btoa(String.fromCharCode(...SVIX_KEY)),
  body: '{"event_type":"ping","data":{"success":true}}',
  id: "msg_test_1",
  ts: "1731705121",
};

async function svixSign(key: Uint8Array<ArrayBuffer>, id: string, ts: string, body: string): Promise<string> {
  const k = await globalThis.crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", k, enc.encode(`${id}.${ts}.${body}`)));
  return "v1," + btoa(String.fromCharCode(...mac));
}
const SVIX_SIG = await svixSign(SVIX_KEY, SVIX.id, SVIX.ts, SVIX.body);

test("svix：説明書の手順で作った署名で通る。複数の署名のどれかが合えばよい。時刻のずれ・違う署名・違う署名シークレットは断る", async () => {
  const sig = SVIX_SIG;
  const h = { "svix-id": SVIX.id, "svix-timestamp": SVIX.ts, "svix-signature": sig };
  const now = Number(SVIX.ts) * 1000;
  assert.deepEqual(await verify("svix", {}, SVIX.secret, h, SVIX.body, now), { ok: true, deliveryId: SVIX.id, idSigned: true });
  assert.deepEqual(await verify("svix", {}, SVIX.secret, { ...h, "svix-signature": `v1,AAAA v2,xyz ${sig}` }, SVIX.body, now), { ok: true, deliveryId: SVIX.id, idSigned: true });
  // webhook- で始まる名前でも受ける
  assert.equal((await verify("svix", {}, SVIX.secret, { "webhook-id": SVIX.id, "webhook-timestamp": SVIX.ts, "webhook-signature": sig }, SVIX.body, now)).ok, true);
  assert.deepEqual(await verify("svix", {}, SVIX.secret, h, SVIX.body + " ", now), { ok: false, code: "BAD_SIGNATURE" });
  // 別の署名シークレットで作った署名は断る
  const other = await svixSign(enc.encode("lch-test-other-".repeat(2)), SVIX.id, SVIX.ts, SVIX.body);
  assert.deepEqual(await verify("svix", {}, SVIX.secret, { ...h, "svix-signature": other }, SVIX.body, now), { ok: false, code: "BAD_SIGNATURE" });
  assert.deepEqual(await verify("svix", {}, SVIX.secret, h, SVIX.body, now + 301_000), { ok: false, code: "STALE" });
  assert.deepEqual(await verify("svix", {}, SVIX.secret, h, SVIX.body, now - 301_000), { ok: false, code: "STALE" });
  assert.equal((await verify("svix", { toleranceSec: 600 }, SVIX.secret, h, SVIX.body, now + 301_000)).ok, true);
  assert.deepEqual(await verify("svix", {}, SVIX.secret, { "svix-id": SVIX.id }, SVIX.body, now), { ok: false, code: "NO_SIGNATURE" });
});

// GitHub の公開の説明（docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries）の例
const GITHUB = {
  secret: "It's a Secret to Everybody",
  body: "Hello, World!",
  sig: "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
};

test("hmac-sha256：GitHub の公開の例（X-Hub-Signature-256）で通る", async () => {
  const sig = GITHUB.sig;
  const secret = GITHUB.secret;
  const cfg = { idHeader: "x-github-delivery" };
  assert.deepEqual(await verify("hmac-sha256", cfg, secret, { "x-hub-signature-256": sig, "x-github-delivery": "d-1" }, "Hello, World!", 0), { ok: true, deliveryId: "d-1" });
  assert.deepEqual(await verify("hmac-sha256", {}, secret, { "x-hub-signature-256": sig }, "Hello, World?", 0), { ok: false, code: "BAD_SIGNATURE" });
  assert.deepEqual(await verify("hmac-sha256", {}, secret, { "x-hub-signature-256": "sha1=abc" }, "Hello, World!", 0), { ok: false, code: "BAD_SIGNATURE" });
  assert.deepEqual(await verify("hmac-sha256", {}, secret, {}, "Hello, World!", 0), { ok: false, code: "NO_SIGNATURE" });
});

test("受信エンドポイント：/lch/v1/hook/<プラグ名> で署名を確かめ、宣言した形式のエンベロープ（本文なし・len と h）で渡す", async () => {
  const table = buildPlugTable([
    {
      hub: "pleats",
      plugs: {
        resend: {
          id: "plug.resend",
          f: "api.pleats.mail.send",
          hosts: ["api.resend.com"],
          auth: { type: "bearer" },
          key: "env:RESEND_API_KEY",
          webhook: { f: "event.pleats.mail.status", path: "/lch/v1/hook/resend", verify: { type: "svix", key: "env:RESEND_WEBHOOK_SECRET", toleranceSec: 300 } },
        },
      },
    },
  ]);
  const got: WebhookDelivery[] = [];
  const records: WebhookRecord[] = [];
  const secrets: Record<string, string> = { RESEND_WEBHOOK_SECRET: SVIX.secret };
  const handle = createWebhookHandler({
    table,
    co: "c1",
    read: (n) => secrets[n],
    now: () => Number(SVIX.ts) * 1000,
    onWebhook: (d) => {
      got.push(d);
    },
    onRecord: (r) => records.push(r),
  });
  const post = (path: string, headers: Record<string, string> = { "svix-id": SVIX.id, "svix-timestamp": SVIX.ts, "svix-signature": SVIX_SIG }, method = "POST") =>
    handle(new Request(`https://hub.example.com${path}`, { method, headers, ...(method === "POST" ? { body: SVIX.body } : {}) }));

  assert.equal((await post("/lch/v1/hook/other")).status, 404);
  assert.equal((await post("/lch/v1/hook/resend", {}, "GET")).status, 405);
  assert.equal((await post("/lch/v1/hook/resend", { "svix-id": SVIX.id, "svix-timestamp": SVIX.ts, "svix-signature": "v1,AAAA" })).status, 401);
  const ok = await post("/lch/v1/hook/resend");
  assert.equal(ok.status, 202);
  assert.equal(got.length, 1);
  const env = got[0]!.env;
  assert.equal(env.f, "event.pleats.mail.status");
  assert.equal(env.l, "event");
  assert.equal(env.by, "pleats");
  assert.equal(env.b, undefined);
  assert.equal(env.len, enc.encode(SVIX.body).byteLength);
  assert.match(env.h!, /^[0-9a-f]{64}$/);
  assert.deepEqual(got[0]!.json(), { event_type: "ping", data: { success: true } });
  // 同じ配達の送り直しは同じ番号（受け手の重複防止で 1 回にできる）
  await post("/lch/v1/hook/resend");
  assert.equal(got[1]!.env.id, env.id);
  // 署名シークレットが無いときは 503（相手に後で送り直してもらう）
  delete secrets.RESEND_WEBHOOK_SECRET;
  assert.equal((await post("/lch/v1/hook/resend")).status, 503);
  assert.deepEqual(records.map((r) => r.code ?? "ok"), ["NOT_FOUND", "METHOD", "BAD_SIGNATURE", "ok", "ok", "NO_KEY"]);
  assert.ok(!JSON.stringify(records).includes("plJ3nmy"));
  assert.ok(!JSON.stringify(records).includes("event_type"));
});

test("hmac-sha256 のエンベロープの番号は本文のハッシュから作る（署名の外の配達の番号を書き換えた送り直しで、すり抜けさせない）", async () => {
  const table = buildPlugTable([
    { hub: "gh", plugs: { github: { f: "api.gh.repo", hosts: ["api.github.com"], webhook: { f: "event.gh.push", path: "/lch/v1/hook/github", verify: { type: "hmac-sha256", key: "env:GH_HOOK", idHeader: "x-github-delivery" } } } } },
  ]);
  const ids: string[] = [];
  const handle = createWebhookHandler({ table, co: "c1", read: () => GITHUB.secret, now: () => 1, onWebhook: (d) => void ids.push(d.env.id) });
  for (const d of ["d-1", "d-2"]) {
    const r = await handle(new Request("https://hub.example.com/lch/v1/hook/github", { method: "POST", headers: { "x-hub-signature-256": GITHUB.sig, "x-github-delivery": d }, body: GITHUB.body }));
    assert.equal(r.status, 202);
  }
  assert.equal(ids[0], ids[1]);
});
