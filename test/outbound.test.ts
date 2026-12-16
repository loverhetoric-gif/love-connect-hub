import { test } from "node:test";
import assert from "node:assert/strict";
import {
  buildPlugTable,
  checkPlugs,
  createMemoryLedger,
  createOutbound,
  formatForUrl,
  importSealKey,
  OutboundRefused,
  parseRetryAfter,
  PlugDeclarationError,
  type HubPlugs,
  type OutboundRecord,
} from "../src/index.ts";

const T0 = 1_760_000_000_000;

const HUBS: HubPlugs[] = [
  {
    hub: "pleats",
    plugs: {
      resend: {
        id: "plug.resend",
        f: "api.pleats.mail.send",
        hosts: ["api.resend.com"],
        paths: ["/emails"],
        auth: { type: "bearer" },
        key: "env:RESEND_API_KEY",
        attempts: 3,
        webhook: { f: "event.pleats.mail.status", path: "/lch/v1/hook/resend", verify: { type: "svix", key: "env:RESEND_WEBHOOK_SECRET", toleranceSec: 300 } },
        expires: "2027-06-30",
      },
      push: { f: "api.pleats.push.web", hosts: ["*.notify.windows.com"], auth: "header:x-push-key", key: "env:PUSH_KEY" },
    },
  },
  {
    hub: "transit",
    external: {
      area: { f: "api.transit.area", hosts: ["geoapi.heartrails.com"] },
      navitime: { f: "api.transit.navitime", hosts: ["navitime.p.rapidapi.com"], key: "env:NAVITIME_API_KEY", auth: "header:x-rapidapi-key" },
      fcm: { f: "api.transit.fcm", hosts: ["fcm.googleapis.com"], key: "env:FCM_SA", auth: "google:https://www.googleapis.com/auth/firebase.messaging" },
      apns: { f: "api.transit.apns", hosts: ["api.push.apple.com"], key: "env:APNS_KEY", auth: "apns" },
      vapid: { f: "api.transit.webpush", hosts: ["fcm.googleapis.com", "web.push.apple.com"], key: "env:VAPID_KEY", auth: "vapid" },
      later: "api.transit.later",
    },
  },
];

async function ledgerKey() {
  return importSealKey(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

function rig(over: { fetch?: (r: Request) => Promise<Response>; secrets?: Record<string, string>; off?: string[]; ledger?: boolean } = {}) {
  let now = T0;
  const records: OutboundRecord[] = [];
  const sleeps: number[] = [];
  const seen: Request[] = [];
  const secrets: Record<string, string> = over.secrets ?? { RESEND_API_KEY: "re_secret_value_123", NAVITIME_API_KEY: "nv-secret-xyz", PUSH_KEY: "pk-1" };
  const ledger = createMemoryLedger();
  const key = ledgerKey();
  const make = async () =>
    createOutbound({
      table: buildPlugTable(HUBS),
      co: "c1",
      read: (n) => secrets[n],
      now: () => now,
      off: over.off ?? [],
      sleep: async (ms) => {
        sleeps.push(ms);
        now += ms;
      },
      random: () => 0,
      fetch: async (r) => {
        seen.push(r);
        return over.fetch ? over.fetch(r) : new Response("{}", { status: 200 });
      },
      onRecord: (r) => records.push(r),
      ...(over.ledger === false ? {} : { ledger, ledgerKey: await key }),
    });
  return { key, make, records, sleeps, seen, secrets, ledger, advance: (ms: number) => (now += ms) };
}

test("宣言：今の external の書き方と新しい plugs の書き方を同じ表に組む（認証の型の読み替え）", () => {
  const t = buildPlugTable(HUBS);
  assert.deepEqual(t.routes.get("api.transit.navitime")!.auth, { type: "header", name: "x-rapidapi-key" });
  assert.deepEqual(buildPlugTable([{ hub: "aa", external: { k: { f: "api.aa.k", hosts: ["a.example.com"], key: "env:API_KEY", auth: "header:X-Api-Key" } } }]).routes.get("api.aa.k")!.auth, { type: "header", name: "x-api-key" });
  assert.deepEqual(t.routes.get("api.transit.fcm")!.auth, { type: "google-sa", scope: "https://www.googleapis.com/auth/firebase.messaging" });
  assert.deepEqual(t.routes.get("api.transit.apns")!.auth, { type: "jwt-es256" });
  assert.deepEqual(t.routes.get("api.transit.webpush")!.auth, { type: "vapid" });
  assert.deepEqual(t.routes.get("api.transit.area")!.auth, { type: "none" });
  assert.equal(t.routes.get("api.transit.area")!.attempts, 1);
  assert.equal(t.routes.get("api.pleats.mail.send")!.attempts, 3);
  assert.deepEqual(t.routes.get("api.transit.later")!.hosts, []);
  assert.equal(t.hooks.get("/lch/v1/hook/resend")!.name, "resend");
  assert.ok(t.formats.event!.has("event.pleats.mail.status"));
  // 同じハブの中では宛先が重なってよく、先の宣言が URL からの選びに勝つ
  assert.equal(formatForUrl(t, "https://fcm.googleapis.com/v1/x"), "api.transit.fcm");
  assert.equal(formatForUrl(t, "https://x.notify.windows.com/"), undefined);
});

test("配る前の検査：問題をすべて並べて返す", () => {
  const problems = checkPlugs([
    {
      hub: "aa",
      plugs: {
        one: { f: "api.aa.one", hosts: ["api.example.com"] },
        bad: { f: "api.aa.bad", hosts: ["x.example.com"], auth: { type: "magic" }, key: "env:K1" },
        two: { f: "api.aa.one", hosts: ["b.example.com"] },
        three: { f: "api.aa.three", hosts: ["https://c.example.com"], auth: { type: "bearer" } },
        four: { f: "api.aa.four", hosts: ["d.example.com"], auth: { type: "oauth-refresh", tokenUrl: "http://d.example.com/token" }, key: "env:K4" },
        five: { f: "api.aa.five", hosts: ["e.example.com"], webhook: { f: "event.aa.five", path: "/lch/v1/hook/other", verify: { type: "apple", key: "env:K5" } } },
      },
    },
    { hub: "bb", plugs: { one: { f: "api.bb.one", hosts: ["api.example.com"] }, six: { f: "api.bb.six", hosts: ["api.example.com"] } } },
  ]);
  const codes = problems.map((p) => `${p.hub}/${p.plug}:${p.code}`);
  for (const c of [
    "aa/bad:UNKNOWN_AUTH",
    "aa/two:FORMAT_OVERLAP",
    "aa/three:NOT_HTTPS",
    "aa/three:NO_KEY_REF",
    "aa/four:NOT_HTTPS",
    "aa/five:BAD_HOOK_PATH",
    "aa/five:UNKNOWN_VERIFY",
    "bb/one:NAME_OVERLAP",
    "bb/six:HOST_OVERLAP",
  ]) {
    assert.ok(codes.includes(c), `${c} が無い：${codes.join(", ")}`);
  }
  assert.throws(() => buildPlugTable([{ hub: "aa", plugs: { one: { f: "api.aa.one", auth: "nosuch:x" } } }]), PlugDeclarationError);
  // ほかのハブの形式を名乗れない・形式は api か ai
  assert.ok(checkPlugs([{ hub: "aa", plugs: { x: { f: "api.bb.x" } } }]).some((p) => p.code === "BAD_DECLARATION"));
  assert.ok(checkPlugs([{ hub: "aa", plugs: { x: { f: "record.aa.x" } } }]).some((p) => p.code === "BAD_DECLARATION"));
  assert.deepEqual(checkPlugs(HUBS), []);
});

test("断る順：NOT_DECLARED → HUB_OFF → BAD_URL → HOST_NOT_ALLOWED → NO_KEY", async () => {
  const r = rig({ off: ["transit"], secrets: { RESEND_API_KEY: "k" } });
  const out = await r.make();
  const code = async (f: string, url: string) => {
    try {
      await out.send(f, { url });
      return "SENT";
    } catch (e) {
      assert.ok(e instanceof OutboundRefused);
      return e.code;
    }
  };
  assert.equal(await code("api.pleats.nothing", "https://api.resend.com/emails"), "NOT_DECLARED");
  assert.equal(await code("api.transit.area", "https://geoapi.heartrails.com/"), "HUB_OFF");
  assert.equal(await code("api.pleats.mail.send", "not a url"), "BAD_URL");
  assert.equal(await code("api.pleats.mail.send", "http://api.resend.com/emails"), "HOST_NOT_ALLOWED");
  assert.equal(await code("api.pleats.mail.send", "https://evil.example.com/emails"), "HOST_NOT_ALLOWED");
  assert.equal(await code("api.pleats.mail.send", "https://api.resend.com/domains"), "HOST_NOT_ALLOWED");
  assert.equal(await code("api.pleats.mail.send", "https://api.resend.com/emailsX"), "HOST_NOT_ALLOWED");
  assert.equal(await code("api.pleats.mail.send", "https://user:pw@api.resend.com/emails"), "HOST_NOT_ALLOWED");
  assert.equal(await code("api.pleats.push.web", "https://notify.windows.com/"), "HOST_NOT_ALLOWED");
  assert.equal(await code("api.pleats.push.web", "https://a.notify.windows.com/"), "NO_KEY");
  assert.equal(await code("api.pleats.mail.send", "https://api.resend.com/emails"), "SENT");
  assert.equal(r.seen.length, 1);
  await assert.rejects(out.send("api.pleats.mail.send", { url: "https://api.resend.com/emails/1", method: "GET", body: "x" }), { code: "BAD_URL" });
  assert.equal((await out.allowed("api.pleats.push.web")).ok, false);
  assert.equal((await out.allowed("api.pleats.mail.send")).ok, true);
});

test("エンベロープはホスト＋パスと方法だけ。送り手の認証の見出しは捨て、API キーは認証の型だけが付ける", async () => {
  const r = rig();
  const out = await r.make();
  const res = await out.send("api.pleats.mail.send", {
    url: "https://api.resend.com/emails?token=QUERYSECRET",
    method: "post",
    headers: { Authorization: "Bearer stolen", Cookie: "sid=1", "Proxy-Authorization": "x", Host: "evil.example.com", "content-type": "application/json" },
    body: JSON.stringify({ to: "someone@example.com" }),
    tk: "w-a1B2c3D4",
  });
  assert.equal(res.ok, true);
  const sent = r.seen[0]!;
  assert.equal(sent.headers.get("authorization"), "Bearer re_secret_value_123");
  assert.equal(sent.headers.get("cookie"), null);
  assert.equal(sent.headers.get("proxy-authorization"), null);
  assert.equal(sent.headers.get("host"), null);
  assert.equal(sent.headers.get("content-type"), "application/json");
  assert.equal(sent.redirect, "manual");
  const rec = r.records[0]!;
  assert.equal(rec.ok, true);
  assert.equal(rec.plugId, "plug.resend");
  assert.deepEqual(rec.env!.b, undefined);
  assert.equal(rec.env!.tk, "w-a1B2c3D4");
  const text = JSON.stringify(r.records);
  for (const s of ["re_secret_value_123", "QUERYSECRET", "someone@example.com", "stolen"]) assert.ok(!text.includes(s), s);
  // 社内（c=1）のエンベロープは本文を記録に残さない（len だけ）。中身の m・u はエンベロープの中にある
  assert.equal(rec.env!.c, 1);

  // header 型：宣言した見出しの名前で付けてきた物も捨てる（大文字小文字を問わない）
  await out.send("api.transit.navitime", { url: "https://navitime.p.rapidapi.com/x", headers: { "X-RapidAPI-Key": "caller" } });
  assert.equal(r.seen[1]!.headers.get("x-rapidapi-key"), "nv-secret-xyz");
  assert.equal(r.seen[1]!.headers.get("authorization"), null);
});

test("やり直し：Retry-After を守る。締め切りを越えるなら待たずに台帳へ（notBefore 付き）", async () => {
  let n = 0;
  const r = rig({
    fetch: async () => {
      n++;
      if (n === 1) return new Response("", { status: 503, headers: { "retry-after": "2" } });
      if (n === 2) return new Response("", { status: 429, headers: { "retry-after": "60" } });
      return new Response("{}", { status: 200 });
    },
  });
  const out = await r.make();
  const res = await out.send("api.pleats.mail.send", { url: "https://api.resend.com/emails", method: "POST", body: "{\"a\":1}" });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "DEADLINE");
  assert.ok(r.sleeps[0]! >= 2000, "言われた 2 秒は待つ");
  assert.equal(res.ledgered, res.id);
  const item = (await r.ledger.list())[0]!;
  assert.equal(item.last, "DEADLINE");
  assert.equal(item.status, 429);
  assert.ok(item.notBefore! >= T0 + 60_000);
  assert.ok(!item.sealed.includes("\"a\":1"));
  // notBefore の前は送り直さない
  assert.deepEqual(await out.resendAll(), { sent: 0, failed: 0 });
  r.advance(61_000);
  assert.deepEqual(await out.resendAll(), { sent: 1, failed: 0 });
  assert.equal((await r.ledger.list()).length, 0);
  assert.equal(await r.seen[2]!.text(), "{\"a\":1}");
  assert.equal(r.records.at(-1)!.retryOf, res.id);
});

test("台帳：API キーが無い・違う時は残し、入れ直した後に送り直すと今の API キーで届く", async () => {
  const r = rig({
    secrets: {},
    fetch: async (req) => new Response("", { status: req.headers.get("authorization") === "Bearer good" ? 200 : 401 }),
  });
  const out = await r.make();
  await assert.rejects(out.send("api.pleats.mail.send", { url: "https://api.resend.com/emails", method: "POST", body: new Uint8Array([1, 2, 3]) }), { code: "NO_KEY" });
  const [item] = await r.ledger.list();
  assert.equal(item!.last, "NO_KEY");
  assert.equal(r.records[0]!.ledgered, item!.id);

  r.secrets.RESEND_API_KEY = "bad";
  const again = await out.resend(item!.id);
  assert.equal(again.ok, false);
  assert.equal((await r.ledger.get(item!.id))!.tries, 2);
  assert.equal((await r.ledger.get(item!.id))!.status, 401);

  r.secrets.RESEND_API_KEY = "good";
  const ok = await out.resend(item!.id);
  assert.equal(ok.ok, true);
  assert.equal(await r.ledger.get(item!.id), undefined);
  assert.deepEqual(new Uint8Array(await r.seen.at(-1)!.arrayBuffer()), new Uint8Array([1, 2, 3]));
  assert.deepEqual(await out.resend("nosuch"), { ok: false, id: "nosuch", code: "NOT_FOUND" });
});

test("台帳：ハブが止まっている間は送り直さずに残す。直せない失敗（400）は残さない", async () => {
  const r = rig({ fetch: async () => new Response("", { status: 400 }) });
  const out = await r.make();
  const res = await out.send("api.pleats.mail.send", { url: "https://api.resend.com/emails" });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "NOT_RETRYABLE");
  assert.equal(res.ledgered, undefined);
  assert.equal((await r.ledger.list()).length, 0);
  assert.equal(r.seen.length, 1, "やり直せない失敗は 1 回で止める");

  const r2 = rig({ secrets: {} });
  const out2 = await r2.make();
  await assert.rejects(out2.send("api.pleats.mail.send", { url: "https://api.resend.com/emails" }));
  const id = (await r2.ledger.list())[0]!.id;
  const base = { table: buildPlugTable(HUBS), co: "c1", read: () => "k", now: () => T0, ledger: r2.ledger, fetch: async () => new Response("{}") };
  const off = await createOutbound({ ...base, off: ["pleats"], ledgerKey: await r2.key }).resend(id);
  assert.equal((off as { code: string }).code, "HUB_OFF");
  assert.ok(await r2.ledger.get(id), "ハブが止まっている間は台帳に残す");
  const other = await createOutbound({ ...base, ledgerKey: await ledgerKey() }).resend(id);
  assert.equal((other as { code: string }).code, "NOT_FOUND", "別の台帳のキーでは開けない");
  assert.equal((await createOutbound({ ...base, ledgerKey: await r2.key }).resend(id)).ok, true);
  assert.equal(await r2.ledger.get(id), undefined);
});

test("台帳を使うときは暗号化のキーが必須。Retry-After は秒と HTTP の日付を読む", async () => {
  assert.throws(() => createOutbound({ table: buildPlugTable(HUBS), co: "c1", read: () => undefined, now: () => T0, ledger: createMemoryLedger() }));
  assert.equal(parseRetryAfter("120", T0), 120);
  assert.equal(parseRetryAfter(new Date(T0 + 30_000).toUTCString(), T0), 30);
  assert.equal(parseRetryAfter("soon", T0), undefined);
  assert.equal(parseRetryAfter(null, T0), undefined);
});

test("API キーの値は、形の誤りのエラー・記録に出ない", async () => {
  // 秘密鍵の見出しは実行時に組み立てる（本物の形の値をソースに書かない。規格書 第25章）
  const pemHead = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");
  const secret = `{"client_email":"x@y","private_key":"${pemHead}SUPERSECRETMATERIAL`;
  const r = rig({ secrets: { FCM_SA: secret } });
  const out = await r.make();
  const res = await out.send("api.transit.fcm", { url: "https://fcm.googleapis.com/v1/send", method: "POST", body: "{}" });
  assert.equal(res.ok, false);
  assert.equal(r.seen.length, 0, "認証が付けられない物は送らない");
  assert.equal(r.records[0]!.reason, "AUTH");
  assert.ok(!JSON.stringify(r.records).includes("SUPERSECRET"));
  assert.equal((await r.ledger.list())[0]!.last, "NO_KEY");
});
