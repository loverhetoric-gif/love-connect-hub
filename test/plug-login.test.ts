// 保管庫（vault:名前）・ログイン情報（keyKind: 'login'）・認証の型 form-login・秘密欄へ書き込むプラグ（secretBody）の試験（規格書 第25章）
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  buildPlugTable,
  checkPlugs,
  createMemoryLedger,
  createMemoryStops,
  createOutbound,
  createTokenCache,
  DEFAULT_AUTH_TYPES,
  importSealKey,
  openBodyText,
  parseLogin,
  type HubPlugs,
  type OutboundNotice,
  type OutboundRecord,
  type PlugDecl,
} from "../src/index.ts";

const T0 = 1_760_000_000_000;

// HeavyWorker の kind: login の値の形（creds.js の packFields）。試験用の作り物の値
const LOGIN = JSON.stringify({ __hw_fields: 1, email: "ops@example.com", password: "pw-test-1", company_code: "C123" });

const FORM: PlugDecl = {
  id: "plug.console",
  f: "api.heavyworker.console.call",
  hosts: ["console.example.com"],
  auth: { type: "form-login", login: { url: "https://console.example.com/login", fields: { id: "email", password: "password", company_code: "company" }, session: "cookie" } },
  key: "vault:CONSOLE_LOGIN",
  keyKind: "login",
  attempts: 2,
};

const codes = (hubs: HubPlugs[]) => checkPlugs(hubs).map((p) => p.code);

test("vault:名前 は HeavyWorker のプラグだけが使える。ほかのハブは checkPlugs で断る", () => {
  assert.deepEqual(codes([{ hub: "heavyworker", plugs: { console: FORM } }]), []);
  const p = checkPlugs([{ hub: "pleats", plugs: { mail: { f: "api.pleats.mail.send", hosts: ["api.resend.com"], auth: { type: "bearer" }, key: "vault:RESEND_API_KEY" } } }]);
  assert.deepEqual(p.map((x) => x.code), ["VAULT_NOT_ALLOWED"]);
  assert.equal(p[0]!.plug, "mail");
  // 使えるハブは呼ぶ側が変えられる（既定は heavyworker だけ）
  assert.deepEqual(checkPlugs([{ hub: "pleats", plugs: { mail: { f: "api.pleats.mail.send", hosts: ["api.resend.com"], auth: { type: "bearer" }, key: "vault:RESEND_API_KEY" } } }], { vaultHubs: new Set(["pleats"]) }), []);
  assert.deepEqual(codes([{ hub: "heavyworker", plugs: { x: { f: "api.heavyworker.x", hosts: ["a.example.com"], auth: { type: "bearer" }, key: "vault:lower" } } }]), ["BAD_DECLARATION"]);
});

test("keyKind と form-login の宣言の検査：login と一緒・ログイン画面は https で hosts の中", () => {
  const one = (d: Partial<PlugDecl>) => codes([{ hub: "heavyworker", plugs: { console: { ...FORM, ...d } as PlugDecl } }]);
  assert.deepEqual(one({ keyKind: undefined }), ["BAD_DECLARATION"]);
  assert.deepEqual(one({ keyKind: "apikey" }), ["BAD_DECLARATION"]);
  assert.deepEqual(one({ hosts: ["api.example.com"] }), ["BAD_DECLARATION"]);
  assert.deepEqual(one({ auth: { type: "form-login", login: { url: "http://console.example.com/login", fields: { id: "email", password: "password" }, session: "cookie" } } }), ["NOT_HTTPS"]);
  assert.deepEqual(one({ auth: { type: "form-login", login: { url: "https://console.example.com/login", fields: { id: "email" }, session: "cookie" } } }), ["BAD_DECLARATION"]);
  assert.deepEqual(one({ auth: { type: "form-login", login: { url: "https://console.example.com/login", fields: { id: "email", password: "password" }, session: "jwt" } } }), ["BAD_DECLARATION"]);
  assert.deepEqual(one({ secretBody: "yes" as unknown as boolean }), ["BAD_DECLARATION"]);
  // ログイン情報を読めるのは basic と form-login だけ
  assert.deepEqual(one({ auth: { type: "basic" } }), []);
  assert.deepEqual(one({ auth: { type: "bearer" } }), ["BAD_DECLARATION"]);
  // *.名前 の宛先も、ログイン画面のホストに当たれば通る
  assert.deepEqual(one({ hosts: ["*.example.com"] }), []);
});

test("Rhetoric Studio（#43）が渡す形（ハブごとの並び。keyKind・secretBody・vault: を含む）を読む", () => {
  // Studio の toHubPlugs と同じ組み立て（hub・note・keyExpires を外し、keyExpires は expires に読み替える）
  const ledger = [
    { id: "plug.console", hub: "heavyworker", note: "管理画面", keyExpires: "2027-01-31", ...FORM },
    { id: "plug.ghsecret", hub: "heavyworker", f: "api.heavyworker.github.secret", hosts: ["api.github.com"], paths: ["/repos"], auth: { type: "bearer" }, key: "vault:GITHUB_TOKEN", secretBody: true },
  ];
  const hubs = new Map<string, HubPlugs & { plugs: Record<string, PlugDecl> }>();
  for (const p of ledger) {
    const { hub, note: _note, keyExpires, ...decl } = structuredClone(p) as PlugDecl & { hub: string; note?: string; keyExpires?: string };
    const d = decl as PlugDecl & { expires?: string };
    if (keyExpires) d.expires = keyExpires;
    if (!hubs.has(hub)) hubs.set(hub, { hub, plugs: {} });
    hubs.get(hub)!.plugs[p.id.replace(/^plug\./, "")] = d;
  }
  assert.deepEqual(checkPlugs([...hubs.values()]), []);
  const t = buildPlugTable([...hubs.values()]);
  assert.equal(t.routes.get("api.heavyworker.console.call")!.keyKind, "login");
  assert.equal(t.routes.get("api.heavyworker.github.secret")!.secretBody, true);
  assert.equal(t.routes.get("api.heavyworker.github.secret")!.keyKind, "apikey");
});

test("ログイン情報の値：HeavyWorker の管理用の項目（__hw_fields・旧名 __hge_fields）を読み飛ばし、ID とパスワードを別名でも読む。basic にも使える", async () => {
  const l = parseLogin(LOGIN);
  assert.equal(l.id, "ops@example.com");
  assert.equal(l.password, "pw-test-1");
  assert.equal(l.fields.company_code, "C123");
  assert.equal("__hw_fields" in l.fields, false);
  assert.equal(parseLogin(JSON.stringify({ __hge_fields: 1, user: "u1", pass: "p1" })).id, "u1");
  assert.throws(() => parseLogin(JSON.stringify({ __hw_fields: 1, email: "a@example.com" })), /ID かパスワード/);
  assert.throws(() => parseLogin("not json pw-test-1"), (e: Error) => !e.message.includes("pw-test-1"));
  const h = await DEFAULT_AUTH_TYPES.get("basic")!.headers({ secret: LOGIN, keyKind: "login", cfg: { type: "basic" }, url: new URL("https://a.example.com/"), now: () => T0, fetch: async () => new Response(""), cache: createTokenCache() });
  assert.deepEqual(h, { authorization: `Basic ${btoa("ops@example.com:pw-test-1")}` });
});

interface Site {
  logins: Request[];
  calls: Request[];
  /** ログイン画面の答え（既定は 302 と Cookie 2 つ） */
  login?: (n: number) => Response;
  /** API の答え（既定は、今のセッションの Cookie が付いていれば 200） */
  api?: (r: Request, n: number) => Response;
}

function site(over: Partial<Site> = {}): Site & { fetch: (r: Request) => Promise<Response> } {
  const s: Site & { fetch: (r: Request) => Promise<Response> } = {
    logins: [],
    calls: [],
    ...over,
    async fetch(r: Request) {
      if (new URL(r.url).pathname === "/login") {
        s.logins.push(r);
        const n = s.logins.length;
        if (s.login) return s.login(n);
        const h = new Headers({ location: "/home" });
        h.append("set-cookie", `sid=s${n}; Path=/; HttpOnly; Secure`);
        h.append("set-cookie", `csrf=c${n}; Path=/`);
        return new Response(null, { status: 302, headers: h });
      }
      s.calls.push(r);
      if (s.api) return s.api(r, s.calls.length);
      return new Response("{}", { status: 200 });
    },
  };
  return s;
}

async function rig(fetch: (r: Request) => Promise<Response>, over: { vault?: boolean; secretBody?: boolean; refill?: Parameters<typeof createOutbound>[0]["refill"] } = {}) {
  const records: OutboundRecord[] = [];
  const notices: OutboundNotice[] = [];
  const ledger = createMemoryLedger();
  const stops = createMemoryStops();
  const ledgerKey = await importSealKey(globalThis.crypto.getRandomValues(new Uint8Array(32)));
  const vaultReads: string[] = [];
  const table = buildPlugTable([
    {
      hub: "heavyworker",
      plugs: {
        console: FORM,
        ghsecret: { f: "api.heavyworker.github.secret", hosts: ["api.github.com"], auth: { type: "bearer" }, key: "vault:GITHUB_TOKEN", secretBody: over.secretBody ?? true, attempts: 1 },
      },
    },
  ]);
  const make = () =>
    createOutbound({
      table,
      co: "c1",
      read: () => undefined,
      ...(over.vault === false
        ? {}
        : {
            vault: async (n: string) => {
              vaultReads.push(n);
              return n === "CONSOLE_LOGIN" ? LOGIN : n === "GITHUB_TOKEN" ? "ghp-test-token" : undefined;
            },
          }),
      now: () => T0,
      sleep: async () => {},
      random: () => 0,
      fetch,
      ledger,
      ledgerKey,
      stops,
      onRecord: (r) => records.push(r),
      onNotice: (n) => notices.push(n),
      ...(over.refill ? { refill: over.refill } : {}),
    });
  return { out: make(), make, records, notices, ledger, stops, ledgerKey, vaultReads };
}

test("vault:名前 は保管庫の読み方（vault）で読む。渡されていなければ NO_KEY", async () => {
  const s = site();
  const r = await rig(s.fetch);
  const res = await r.out.send("api.heavyworker.github.secret", { url: "https://api.github.com/repos/o/r/actions/secrets/K", method: "PUT", body: "{}" });
  assert.equal(res.ok, true);
  assert.equal(s.calls[0]!.headers.get("authorization"), "Bearer ghp-test-token");
  assert.deepEqual(r.vaultReads, ["GITHUB_TOKEN"]);
  const r2 = await rig(site().fetch, { vault: false });
  await assert.rejects(r2.out.send("api.heavyworker.github.secret", { url: "https://api.github.com/x", method: "PUT", body: "{}" }), { code: "NO_KEY" });
});

test("form-login：ログイン画面へ欄の名前で送り、受け取った Cookie を付けて呼ぶ。セッションは覚え、同時の送信でもログインは 1 回", async () => {
  const s = site();
  const r = await rig(s.fetch);
  const send = () => r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api/items", method: "POST", body: "{}" });
  const [a, b] = await Promise.all([send(), send()]);
  assert.equal(a.ok && b.ok, true);
  assert.equal((await send()).ok, true);
  assert.equal(s.logins.length, 1);
  const form = new URLSearchParams(await s.logins[0]!.text());
  assert.deepEqual(Object.fromEntries(form), { email: "ops@example.com", password: "pw-test-1", company: "C123" });
  assert.equal(s.logins[0]!.redirect, "manual");
  for (const c of s.calls) assert.equal(c.headers.get("cookie"), "sid=s1; csrf=c1");
  // 送り手が付けた Cookie は捨てる。記録にセッション・ID・パスワードは出ない
  await r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api/items", method: "POST", body: "{}", headers: { cookie: "sid=evil" } });
  assert.equal(s.calls.at(-1)!.headers.get("cookie"), "sid=s1; csrf=c1");
  const text = JSON.stringify(r.records);
  for (const v of ["sid=s1", "pw-test-1", "ops@example.com", "C123"]) assert.equal(text.includes(v), false);
});

test("form-login（token）：JSON で送り、返事の tokenField を Bearer で付ける", async () => {
  const s = site({ login: () => Response.json({ data: { session: "tok-1" } }) });
  const table = buildPlugTable([
    {
      hub: "heavyworker",
      plugs: { console: { ...FORM, auth: { type: "form-login", login: { url: "https://console.example.com/login", fields: { id: "login_id", password: "pw" }, session: "token", body: "json", tokenField: "data.session" } } } },
    },
  ]);
  const out = createOutbound({ table, co: "c1", read: () => undefined, vault: async () => LOGIN, now: () => T0, fetch: s.fetch });
  assert.equal((await out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "GET" })).ok, true);
  assert.deepEqual(await s.logins[0]!.json(), { login_id: "ops@example.com", pw: "pw-test-1" });
  assert.equal(s.calls[0]!.headers.get("authorization"), "Bearer tok-1");
});

test("form-login：断られたら 1 回だけログインし直して送る", async () => {
  // 最初のセッション（s1）は相手が捨てた。2 回目のログインの s2 なら通る
  const s = site({ api: (r) => new Response("{}", { status: r.headers.get("cookie")?.includes("sid=s2") ? 200 : 401 }) });
  const r = await rig(s.fetch);
  const res = await r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" });
  assert.equal(res.ok, true);
  assert.equal(s.logins.length, 2);
  assert.equal(r.notices.length, 0);
  assert.equal(await r.stops.get("c1|heavyworker.console"), undefined);
});

test("form-login：ログインし直しても断られたら、そのプラグだけ止めて台帳に「ログイン失敗」と残し、知らせる。それ以上ログインしない", async () => {
  const s = site({ api: () => new Response("{}", { status: 401 }) });
  const r = await rig(s.fetch);
  const res = await r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" });
  assert.equal(res.ok, false);
  assert.equal(s.logins.length, 2);
  assert.equal(s.calls.length, 2);
  const item = (await r.ledger.list())[0]!;
  assert.equal(item.last, "LOGIN_FAILED");
  assert.equal((await r.stops.get("c1|heavyworker.console"))?.code, "LOGIN_FAILED");
  assert.equal(r.notices.length, 1);
  assert.equal(r.notices[0]!.hub, "heavyworker");
  assert.equal(r.notices[0]!.notice.level, "error");
  assert.ok(r.notices[0]!.notice.summary.length <= 140);
  // 止めている間は、ほかの動く場所（同じ止めた状態の記録の置き場所を使う新しい部品）でも送らず、ログインもしない。台帳には残す
  const other = r.make();
  await assert.rejects(other.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" }), { code: "LOGIN_STOPPED" });
  assert.equal((await other.allowed("api.heavyworker.console.call")).ok, false);
  assert.equal(s.logins.length, 2);
  assert.equal(s.calls.length, 2);
  assert.equal((await r.ledger.list()).length, 2);
  assert.equal((await other.resend(item.id)).ok, false);
  assert.equal(s.logins.length, 2);
  // ログイン情報を入れ直して動かし直すと、台帳から送れる
  s.api = () => new Response("{}", { status: 200 });
  await other.resume("heavyworker.console");
  assert.deepEqual(await other.resendAll(), { sent: 2, failed: 0 });
  assert.equal(s.logins.length, 3);
});

test("form-login：ログイン自体を断られたら、ログインし直さずに止める", async () => {
  const s = site({ login: () => new Response("", { status: 401 }) });
  const r = await rig(s.fetch);
  const res = await r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" });
  assert.equal(res.ok, false);
  assert.equal(s.logins.length, 1);
  assert.equal(s.calls.length, 0);
  assert.equal((await r.ledger.list())[0]!.last, "LOGIN_FAILED");
  assert.equal(r.notices.length, 1);
  // Cookie が返らないログインも、断られたとして扱う
  const s2 = site({ login: () => new Response("", { status: 200 }) });
  const r2 = await rig(s2.fetch);
  assert.equal((await r2.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" })).ok, false);
  assert.equal(s2.logins.length, 1);
  assert.equal(r2.notices.length, 1);
});

test("secretBody：本文と見出しを台帳に残さず、書き込み先と秘密欄の名前だけ残す。作り直す道が無ければ送り直さない", async () => {
  const s = site({ api: () => new Response("", { status: 503 }) });
  const refills: unknown[] = [];
  const r = await rig(s.fetch, {
    refill: async (x) => {
      refills.push(x);
      return { body: '{"encrypted_value":"again"}', headers: { "content-type": "application/json" } };
    },
  });
  const res = await r.out.send("api.heavyworker.github.secret", {
    url: "https://api.github.com/repos/o/r/actions/secrets/RESEND_API_KEY",
    method: "PUT",
    headers: { "content-type": "application/json", "x-note": "n1" },
    body: '{"encrypted_value":"sealed-secret-1"}',
    secretName: "RESEND_API_KEY",
  });
  assert.equal(res.ok, false);
  const item = (await r.ledger.list())[0]!;
  assert.equal(item.bodyless, true);
  const stored = JSON.parse(await openBodyText({ co: item.co, id: item.id, b: item.sealed }, r.ledgerKey));
  assert.equal(stored.body, undefined);
  assert.deepEqual(stored.headers, []);
  assert.equal(stored.secretName, "RESEND_API_KEY");
  assert.equal(JSON.stringify(stored).includes("sealed-secret-1"), false);

  // 作り直す道（refill）が無い部品からは送らない（本文なしで送って秘密欄を空にしない）
  const before = s.calls.length;
  const bare = createOutbound({ table: buildPlugTable([{ hub: "heavyworker", plugs: { ghsecret: { f: "api.heavyworker.github.secret", hosts: ["api.github.com"], auth: { type: "bearer" }, key: "vault:GITHUB_TOKEN", secretBody: true } } }]), co: "c1", read: () => undefined, vault: async () => "ghp-test-token", now: () => T0, fetch: s.fetch, ledger: r.ledger, ledgerKey: r.ledgerKey });
  assert.deepEqual(await bare.resend(item.id), { ok: false, id: item.id, code: "NO_BODY" });
  assert.equal(s.calls.length, before);
  assert.equal((await r.ledger.list()).length, 1);

  // 作り直した本文で送り、届けば台帳から消す
  s.api = () => new Response(null, { status: 204 });
  const again = await r.out.resend(item.id);
  assert.equal(again.ok, true);
  assert.deepEqual(refills, [{ id: item.id, hub: "heavyworker", f: "api.heavyworker.github.secret", url: "https://api.github.com/repos/o/r/actions/secrets/RESEND_API_KEY", method: "PUT", secretName: "RESEND_API_KEY" }]);
  assert.equal(await s.calls.at(-1)!.text(), '{"encrypted_value":"again"}');
  assert.equal(s.calls.at(-1)!.headers.get("content-type"), "application/json");
  assert.equal((await r.ledger.list()).length, 0);
});

test("secretBody でないプラグは、今までどおり本文を暗号化して台帳に残す", async () => {
  const s = site({ api: () => new Response("", { status: 503 }) });
  const r = await rig(s.fetch, { secretBody: false });
  await r.out.send("api.heavyworker.github.secret", { url: "https://api.github.com/repos/o/r/x", method: "PUT", body: "b1" });
  const item = (await r.ledger.list())[0]!;
  assert.equal(item.bodyless, undefined);
  assert.deepEqual(JSON.parse(await openBodyText({ co: item.co, id: item.id, b: item.sealed }, r.ledgerKey)).body, { t: "b1" });
});

test("form-login：ログインし直した後の 403 は権限の問題として止めない", async () => {
  const s = site({ api: () => new Response("{}", { status: 403 }) });
  const r = await rig(s.fetch);
  const res = await r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" });
  assert.equal(res.ok, false);
  assert.equal(s.logins.length, 2);
  assert.equal(await r.stops.get("c1|heavyworker.console"), undefined);
  assert.equal(r.notices.length, 0);
});

test("form-login：ログイン画面へ戻す回しは、Cookie が付いていてもログインの失敗にする。sessionCookie を決めれば、その Cookie が無い返事も失敗", async () => {
  const back = () => {
    const h = new Headers({ location: "/login?error=1" });
    h.append("set-cookie", "track=t1; Path=/");
    return new Response(null, { status: 302, headers: h });
  };
  const s = site({ login: back });
  const r = await rig(s.fetch);
  assert.equal((await r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" })).ok, false);
  assert.equal(s.logins.length, 1);
  assert.equal(s.calls.length, 0);
  assert.equal(r.notices.length, 1);

  const s2 = site({ login: () => new Response(null, { status: 302, headers: { location: "/home", "set-cookie": "track=t1; Path=/" } }) });
  const table = buildPlugTable([{ hub: "heavyworker", plugs: { console: { ...FORM, auth: { type: "form-login", login: { url: "https://console.example.com/login", fields: { id: "email", password: "password" }, session: "cookie", sessionCookie: "sid" } } } } }]);
  const out = createOutbound({ table, co: "c1", read: () => undefined, vault: async () => LOGIN, now: () => T0, fetch: s2.fetch });
  assert.equal((await out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "GET" })).ok, false);
  assert.equal(s2.logins.length, 1);
  assert.equal(s2.calls.length, 0);
});

test("form-login：同時に断られても、取り直した新しいセッションは捨てず、ログインし直しは 1 回にまとまる", async () => {
  const s = site({ api: (r) => new Response("{}", { status: r.headers.get("cookie")?.includes("sid=s1") ? 401 : 200 }) });
  const r = await rig(s.fetch);
  const send = () => r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" });
  await send();
  assert.equal(s.logins.length, 2);
  const all = await Promise.all([send(), send(), send()]);
  assert.equal(all.every((x) => x.ok), true);
  assert.equal(s.logins.length, 2);
});

test("止めた状態の記録は会社ごと。まとめての送り直しは、止めているプラグの物を作り直さずに飛ばす", async () => {
  const s = site({ api: () => new Response("{}", { status: 401 }) });
  const r = await rig(s.fetch);
  await r.out.send("api.heavyworker.console.call", { url: "https://console.example.com/api", method: "POST", body: "{}" });
  assert.notEqual(await r.stops.get("c1|heavyworker.console"), undefined);
  const other = createOutbound({ table: buildPlugTable([{ hub: "heavyworker", plugs: { console: FORM } }]), co: "c2", read: () => undefined, vault: async () => LOGIN, now: () => T0, fetch: site().fetch, stops: r.stops });
  assert.equal((await other.allowed("api.heavyworker.console.call")).ok, true);
  const calls = s.calls.length;
  assert.deepEqual(await r.out.resendAll(), { sent: 0, failed: 1 });
  assert.equal(s.calls.length, calls);
});
