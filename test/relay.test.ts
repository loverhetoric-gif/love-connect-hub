import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { buildPlugTable } from "../src/index.ts";
import { openRelay, type RelayRecord } from "../src/relay.ts";

const table = buildPlugTable([
  {
    hub: "upbeater",
    plugs: {
      altool: { id: "plug.apple-upload", f: "api.upbeater.apple.upload", hosts: ["contentdelivery.itunes.apple.com", "*.itunes.apple.com"], relay: { type: "https" } },
      pgdump: { f: "api.upbeater.db.dump", hosts: ["db.abc.supabase.co"], relay: { type: "tcp", to: "db.abc.supabase.co:5432" } },
    },
  },
]);

/** 相手の代わり：受けた物を大文字にして返す */
async function upstream(): Promise<{ port: number; close(): void }> {
  const s = net.createServer((c) => c.on("data", (d) => c.write(d.toString().toUpperCase())));
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));
  return { port: (s.address() as net.AddressInfo).port, close: () => s.close() };
}

function talk(port: number, first: string, then?: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const c = net.connect(port, "127.0.0.1");
    let got = "";
    let sent = false;
    c.on("data", (d) => {
      got += d.toString();
      if (then && !sent && got.includes("\r\n\r\n")) {
        sent = true;
        c.write(then);
      }
      if (then && got.endsWith(then.toUpperCase())) c.end();
    });
    c.on("error", reject);
    c.on("close", () => resolve(got));
    c.write(first);
  });
}

test("https の中継：宣言したホスト名にだけつなぎ、中身はそのまま通す。宣言に無い宛先は 403（NOT_DECLARED）", async () => {
  const up = await upstream();
  const records: RelayRecord[] = [];
  const asked: string[] = [];
  const relay = await openRelay({
    table,
    plugs: ["api.upbeater.apple.upload"],
    co: "c1",
    onRecord: (r) => records.push(r),
    connect: (host, port) => {
      asked.push(`${host}:${port}`);
      return net.connect(up.port, "127.0.0.1");
    },
  });
  try {
    assert.match(relay.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    const ok = await talk(relay.port, "CONNECT contentdelivery.itunes.apple.com:443 HTTP/1.1\r\nHost: x\r\n\r\n", "hello");
    assert.ok(ok.startsWith("HTTP/1.1 200 Connection Established\r\n\r\n"));
    assert.ok(ok.endsWith("HELLO"));
    const no = await talk(relay.port, "CONNECT evil.example.com:443 HTTP/1.1\r\n\r\n");
    assert.match(no, /^HTTP\/1\.1 403/);
    const port = await talk(relay.port, "CONNECT contentdelivery.itunes.apple.com:22 HTTP/1.1\r\n\r\n");
    assert.match(port, /^HTTP\/1\.1 403/);
    const get = await talk(relay.port, "GET http://contentdelivery.itunes.apple.com/ HTTP/1.1\r\n\r\n");
    assert.match(get, /^HTTP\/1\.1 405/);
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(asked, ["contentdelivery.itunes.apple.com:443"]);
    const good = records.find((r) => r.ok)!;
    assert.equal(good.plug, "altool");
    assert.equal(good.plugId, "plug.apple-upload");
    assert.equal(good.to, "contentdelivery.itunes.apple.com:443");
    assert.equal(good.sent, 5);
    assert.equal(good.received, 5);
    assert.ok(good.until >= good.from);
    assert.equal(good.env!.f, "api.upbeater.apple.upload");
    assert.deepEqual(records.filter((r) => !r.ok).map((r) => r.code), ["NOT_DECLARED", "NOT_DECLARED", "BAD_REQUEST"]);
  } finally {
    await relay.close();
    up.close();
  }
});

test("Web 以外の中継：宣言したホスト名と番号にだけつなぎ直す。閉じる時刻で閉じる", async () => {
  const up = await upstream();
  const records: RelayRecord[] = [];
  const asked: string[] = [];
  let now = 1_000;
  const relay = await openRelay({
    table,
    plugs: ["api.upbeater.db.dump"],
    co: "c1",
    now: () => now,
    closeAt: 1_000 + 60_000,
    onRecord: (r) => records.push(r),
    connect: (host, port) => {
      asked.push(`${host}:${port}`);
      now += 10;
      return net.connect(up.port, "127.0.0.1");
    },
  });
  try {
    const got = await new Promise<string>((resolve) => {
      const c = net.connect(relay.port, "127.0.0.1", () => c.write("select 1"));
      c.on("data", (d) => {
        if (d.toString() === "SELECT 1") c.end();
      });
      c.on("close", () => resolve("done"));
    });
    assert.equal(got, "done");
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(asked, ["db.abc.supabase.co:5432"]);
    assert.equal(records[0]!.to, "db.abc.supabase.co:5432");
    assert.equal(records[0]!.sent, 8);
    assert.equal(records[0]!.received, 8);
    assert.equal(records[0]!.env!.f, "api.upbeater.db.dump");
  } finally {
    await relay.close();
    up.close();
  }
  await assert.rejects(openRelay({ table, plugs: ["api.upbeater.apple.upload", "api.upbeater.db.dump"], co: "c1" }));
});

test("中継エンドポイントの宣言：認証の型は none・tcp の宛先は hosts の物だけ", () => {
  assert.throws(() => buildPlugTable([{ hub: "aa", plugs: { x: { f: "api.aa.x", hosts: ["a.example.com"], relay: { type: "tcp", to: "b.example.com:5432" } } } }]));
  assert.throws(() => buildPlugTable([{ hub: "aa", plugs: { x: { f: "api.aa.x", hosts: ["a.example.com"], auth: { type: "bearer" }, key: "env:K", relay: { type: "https" } } } }]));
});
