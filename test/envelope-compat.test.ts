// 署名の互換の確認：アカウントセンター（RhetoricISM account-center/web/src/crypto.ts・hub.ts）が自前で持っていたエンベロープの署名と、
// HUB. の部品（signEnvelope・verifyEnvelope）が、同じ入力から同じ署名を作ることを、固定の値で確かめる。
// アカウントセンターを HUB. の部品に載せ替えても、台帳（account ハブ）との通信が壊れないことの根拠。
import { test } from "node:test";
import assert from "node:assert/strict";
import { type Envelope, fromBase64Url, importSigningKey, signEnvelope, verifyEnvelope } from "../src/index.ts";

// ── 元の実装（アカウントセンターの crypto.ts と同じ書き方。値を変えないことを確かめるための比較用）──
const enc = new TextEncoder();
function refCanonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => refCanonical(v === undefined ? null : v)).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${refCanonical(obj[k])}`).join(",")}}`;
}
function b64u(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function refSign(keyB64u: string, e: Record<string, unknown>): Promise<string> {
  const raw = fromBase64Url(keyB64u);
  const key = await crypto.subtle.importKey("raw", raw as unknown as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(refCanonical(e)))));
}

// 試験用の固定の値（本物のキーではない）
const KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const BODY = { client: "heavyworker-ios", code_sha: "a".repeat(64), ttl: 60, person: "11111111-1111-4111-8111-111111111111", nested: { z: [1, null, "日本語", { b: 2, a: 1 }], a: true } };
const ENV = { v: 1, l: "record", f: "record.account.app.code.issue", id: "AAAAAAAAAAAAAAAAAAAAAA", co: "loverhetoric", by: "account-center", at: 1_800_000_000_000, c: 1, b: BODY };

test("署名の互換：HUB. の signEnvelope は、アカウントセンターの元の実装と同じ署名を作る（固定の値）", async () => {
  const key = await importSigningKey(fromBase64Url(KEY));
  const signed = await signEnvelope(ENV as unknown as Envelope, key);
  const expected = await refSign(KEY, ENV);
  assert.equal(signed.sig, expected);
  // 固定の期待値（どちらの実装も変えていないことの確認）
  assert.equal(expected, "nInCyVpNtu5b3TeweBtJ2fQW451hKLk3LqiACKkpazI");
});

test("署名の互換：元の実装で署名したものを HUB. の verifyEnvelope が確かめられる。1 文字変えれば通らない", async () => {
  const key = await importSigningKey(fromBase64Url(KEY));
  const sig = await refSign(KEY, ENV);
  assert.equal(await verifyEnvelope({ ...ENV, sig } as unknown as Envelope, key), true);
  assert.equal(await verifyEnvelope({ ...ENV, sig, at: ENV.at + 1 } as unknown as Envelope, key), false);
  assert.equal(await verifyEnvelope({ ...ENV, sig, b: { ...BODY, ttl: 61 } } as unknown as Envelope, key), false);
  assert.equal(await verifyEnvelope({ ...ENV, sig: sig.slice(1) } as unknown as Envelope, key), false);
});
