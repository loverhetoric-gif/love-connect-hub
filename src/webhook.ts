// Webhook の受信エンドポイント（外部のクラウドサービスから受ける）。規格書 第25章。
// 受信エンドポイントのパスは /lch/v1/hook/<プラグ名>。相手の署名を「署名の型」の一覧で、生のバイト列のまま確かめてから、
// 宣言した形式のエンベロープとして受ける。エンベロープには本文を入れず、大きさとハッシュ（len・h）だけを入れる。
// 署名の比べ方は Web Crypto の HMAC の verify（かかる時間が中身で変わらない）。

import { type Envelope, checkEnvelope, redact } from "./envelope.ts";
import { sha256Hex } from "./crypto.ts";
import { HOOK_PATH_PREFIX, type PlugRoute, type PlugTable, type VerifyConfig } from "./plug.ts";
import { parseKeyRef, type SecretReader } from "./keys.ts";
import { readLimitedBytes, SECURITY_HEADERS } from "./http.ts";
import { createSender } from "./sender.ts";

export interface VerifyContext {
  /** 署名シークレットの値（env: から読んだ物）。署名の型の中だけで使う */
  secret: string;
  cfg: VerifyConfig;
  headers: Headers;
  /** 受け取った本文（生のバイト列） */
  body: Uint8Array;
  now: () => number;
}

export type VerifyResult =
  | {
      ok: true;
      /** 相手が付けた配達の番号（重複を見分ける） */
      deliveryId?: string;
      /** 配達の番号が署名の中にあるか。無ければエンベロープの番号は本文のハッシュから作る（番号を書き換えた送り直しで重複防止をすり抜けさせない） */
      idSigned?: boolean;
    }
  | { ok: false; code: "NO_SIGNATURE" | "BAD_SIGNATURE" | "STALE" };

export interface VerifyType {
  readonly name: string;
  verify(ctx: VerifyContext): Promise<VerifyResult>;
}

export type VerifyRegistry = ReadonlyMap<string, VerifyType>;

type Bytes = Uint8Array;
interface Subtle {
  importKey(f: "raw", k: Bytes, a: HmacImportParams, x: boolean, u: KeyUsage[]): Promise<CryptoKey>;
  verify(a: "HMAC", k: CryptoKey, s: Bytes, d: Bytes): Promise<boolean>;
}
const subtle = globalThis.crypto.subtle as unknown as Subtle;
const encoder = new TextEncoder();

function hmacKey(raw: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
}

function hexToBytes(s: string): Uint8Array | undefined {
  if (!/^(?:[0-9a-fA-F]{2})+$/.test(s)) return undefined;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function b64ToBytes(s: string): Uint8Array | undefined {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return undefined;
  try {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return undefined;
  }
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

const HEADER_NAME_RE = /^[a-z0-9-]{1,64}$/;

/**
 * hmac-sha256：本文の HMAC-SHA256 を見出しで受ける（GitHub の X-Hub-Signature-256 など）。
 * 設定：header（既定 x-hub-signature-256）・prefix（既定 sha256=）・encoding（hex か base64。既定 hex）・
 *       idHeader（配達の番号の見出し。GitHub は x-github-delivery。任意）。時刻は署名に含まれないので、ずれは見ない。
 */
const hmacSha256: VerifyType = {
  name: "hmac-sha256",
  async verify({ secret, cfg, headers, body }) {
    const name = typeof cfg.header === "string" && HEADER_NAME_RE.test(cfg.header) ? cfg.header : "x-hub-signature-256";
    const prefix = typeof cfg.prefix === "string" ? cfg.prefix : "sha256=";
    const got = headers.get(name);
    if (!got) return { ok: false, code: "NO_SIGNATURE" };
    if (!got.startsWith(prefix)) return { ok: false, code: "BAD_SIGNATURE" };
    const sig = cfg.encoding === "base64" ? b64ToBytes(got.slice(prefix.length)) : hexToBytes(got.slice(prefix.length));
    if (!sig || sig.byteLength !== 32) return { ok: false, code: "BAD_SIGNATURE" };
    const ok = await subtle.verify("HMAC", await hmacKey(encoder.encode(secret)), sig, body);
    if (!ok) return { ok: false, code: "BAD_SIGNATURE" };
    const idHeader = typeof cfg.idHeader === "string" && HEADER_NAME_RE.test(cfg.idHeader) ? cfg.idHeader : undefined;
    const id = idHeader ? headers.get(idHeader) : null;
    return id ? { ok: true, deliveryId: id } : { ok: true };
  },
};

/**
 * svix：Svix 方式（Resend など）。svix-id・svix-timestamp・svix-signature（webhook- で始まる名前も受ける）。
 * 署名する中身は「番号.時刻.本文」、署名シークレットの whsec_ の後ろを base64 で読んだバイト列で確かめる、署名は「v1,<base64>」を空白で並べた物（どれか 1 つが合えばよい）。
 * 時刻は前後とも toleranceSec（既定 300 秒）まで。
 */
const svix: VerifyType = {
  name: "svix",
  async verify({ secret, cfg, headers, body, now }) {
    const id = headers.get("svix-id") ?? headers.get("webhook-id");
    const ts = headers.get("svix-timestamp") ?? headers.get("webhook-timestamp");
    const sigs = headers.get("svix-signature") ?? headers.get("webhook-signature");
    if (!id || !ts || !sigs) return { ok: false, code: "NO_SIGNATURE" };
    if (!/^\d{1,12}$/.test(ts)) return { ok: false, code: "BAD_SIGNATURE" };
    const tol = typeof cfg.toleranceSec === "number" ? cfg.toleranceSec : 300;
    if (Math.abs(Math.floor(now() / 1000) - Number(ts)) > tol) return { ok: false, code: "STALE" };
    const keyBytes = b64ToBytes(secret.startsWith("whsec_") ? secret.slice(6) : secret);
    if (!keyBytes || keyBytes.byteLength === 0) return { ok: false, code: "BAD_SIGNATURE" };
    const key = await hmacKey(keyBytes);
    const signed = concat(encoder.encode(`${id}.${ts}.`), body);
    for (const part of sigs.split(" ")) {
      if (!part.startsWith("v1,")) continue;
      const sig = b64ToBytes(part.slice(3));
      if (!sig || sig.byteLength !== 32) continue;
      if (await subtle.verify("HMAC", key, sig, signed)) return { ok: true, deliveryId: id, idSigned: true };
    }
    return { ok: false, code: "BAD_SIGNATURE" };
  },
};

/** 署名の型の最初の 2 種。Apple（App Store Connect）の方式は公開の説明で確かめてから足す（規格書 第25章） */
export const DEFAULT_VERIFY_TYPES: VerifyRegistry = verifyRegistry([hmacSha256, svix]);

/** 署名の型の一覧を作る（同じ名前は断る）。足した型の名前は、配る前の検査（checkPlugs の verifyTypes）にも渡す */
export function verifyRegistry(types: readonly VerifyType[], base?: VerifyRegistry): VerifyRegistry {
  const m = new Map<string, VerifyType>(base ?? []);
  for (const t of types) {
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(t.name)) throw new Error(`署名の型の名前が正しくありません：${t.name}`);
    if (m.has(t.name)) throw new Error(`署名の型の名前が重なっています：${t.name}`);
    m.set(t.name, t);
  }
  return m;
}

export type WebhookCode = "NOT_FOUND" | "METHOD" | "TOO_LARGE" | "NO_KEY" | "NO_SIGNATURE" | "BAD_SIGNATURE" | "STALE" | "HUB_OFF" | "BAD_ENVELOPE" | "HANDLER";

const STATUS: Readonly<Record<WebhookCode, number>> = {
  NOT_FOUND: 404,
  METHOD: 405,
  TOO_LARGE: 413,
  // 自分の側の設定の誤り。相手に後で送り直してもらう
  NO_KEY: 503,
  NO_SIGNATURE: 401,
  BAD_SIGNATURE: 401,
  STALE: 401,
  HUB_OFF: 503,
  BAD_ENVELOPE: 500,
  HANDLER: 500,
};

/** 受けた Webhook。本文はエンベロープに入れず、ここで渡す */
export interface WebhookDelivery {
  route: PlugRoute;
  env: Envelope;
  headers: Headers;
  body: Uint8Array;
  text(): string;
  json(): unknown;
}

export interface WebhookRecord {
  hub?: string;
  plug?: string;
  plugId?: string;
  path: string;
  ok: boolean;
  code?: WebhookCode;
  env?: ReturnType<typeof redact>;
}

export interface WebhookHandlerOptions {
  table: PlugTable;
  co: string;
  read: SecretReader;
  now: () => number;
  /** 署名を確かめた Webhook の処理。返した Response をそのまま返す（無ければ 202） */
  onWebhook: (d: WebhookDelivery) => Promise<Response | void> | Response | void;
  /** 止めているハブ（会社ごと） */
  off?: Iterable<string> | ((hub: string) => boolean);
  /** 受け取れる大きさ（バイト。既定 1 MiB） */
  maxBytes?: number;
  verifyTypes?: VerifyRegistry;
  /** 受けるたびの記録（本文・署名シークレットは入らない） */
  onRecord?: (r: WebhookRecord) => void;
}

function reply(code: WebhookCode | null, status = 202, extra: Record<string, unknown> = {}): Response {
  const body = code ? { ok: false, code } : { ok: true, ...extra };
  return new Response(JSON.stringify(body), { status: code ? STATUS[code] : status, headers: SECURITY_HEADERS });
}

/** Webhook の受信エンドポイント。パスが /lch/v1/hook/ で始まらない要求は NOT_FOUND を返す（ほかの受信エンドポイントへ回すのは呼ぶ側） */
export function createWebhookHandler(opts: WebhookHandlerOptions): (req: Request) => Promise<Response> {
  const types = opts.verifyTypes ?? DEFAULT_VERIFY_TYPES;
  const max = opts.maxBytes ?? 1024 * 1024;
  const off = opts.off;
  const offSet = typeof off === "function" ? undefined : new Set(Array.from(off ?? []));
  const isOff = (hub: string) => (typeof off === "function" ? off(hub) : offSet!.has(hub));
  const record = (r: WebhookRecord) => {
    try {
      opts.onRecord?.(r);
    } catch {
      /* 記録の失敗で受け取りを止めない */
    }
  };

  return async (req) => {
    const path = new URL(req.url).pathname;
    const route = path.startsWith(HOOK_PATH_PREFIX) ? opts.table.hooks.get(path) : undefined;
    const who = route ? { hub: route.hub, plug: route.name, ...(route.id ? { plugId: route.id } : {}) } : {};
    const fail = (code: WebhookCode, env?: Envelope) => {
      record({ ...who, path: path.slice(0, 120), ok: false, code, ...(env ? { env: redact(env) } : {}) });
      return reply(code);
    };
    if (!route?.webhook) return fail("NOT_FOUND");
    if (req.method !== "POST") return fail("METHOD");
    if (isOff(route.hub)) return fail("HUB_OFF");
    const w = route.webhook;
    const type = types.get(w.verify.type);
    const raw = opts.read(parseKeyRef(w.verify.key).name);
    const secret = typeof raw === "string" ? raw.trim() : "";
    if (!type || secret === "") return fail("NO_KEY");

    const body = await readLimitedBytes(req, max);
    if (body === undefined) return fail("TOO_LARGE");
    const v = await type.verify({ secret, cfg: w.verify, headers: req.headers, body, now: opts.now });
    if (!v.ok) return fail(v.code);

    // エンベロープ：相手の配達の番号から決まった番号を作る（同じ配達の送り直しは同じ番号になり、受け手の重複防止で 1 回にできる）
    let env: Envelope;
    try {
      const h = await sha256Hex(body);
      const seed = v.deliveryId && v.idSigned ? `id|${v.deliveryId}` : `h|${h}`;
      const id = (await sha256Hex(`${route.hub}.${route.name}|${seed}`)).slice(0, 32);
      env = await createSender({ co: opts.co, by: route.hub, now: opts.now }).make(w.f.split(".")[0] as "event", w.f, {
        c: 1,
        len: body.byteLength,
        h,
        id,
      });
      const r = checkEnvelope(env, { formats: opts.table.formats });
      if (!r.ok) throw new Error(r.code);
    } catch {
      return fail("BAD_ENVELOPE");
    }

    const decoder = new TextDecoder("utf-8", { fatal: false });
    try {
      const out = await opts.onWebhook({
        route,
        env,
        headers: req.headers,
        body,
        text: () => decoder.decode(body),
        json: () => JSON.parse(decoder.decode(body)) as unknown,
      });
      record({ ...who, path, ok: true, env: redact(env) });
      return out ?? reply(null, 202, { id: env.id });
    } catch {
      return fail("HANDLER", env);
    }
  };
}
