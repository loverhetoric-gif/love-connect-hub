// 出口の共通の土台（外部のクラウドサービスへ送る）。規格書 第25章。
// 送る前に確かめる順：形式が宣言にあるか（NOT_DECLARED）→ ハブが止まっていないか（HUB_OFF）→
// アドレスの形（BAD_URL）→ https で宣言のホスト・パスの頭か（HOST_NOT_ALLOWED）→ 封筒（BAD_ENVELOPE）→ API キー（NO_KEY）。
// 送るたびに封筒を 1 通作って記録する。封筒の中身はホスト＋パスと方法だけ（API キーの値・本文・問い合わせ文字列は入れない）。
// 送り手が自分で付けてきた認証の見出しは捨て、API キーの値は認証の型の部品だけが触る。
// 届かなかった物は台帳に残し（暗号化して）、API キーを入れ直した後などに台帳から送り直せる。

import { withRetry } from "./api.ts";
import { type Envelope, checkEnvelope, redact } from "./envelope.ts";
import { openBodyText, sealBody } from "./crypto.ts";
import { parseKeyRef, type SecretReader } from "./keys.ts";
import { LANES } from "./lanes.ts";
import { AuthError, type AuthRegistry, createTokenCache, DEFAULT_AUTH_TYPES } from "./plug-auth.ts";
import { hostAllowed, pathAllowed, type PlugRoute, type PlugTable } from "./plug.ts";
import { createSender } from "./sender.ts";

export type OutboundCode = "NOT_DECLARED" | "HUB_OFF" | "BAD_URL" | "HOST_NOT_ALLOWED" | "NO_KEY" | "BAD_ENVELOPE";

/** 送る前に断った。文に API キーの値は入らない */
export class OutboundRefused extends Error {
  readonly code: OutboundCode;
  readonly format: string;
  constructor(code: OutboundCode, format: string, detail?: string) {
    super(`外への送信を断りました：${code} ${format.slice(0, 80)}${detail ? `（${detail}）` : ""}`);
    this.name = "OutboundRefused";
    this.code = code;
    this.format = format;
  }
}

export interface OutboundRequest {
  url: string;
  /** 既定 GET */
  method?: string;
  headers?: Record<string, string> | Headers;
  /** 本文。台帳から送り直せるように、文字列かバイト列だけ */
  body?: string | Uint8Array;
  /** 作業 ID（第22章）。付けると封筒に入る */
  tk?: string;
}

export interface OutboundResult {
  ok: boolean;
  /** 最後の HTTP の状態番号（届かなかったときは 0） */
  status: number;
  /** 最後の返事（届かなかったときは null） */
  response: Response | null;
  /** 封筒の番号 */
  id: string;
  attempts: number;
  /** 失敗の理由（withRetry の reason） */
  reason?: "NOT_RETRYABLE" | "ATTEMPTS" | "DEADLINE";
  /** 台帳に残したか（残したときは、この番号で送り直せる） */
  ledgered?: string;
}

/** 送るたびの記録。封筒は記録に残してよい形（redact 済み） */
export interface OutboundRecord {
  hub?: string;
  plug?: string;
  plugId?: string;
  f: string;
  env?: ReturnType<typeof redact>;
  ok: boolean;
  status?: number;
  attempts?: number;
  code?: OutboundCode;
  reason?: string;
  ledgered?: string;
  /** 台帳から送り直したときの元の番号 */
  retryOf?: string;
}

/** 台帳の 1 件。送り先・方法・見出し（認証の見出しを除く）・本文は sealed の中に暗号化して入れる */
export interface LedgerItem {
  /** 台帳の番号（最初の封筒の番号） */
  id: string;
  hub: string;
  f: string;
  /** 最初に送ろうとした時刻 */
  at: number;
  /** これまでの送信の回数（台帳からの送り直しを含む） */
  tries: number;
  /** 最後の HTTP の状態番号（0 は届かなかった・送れなかった） */
  status: number;
  /** 最後の失敗の名前（NO_KEY・HUB_OFF・ATTEMPTS・DEADLINE・NOT_RETRYABLE） */
  last: string;
  /** これより前には送り直さない（相手の Retry-After） */
  notBefore?: number;
  /** 会社 ID（暗号文を結び付ける） */
  co: string;
  sealed: string;
}

/** 台帳の置き場所。アプリごとに KV・ファイルなどを渡す（差し込み式） */
export interface OutboundLedger {
  put(item: LedgerItem): Promise<void>;
  get(id: string): Promise<LedgerItem | undefined>;
  list(): Promise<LedgerItem[]>;
  delete(id: string): Promise<void>;
}

/** 試験用・開発用の台帳（覚えるのはこの部品の中だけ） */
export function createMemoryLedger(): OutboundLedger {
  const m = new Map<string, LedgerItem>();
  return {
    async put(item) {
      m.set(item.id, { ...item });
    },
    async get(id) {
      const x = m.get(id);
      return x ? { ...x } : undefined;
    },
    async list() {
      return [...m.values()].map((x) => ({ ...x })).sort((a, b) => a.at - b.at);
    },
    async delete(id) {
      m.delete(id);
    },
  };
}

export interface OutboundOptions {
  /** 宛先の表（buildPlugTable で組む） */
  table: PlugTable;
  /** 会社 ID */
  co: string;
  /** シークレットの読み方（Cloudflare Workers なら env[名前]） */
  read: SecretReader;
  now: () => number;
  /** 止めているハブ（会社ごと） */
  off?: Iterable<string> | ((hub: string) => boolean);
  /** 通信（既定は標準の fetch） */
  fetch?: (req: Request) => Promise<Response>;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  /** 認証の型の一覧（既定は最初の 8 種） */
  authTypes?: AuthRegistry;
  /** 届かなかった物の台帳。渡すときは ledgerKey も必ず渡す */
  ledger?: OutboundLedger;
  /** 台帳に入れる中身を暗号化するキー（AES-256-GCM。importSealKey で読む） */
  ledgerKey?: CryptoKey;
  /** 送るたびの記録 */
  onRecord?: (r: OutboundRecord) => void;
}

export interface Outbound {
  /** 形式 f のプラグで送る。送る前に断ったときは OutboundRefused を投げる。HTTP の失敗は投げずに ok:false で返す */
  send(f: string, req: OutboundRequest): Promise<OutboundResult>;
  /** 台帳の 1 件を送り直す。確かめ（宣言・ハブ・宛先・API キー）は全部やり直す。届けば台帳から消す */
  resend(id: string): Promise<OutboundResult | { ok: false; id: string; code: OutboundCode | "NOT_FOUND" }>;
  /** 台帳の全部（notBefore を過ぎた物）を古い順に送り直す */
  resendAll(filter?: { hub?: string; f?: string }): Promise<{ sent: number; failed: number }>;
  /** 宛先の表で形式が送れるか（API キーの有無まで）。送らずに確かめる */
  allowed(f: string): { ok: true; route: PlugRoute } | { ok: false; code: OutboundCode };
}

/** 送り手が付けてきても必ず捨てる見出し（認証の見出しと、宛先・長さをずらせる見出し） */
const ALWAYS_DROP = ["authorization", "proxy-authorization", "cookie", "host", "content-length", "transfer-encoding", "connection"];

/** Retry-After（秒の数か HTTP の日付）を秒にする。読めなければ undefined */
export function parseRetryAfter(v: string | null, now: number): number | undefined {
  if (v === null) return undefined;
  const s = v.trim();
  if (/^\d{1,9}$/.test(s)) return Number(s);
  const t = Date.parse(s);
  if (Number.isNaN(t)) return undefined;
  return Math.max(0, Math.ceil((t - now) / 1000));
}

function toB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

function fromB64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function headerList(h: Headers): [string, string][] {
  const out: [string, string][] = [];
  h.forEach((v, k) => out.push([k, v]));
  return out;
}

interface Stored {
  url: string;
  method: string;
  headers: [string, string][];
  body?: { t: string } | { b64: string };
  tk?: string;
}

export function createOutbound(opts: OutboundOptions): Outbound {
  if (opts.ledger && !opts.ledgerKey) throw new Error("台帳を使うときは、中身を暗号化するキー（ledgerKey）も渡してください");
  const co = /^[A-Za-z0-9_-]{1,64}$/.test(opts.co) ? opts.co : "unknown";
  const authTypes = opts.authTypes ?? DEFAULT_AUTH_TYPES;
  const doFetch = opts.fetch ?? ((r: Request) => fetch(r));
  const cache = createTokenCache();
  const off = opts.off;
  const offSet = typeof off === "function" ? undefined : new Set(Array.from(off ?? []).filter((x) => x !== ""));
  const isOff = (hub: string) => (typeof off === "function" ? off(hub) : offSet!.has(hub));
  const record = (r: OutboundRecord) => {
    try {
      opts.onRecord?.(r);
    } catch {
      /* 記録の失敗で送信を止めない */
    }
  };

  function gate(f: string): { ok: true; route: PlugRoute } | { ok: false; code: OutboundCode } {
    const route = opts.table.routes.get(f);
    if (!route) return { ok: false, code: "NOT_DECLARED" };
    if (isOff(route.hub)) return { ok: false, code: "HUB_OFF" };
    return { ok: true, route };
  }

  function secretOf(route: PlugRoute): string | undefined {
    if (route.key === null) return "";
    const v = opts.read(parseKeyRef(route.key).name);
    const s = typeof v === "string" ? v.trim() : "";
    return s === "" ? undefined : s;
  }

  async function seal(id: string, s: Stored): Promise<string> {
    return sealBody({ co, id }, JSON.stringify(s), opts.ledgerKey!);
  }

  async function toLedger(prev: LedgerItem | undefined, id: string, route: PlugRoute, s: Stored, at: number, status: number, last: string, notBefore?: number): Promise<string | undefined> {
    if (!opts.ledger) return undefined;
    const item: LedgerItem = {
      id,
      hub: route.hub,
      f: route.f,
      at: prev?.at ?? at,
      tries: (prev?.tries ?? 0) + 1,
      status,
      last,
      co,
      sealed: prev?.sealed ?? (await seal(id, s)),
      ...(notBefore !== undefined ? { notBefore } : {}),
    };
    await opts.ledger.put(item);
    return id;
  }

  function refuse(f: string, code: OutboundCode, route?: PlugRoute, env?: Envelope, extra: Partial<OutboundRecord> = {}): never {
    record({ f, ok: false, code, ...(route ? { hub: route.hub, plug: route.name, ...(route.id ? { plugId: route.id } : {}) } : {}), ...(env ? { env: redact(env) } : {}), ...extra });
    throw new OutboundRefused(code, f);
  }

  /** 送る本体。prev は台帳から送り直すときの元の 1 件 */
  async function run(f: string, req: OutboundRequest, prev?: LedgerItem): Promise<OutboundResult> {
    const g = gate(f);
    if (!g.ok) {
      refuse(f, g.code, undefined, undefined, prev ? { retryOf: prev.id } : {});
    }
    const route = g.route;
    let u: URL;
    try {
      u = new URL(req.url);
    } catch {
      refuse(f, "BAD_URL", route);
    }
    if (u.protocol !== "https:" || u.username !== "" || u.password !== "" || !hostAllowed(route.hosts, u.hostname) || !pathAllowed(route.paths, u.pathname)) {
      refuse(f, "HOST_NOT_ALLOWED", route);
    }
    const method = (req.method ?? "GET").toUpperCase();
    if (!/^[A-Z]{1,16}$/.test(method)) refuse(f, "BAD_URL", route);
    // 本文を持てない方法に本文を付けた（送れないので台帳にも残さない）
    if (req.body !== undefined && (method === "GET" || method === "HEAD")) refuse(f, "BAD_URL", route);

    // 封筒：ホスト＋パスと方法だけ（問い合わせ文字列・本文・API キーは入れない）
    let env: Envelope;
    try {
      env = await createSender({ co, by: route.hub, now: opts.now }).make(route.lane, route.f, {
        c: 1,
        b: { m: method, u: u.host + u.pathname },
        ...(req.tk !== undefined ? { tk: req.tk } : {}),
      });
      const r = checkEnvelope(env, { formats: opts.table.formats });
      if (!r.ok) throw new Error(r.code);
    } catch {
      refuse(f, "BAD_ENVELOPE", route);
    }
    const ledgerId = prev?.id ?? env.id;
    const retryOf = prev ? { retryOf: prev.id } : {};

    // 見出し：送り手が付けた認証の見出しを捨てる
    const type = authTypes.get(route.auth.type);
    if (!type) refuse(f, "NO_KEY", route, env, retryOf);
    const headers = new Headers(req.headers);
    for (const h of ALWAYS_DROP) headers.delete(h);
    headers.delete(type.headerName(route.auth));
    const stored: Stored = {
      url: u.toString(),
      method,
      headers: headerList(headers),
      ...(req.body === undefined ? {} : typeof req.body === "string" ? { body: { t: req.body } } : { body: { b64: toB64(req.body) } }),
      ...(req.tk !== undefined ? { tk: req.tk } : {}),
    };

    // API キー：値は認証の型の部品だけが触る
    const secret = secretOf(route);
    if (secret === undefined) {
      const ledgered = await toLedger(prev, ledgerId, route, stored, env.at, 0, "NO_KEY");
      refuse(f, "NO_KEY", route, env, { ...retryOf, ...(ledgered ? { ledgered } : {}) });
    }

    const dl = LANES[route.lane].deadlineMs;
    let last: Response | null = null;
    let retryAfter: number | undefined;
    let authFailed = false;
    const res = await withRetry(
      async () => {
        let add: Record<string, string>;
        try {
          add = await type.headers({ secret, cfg: route.auth, url: u, now: opts.now, fetch: doFetch, cache });
        } catch (e) {
          authFailed = true;
          // 一時トークンを取りに行って相手が一時的に断った時だけやり直す
          if (e instanceof AuthError && e.code === "TOKEN_FAILED") return { status: e.status === 0 ? 0 : e.status >= 500 || e.status === 429 ? e.status : 401 };
          return { status: 401 };
        }
        authFailed = false;
        const h = new Headers(headers);
        for (const [k, v] of Object.entries(add)) h.set(k, v);
        const body = req.body === undefined ? undefined : typeof req.body === "string" ? req.body : (req.body as Uint8Array<ArrayBuffer>);
        const resp = await doFetch(new Request(u, { method, headers: h, ...(body !== undefined ? { body } : {}), redirect: "manual" }));
        last = resp;
        retryAfter = parseRetryAfter(resp.headers.get("retry-after"), opts.now());
        return retryAfter !== undefined ? { status: resp.status, retryAfterSec: retryAfter, value: resp } : { status: resp.status, value: resp };
      },
      {
        attempts: route.attempts,
        now: opts.now,
        // Retry-After を守る：締め切りまでなら言われた時間を待つ。越えるなら待たずに台帳へ
        maxMs: dl > 0 ? dl : 5000,
        ...(dl > 0 ? { deadlineAt: env.at + dl } : {}),
        ...(opts.sleep ? { sleep: opts.sleep } : {}),
        ...(opts.random ? { random: opts.random } : {}),
      },
    );

    if (res.ok) {
      if (prev && opts.ledger) await opts.ledger.delete(prev.id);
      record({ hub: route.hub, plug: route.name, ...(route.id ? { plugId: route.id } : {}), f, env: redact(env), ok: true, status: res.value.status, attempts: res.attempts, ...retryOf });
      return { ok: true, status: res.value.status, response: res.value, id: env.id, attempts: res.attempts };
    }

    // 届かなかった：API キーの誤り（401・403・一時トークンが取れない）と、やり直してよい失敗は台帳へ
    const st = res.status;
    const keep = authFailed || st === 401 || st === 403 || res.reason !== "NOT_RETRYABLE";
    const notBefore = retryAfter !== undefined ? opts.now() + retryAfter * 1000 : undefined;
    const ledgered = keep ? await toLedger(prev, ledgerId, route, stored, env.at, st, authFailed ? "NO_KEY" : res.reason, notBefore) : undefined;
    if (!keep && prev && opts.ledger) await opts.ledger.delete(prev.id);
    record({
      hub: route.hub, plug: route.name, ...(route.id ? { plugId: route.id } : {}), f, env: redact(env), ok: false, status: st, attempts: res.attempts,
      reason: authFailed ? "AUTH" : res.reason, ...(ledgered ? { ledgered } : {}), ...retryOf,
    });
    return { ok: false, status: st, response: last, id: env.id, attempts: res.attempts, reason: res.reason, ...(ledgered ? { ledgered } : {}) };
  }

  async function resendItem(item: LedgerItem): Promise<OutboundResult | { ok: false; id: string; code: OutboundCode | "NOT_FOUND" }> {
    let s: Stored;
    try {
      s = JSON.parse(await openBodyText({ co: item.co, id: item.id, b: item.sealed }, opts.ledgerKey!)) as Stored;
    } catch {
      return { ok: false, id: item.id, code: "NOT_FOUND" };
    }
    const req: OutboundRequest = {
      url: s.url,
      method: s.method,
      headers: new Headers(s.headers),
      ...(s.body ? { body: "t" in s.body ? s.body.t : fromB64(s.body.b64) } : {}),
      ...(s.tk !== undefined ? { tk: s.tk } : {}),
    };
    try {
      return await run(item.f, req, item);
    } catch (e) {
      if (e instanceof OutboundRefused) return { ok: false, id: item.id, code: e.code };
      throw e;
    }
  }

  return {
    send: (f, req) => run(f, req),
    async resend(id) {
      if (!opts.ledger) return { ok: false, id, code: "NOT_FOUND" };
      const item = await opts.ledger.get(id);
      if (!item) return { ok: false, id, code: "NOT_FOUND" };
      return resendItem(item);
    },
    async resendAll(filter = {}) {
      let sent = 0;
      let failed = 0;
      if (!opts.ledger) return { sent, failed };
      for (const item of await opts.ledger.list()) {
        if (filter.hub !== undefined && item.hub !== filter.hub) continue;
        if (filter.f !== undefined && item.f !== filter.f) continue;
        if (item.notBefore !== undefined && item.notBefore > opts.now()) continue;
        const r = await resendItem(item);
        if (r.ok) sent++;
        else failed++;
      }
      return { sent, failed };
    },
    allowed(f) {
      const g = gate(f);
      if (!g.ok) return g;
      if (secretOf(g.route) === undefined) return { ok: false, code: "NO_KEY" };
      return g;
    },
  };
}

/** URL のホストから形式を選ぶ（完全一致で宣言したホストだけ）。無ければ undefined */
export function formatForUrl(table: PlugTable, url: string): string | undefined {
  try {
    return table.hostRoute.get(new URL(url).hostname.toLowerCase());
  } catch {
    return undefined;
  }
}
