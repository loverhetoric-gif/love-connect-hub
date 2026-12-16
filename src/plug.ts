// プラグの宣言（外部のクラウドサービスへの出口）。規格書 第25章。
// 外部のクラウドサービスは「共通の土台＋サービスごとのプラグ」でつなぐ。プラグはハブの定義書に宣言として書き、
// 宛先の表はその宣言から組み立てる（手で別に書かない）。
// 配る前の検査 checkPlugs は、問題をすべて並べて返す（Rhetoric Studio が配布の前に呼ぶ）。
// buildPlugTable は同じ検査を通し、問題があれば動かす前に止める（例外）。

import type { CheckOptions } from "./envelope.ts";
import { parseKeyRef } from "./keys.ts";
import { type LaneName, isLane } from "./lanes.ts";
import { type AuthConfig, type AuthRegistry, DEFAULT_AUTH_TYPES, type KeyKind, legacyAuth } from "./plug-auth.ts";

/** Webhook の受信エンドポイントのパスの頭。受信エンドポイントは /lch/v1/hook/<プラグ名> */
export const HOOK_PATH_PREFIX = "/lch/v1/hook/";

/** Webhook の署名の確かめ方の指定 */
export interface VerifyConfig {
  type: string;
  /** 署名シークレットの置き場所（env:名前） */
  key: string;
  /** 時刻のずれの許容（秒）。時刻を署名に含む型だけが使う */
  toleranceSec?: number;
  [k: string]: unknown;
}

/** プラグの宣言（ハブの定義書に書く） */
export interface PlugDecl {
  /** プラグの識別名（任意。例 plug.resend）。記録に残す */
  id?: string;
  /** 送る形式（api.<ハブ>.… か ai.<ハブ>.…） */
  f: string;
  /** 送ってよいホスト名。完全一致か *.名前（名前そのものは含まない） */
  hosts?: readonly string[];
  /** パスの頭（任意）。書いたときは、どれかで始まるパスだけに送る */
  paths?: readonly string[];
  /** 認証の型。{ type, ...設定 } か、今の書き方の文字列（header:名前・google:範囲・apns・vapid） */
  auth?: AuthConfig | string;
  /** API キー・ログイン情報の置き場所（env:名前。保管庫を持つハブのプラグだけ vault:名前 も） */
  key?: string;
  /** 置き場所に入っている値の種類（既定 apikey。login は HeavyWorker の kind: login） */
  keyKind?: KeyKind;
  /** 秘密欄へ書き込むプラグの設定。土台は本文を台帳に残さない */
  secretBody?: boolean;
  /** 試す回数（最初の 1 回を含む。1〜4、既定 1） */
  attempts?: number;
  /** 相手から受ける Webhook */
  webhook?: { f: string; path: string; verify: VerifyConfig };
  /** 中継エンドポイント（中身を書き換えられない道具のため。第25章） */
  relay?: { type: "https" } | { type: "tcp"; to: string };
  /** API キーの期限（分かる時だけ。YYYY-MM-DD） */
  expires?: string;
}

/** ハブ 1 つ分の宣言。plugs が新しい書き方、external が今の N.S Connection の書き方（同じ意味で読む） */
export interface HubPlugs {
  hub: string;
  plugs?: Readonly<Record<string, PlugDecl>>;
  external?: Readonly<Record<string, PlugDecl | string>>;
}

/** 組み立てたプラグ（宛先の表の 1 行） */
export interface PlugRoute {
  readonly hub: string;
  readonly name: string;
  readonly id?: string;
  readonly f: string;
  readonly lane: LaneName;
  readonly hosts: readonly string[];
  readonly paths: readonly string[];
  readonly auth: AuthConfig;
  readonly key: string | null;
  readonly keyKind: KeyKind;
  readonly secretBody: boolean;
  readonly attempts: number;
  readonly webhook?: { readonly f: string; readonly path: string; readonly verify: VerifyConfig };
  readonly relay?: { readonly type: "https" } | { readonly type: "tcp"; readonly to: string };
  readonly expires?: string;
}

export interface PlugTable {
  /** 送る形式 → プラグ */
  readonly routes: ReadonlyMap<string, PlugRoute>;
  /** Webhook の受信エンドポイントのパス → プラグ */
  readonly hooks: ReadonlyMap<string, PlugRoute>;
  /** 送る形式と Webhook の形式の許可リスト（checkEnvelope に渡す） */
  readonly formats: NonNullable<CheckOptions["formats"]>;
  /** ホスト名（完全一致の物だけ） → 送る形式。URL から形式を選ぶとき */
  readonly hostRoute: ReadonlyMap<string, string>;
}

export type PlugProblemCode =
  | "BAD_DECLARATION"
  | "NAME_OVERLAP"
  | "FORMAT_OVERLAP"
  | "HOST_OVERLAP"
  | "UNKNOWN_AUTH"
  | "UNKNOWN_VERIFY"
  | "NOT_HTTPS"
  | "NO_KEY_REF"
  | "HOOK_PATH_OVERLAP"
  | "BAD_HOOK_PATH"
  | "VAULT_NOT_ALLOWED";

export interface PlugProblem {
  code: PlugProblemCode;
  hub: string;
  plug: string;
  message: string;
}

export interface PlugCheckOptions {
  /** 認証の型の一覧（既定は最初の 8 種） */
  authTypes?: AuthRegistry;
  /** 署名の型の名前の一覧（既定は webhook.ts の DEFAULT_VERIFY_TYPES の名前） */
  verifyTypes?: ReadonlySet<string>;
  /** vault:名前 を使えるハブ（既定は DEFAULT_VAULT_HUBS） */
  vaultHubs?: ReadonlySet<string>;
}

/**
 * vault:名前 を使えるハブの既定（規格書 第25章）。保管庫を持つのは HeavyWorker だけなので、HeavyWorker のハブだけ。
 * ほかのハブのプラグは env:名前 を書く（値は HeavyWorker が各アプリの秘密欄に書き込む）。
 */
export const DEFAULT_VAULT_HUBS: ReadonlySet<string> = new Set(["heavyworker"]);

/** プラグの置き場所（env:名前 か vault:名前） */
export interface PlugKeyRef {
  store: "env" | "vault";
  name: string;
}

const PLUG_KEY_RE = /^(env|vault):([A-Z][A-Z0-9_]{1,63})$/;

/** プラグの置き場所を読む。形が違えば undefined */
export function parsePlugKey(ref: string): PlugKeyRef | undefined {
  const m = PLUG_KEY_RE.exec(ref);
  return m ? { store: m[1] as "env" | "vault", name: m[2]! } : undefined;
}

/** 署名の型の既定の名前（webhook.ts と同じ並び。循環の読み込みを避けるため名前だけをここに置く） */
export const DEFAULT_VERIFY_NAMES: ReadonlySet<string> = new Set(["hmac-sha256", "svix"]);

const HUB_RE = /^[a-z][a-z0-9]{0,31}$/;
const NAME_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const FORMAT_RE = /^[a-z][a-z0-9]*(?:\.[a-z0-9][a-z0-9_-]*){1,7}$/;
const HOST_RE = /^(?:\*\.)?(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const PATH_RE = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,255}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const PLUG_ID_RE = /^[a-z][a-z0-9._-]{0,63}$/;

/** ホスト名が宣言に当たるか。*.a.com は b.a.com に当たり、a.com には当たらない */
export function hostAllowed(hosts: readonly string[], hostname: string): boolean {
  const h = hostname.toLowerCase();
  return hosts.some((x) => (x.startsWith("*.") ? h.length > x.length - 1 && h.endsWith(x.slice(1)) : x === h));
}

/** パスが宣言に当たるか。宣言が無ければ全部。頭は区切り（/）で比べる（/v1 は /v1・/v1/… に当たり、/v1beta には当たらない） */
export function pathAllowed(paths: readonly string[], pathname: string): boolean {
  return paths.length === 0 || paths.some((p) => pathname === p || (pathname.startsWith(p) && (p.endsWith("/") || pathname[p.length] === "/")));
}

function toAuth(a: AuthConfig | string | undefined): AuthConfig | undefined {
  if (a === undefined) return { type: "none" };
  if (typeof a === "string") return legacyAuth(a);
  if (typeof a === "object" && a !== null && typeof a.type === "string") return a;
  return undefined;
}

interface Read {
  route?: PlugRoute;
  problems: PlugProblem[];
}

function readPlug(hub: string, name: string, raw: PlugDecl | string, opts: Required<PlugCheckOptions>): Read {
  const problems: PlugProblem[] = [];
  const bad = (code: PlugProblemCode, message: string) => problems.push({ code, hub, plug: name, message });
  const d: PlugDecl = typeof raw === "string" ? { f: raw } : raw;
  if (typeof d !== "object" || d === null) {
    bad("BAD_DECLARATION", "プラグの宣言の形ではありません");
    return { problems };
  }
  if (!NAME_RE.test(name)) bad("BAD_DECLARATION", "プラグの名前は小文字の英数字・_・- です（32 文字まで）");
  if (d.id !== undefined && (typeof d.id !== "string" || !PLUG_ID_RE.test(d.id))) bad("BAD_DECLARATION", "id の形が正しくありません");

  // 形式：api.<ハブ>.… か ai.<ハブ>.…（中継エンドポイントは api だけ）
  const f = d.f;
  const lane = typeof f === "string" ? f.split(".")[0] : undefined;
  if (typeof f !== "string" || !FORMAT_RE.test(f) || (lane !== "api" && lane !== "ai") || f.split(".")[1] !== hub) {
    bad("BAD_DECLARATION", `形式は api.${hub}.… か ai.${hub}.… です`);
  }

  // 宛先
  const hosts = Array.from(d.hosts ?? [], (h) => String(h).toLowerCase());
  for (const h of hosts) {
    if (h.includes("://")) bad("NOT_HTTPS", `宛先はホスト名だけを書きます（https に限ります）：${h.slice(0, 80)}`);
    else if (!HOST_RE.test(h)) bad("BAD_DECLARATION", `宛先のホスト名が正しくありません：${h.slice(0, 80)}`);
  }
  const paths = Array.from(d.paths ?? [], String);
  for (const p of paths) if (!PATH_RE.test(p)) bad("BAD_DECLARATION", `パスの頭は / で始めます：${p.slice(0, 80)}`);

  // 認証の型と API キーの置き場所
  const auth = toAuth(d.auth);
  const type = auth ? opts.authTypes.get(auth.type) : undefined;
  if (!auth || !type) {
    bad("UNKNOWN_AUTH", `認証の型が一覧にありません：${String(typeof d.auth === "string" ? d.auth : auth?.type ?? "").slice(0, 80)}`);
  } else {
    const msg = type.check?.(auth);
    if (msg) bad(msg.includes("https") ? "NOT_HTTPS" : "BAD_DECLARATION", `認証の型 ${type.name}：${msg}`);
  }
  let key: string | null = null;
  if (d.key !== undefined) {
    const k = typeof d.key === "string" ? parsePlugKey(d.key) : undefined;
    if (!k) bad("BAD_DECLARATION", "API キーの置き場所は env:大文字の名前 か vault:大文字の名前 です");
    else if (k.store === "vault" && !opts.vaultHubs.has(hub)) {
      bad("VAULT_NOT_ALLOWED", "vault:名前 は保管庫を持つハブ（HeavyWorker）のプラグだけが使えます。ほかのハブは env:名前 を書きます");
    } else key = d.key as string;
  }
  if (type?.needsKey && d.key === undefined) bad("NO_KEY_REF", `認証の型 ${type.name} には API キーの置き場所（key）が要ります`);
  if (type && !type.needsKey && d.key !== undefined) bad("BAD_DECLARATION", "認証の型 none に API キーの置き場所は書けません");

  // 値の種類：ログイン情報（login）を読めるのは、それを読める型（basic・form-login）だけ。form-login はログイン情報だけを読む
  const keyKind: KeyKind = d.keyKind ?? "apikey";
  if (keyKind !== "apikey" && keyKind !== "login") bad("BAD_DECLARATION", "keyKind は apikey か login です");
  else if (type?.needsKey && !(type.keyKinds ?? ["apikey"]).includes(keyKind)) {
    bad("BAD_DECLARATION", keyKind === "login" ? `認証の型 ${type.name} はログイン情報（keyKind: 'login'）を読めません` : `認証の型 ${type.name} には keyKind: 'login' が要ります`);
  }
  // 型が自分で送る先（ログイン画面など）も、https で hosts に入っていること
  if (auth && type?.ownUrls && !type.check?.(auth)) {
    for (const s of type.ownUrls(auth)) {
      let u: URL | undefined;
      try {
        u = new URL(s);
      } catch {
        u = undefined;
      }
      if (!u || u.protocol !== "https:") bad("NOT_HTTPS", `認証の型 ${type.name} の送り先は https です`);
      else if (!hostAllowed(hosts, u.hostname)) bad("BAD_DECLARATION", `認証の型 ${type.name} の送り先のホスト ${u.hostname.slice(0, 80)} が hosts にありません`);
    }
  }
  if (d.secretBody !== undefined && typeof d.secretBody !== "boolean") bad("BAD_DECLARATION", "secretBody は true か false です");

  const attempts = d.attempts ?? 1;
  if (!Number.isInteger(attempts) || attempts < 1 || attempts > 4) bad("BAD_DECLARATION", "attempts は 1〜4 の整数です");
  if (d.expires !== undefined && (typeof d.expires !== "string" || !DATE_RE.test(d.expires) || Number.isNaN(Date.parse(d.expires)))) {
    bad("BAD_DECLARATION", "expires は YYYY-MM-DD です");
  }

  // Webhook
  let webhook: PlugRoute["webhook"];
  if (d.webhook !== undefined) {
    const w = d.webhook;
    const wl = typeof w?.f === "string" ? w.f.split(".")[0] : undefined;
    if (typeof w?.f !== "string" || !FORMAT_RE.test(w.f) || (wl !== "event" && wl !== "api") || w.f.split(".")[1] !== hub) {
      bad("BAD_DECLARATION", `Webhook の形式は event.${hub}.… か api.${hub}.… です`);
    }
    if (w?.path !== `${HOOK_PATH_PREFIX}${name}`) bad("BAD_HOOK_PATH", `Webhook の受信エンドポイントのパスは ${HOOK_PATH_PREFIX}${name} です`);
    const v = w?.verify;
    if (!v || typeof v.type !== "string" || !opts.verifyTypes.has(v.type)) {
      bad("UNKNOWN_VERIFY", `署名の型が一覧にありません：${String(v?.type ?? "").slice(0, 40)}`);
    }
    if (!v || typeof v.key !== "string") bad("NO_KEY_REF", "Webhook の署名シークレットの置き場所（verify.key）が要ります");
    else {
      try {
        if (parseKeyRef(v.key).store !== "env") bad("BAD_DECLARATION", "署名シークレットの置き場所は env:名前 だけです");
      } catch {
        bad("BAD_DECLARATION", "署名シークレットの置き場所は env:大文字の名前 です");
      }
    }
    if (v?.toleranceSec !== undefined && !(Number.isInteger(v.toleranceSec) && v.toleranceSec >= 1 && v.toleranceSec <= 3600)) {
      bad("BAD_DECLARATION", "toleranceSec は 1〜3600 の整数です");
    }
    if (w && v) webhook = Object.freeze({ f: w.f, path: w.path, verify: Object.freeze({ ...v }) });
  }

  // 中継エンドポイント
  let relay: PlugRoute["relay"];
  if (d.relay !== undefined) {
    const r = d.relay;
    if (lane !== "api") bad("BAD_DECLARATION", "中継エンドポイントのプラグの形式は api です");
    if (type && type.name !== "none") bad("BAD_DECLARATION", "中継エンドポイントは中身を暗号のまま通すので、認証の型は none です");
    if (r?.type === "https") relay = Object.freeze({ type: "https" as const });
    else if (r?.type === "tcp") {
      const m = typeof r.to === "string" ? /^([a-z0-9.-]+):(\d{1,5})$/.exec(r.to.toLowerCase()) : null;
      const port = m ? Number(m[2]) : 0;
      if (!m || port < 1 || port > 65535) bad("BAD_DECLARATION", "Web 以外の中継の宛先（to）は ホスト名:番号 です");
      else if (m[1]!.startsWith("*") || !hosts.includes(m[1]!)) bad("BAD_DECLARATION", "中継の宛先のホスト名は hosts に書いた物（完全一致）です");
      relay = Object.freeze({ type: "tcp" as const, to: String(r.to).toLowerCase() });
    } else bad("BAD_DECLARATION", "中継エンドポイントの型は https か tcp です");
  }

  if (problems.length > 0 || !auth || lane === undefined || !isLane(lane)) return { problems };
  const route: PlugRoute = Object.freeze({
    hub,
    name,
    ...(d.id !== undefined ? { id: d.id } : {}),
    f: f as string,
    lane,
    hosts: Object.freeze(hosts),
    paths: Object.freeze(paths),
    auth: Object.freeze({ ...auth }),
    key,
    keyKind,
    secretBody: d.secretBody === true,
    attempts,
    ...(webhook ? { webhook } : {}),
    ...(relay ? { relay } : {}),
    ...(d.expires !== undefined ? { expires: d.expires } : {}),
  });
  return { route, problems };
}

function resolve(opts: PlugCheckOptions): Required<PlugCheckOptions> {
  return { authTypes: opts.authTypes ?? DEFAULT_AUTH_TYPES, verifyTypes: opts.verifyTypes ?? DEFAULT_VERIFY_NAMES, vaultHubs: opts.vaultHubs ?? DEFAULT_VAULT_HUBS };
}

interface Built {
  table: PlugTable;
  problems: PlugProblem[];
}

function build(hubs: readonly HubPlugs[], opts: PlugCheckOptions): Built {
  const o = resolve(opts);
  const problems: PlugProblem[] = [];
  const routes = new Map<string, PlugRoute>();
  const hooks = new Map<string, PlugRoute>();
  const hostRoute = new Map<string, string>();
  const names = new Map<string, string>();
  const formats: Partial<Record<LaneName, Set<string>>> = {};
  const seenHubs = new Set<string>();
  const addFormat = (f: string) => {
    const lane = f.split(".")[0] as LaneName;
    (formats[lane] ??= new Set()).add(f);
  };

  for (const h of hubs) {
    if (!HUB_RE.test(h.hub)) {
      problems.push({ code: "BAD_DECLARATION", hub: String(h.hub).slice(0, 40), plug: "", message: "ハブ ID が正しくありません" });
      continue;
    }
    if (seenHubs.has(h.hub)) problems.push({ code: "BAD_DECLARATION", hub: h.hub, plug: "", message: "ハブ ID が重複しています" });
    seenHubs.add(h.hub);
    const entries: [string, PlugDecl | string][] = [...Object.entries(h.external ?? {}), ...Object.entries(h.plugs ?? {})];
    for (const [name, raw] of entries) {
      const r = readPlug(h.hub, name, raw, o);
      problems.push(...r.problems);
      if (names.has(name)) problems.push({ code: "NAME_OVERLAP", hub: h.hub, plug: name, message: `プラグの名前 ${name} が ${names.get(name)} にもあります` });
      else names.set(name, h.hub);
      const route = r.route;
      if (!route) continue;
      if (routes.has(route.f)) {
        problems.push({ code: "FORMAT_OVERLAP", hub: h.hub, plug: name, message: `形式 ${route.f} が重なっています` });
        continue;
      }
      // 宛先の重なり（今の N.S Connection と同じ検査）：ほかのハブと同じホストは断る。同じハブの中では重なってよい（先の宣言が URL からの選びに勝つ）
      for (const host of route.hosts) {
        const owner = hostRoute.get(host);
        if (owner !== undefined && routes.get(owner)?.hub !== h.hub) {
          problems.push({ code: "HOST_OVERLAP", hub: h.hub, plug: name, message: `宛先 ${host} は ${owner} にもあります` });
        }
        if (owner === undefined && !host.startsWith("*.")) hostRoute.set(host, route.f);
      }
      routes.set(route.f, route);
      addFormat(route.f);
      if (route.webhook) {
        if (hooks.has(route.webhook.path)) {
          problems.push({ code: "HOOK_PATH_OVERLAP", hub: h.hub, plug: name, message: `Webhook の受信エンドポイント ${route.webhook.path} が重なっています` });
        } else hooks.set(route.webhook.path, route);
        if (routes.has(route.webhook.f) || [...hooks.values()].some((x) => x !== route && x.webhook?.f === route.webhook!.f)) {
          problems.push({ code: "FORMAT_OVERLAP", hub: h.hub, plug: name, message: `形式 ${route.webhook.f} が重なっています` });
        }
        addFormat(route.webhook.f);
      }
    }
  }
  // 送る形式と Webhook の形式が重ならないか（送る形式を後から足した場合）
  for (const r of hooks.values()) {
    if (routes.has(r.webhook!.f)) {
      problems.push({ code: "FORMAT_OVERLAP", hub: r.hub, plug: r.name, message: `形式 ${r.webhook!.f} が送る形式と重なっています` });
    }
  }
  return { table: { routes, hooks, formats, hostRoute }, problems: dedupeProblems(problems) };
}

function dedupeProblems(ps: PlugProblem[]): PlugProblem[] {
  const seen = new Set<string>();
  return ps.filter((p) => {
    const k = `${p.code}|${p.hub}|${p.plug}|${p.message}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/**
 * 配る前の検査（Rhetoric Studio が配布の前に呼ぶ）。問題をすべて並べて返す。空なら配ってよい。
 * 形式の重なり・宛先の重なり・プラグの名前の重なり・認証の型と署名の型があるか・https か・
 * API キーの置き場所が書かれているか・Webhook の受信エンドポイントのパスが正しく重ならないか、を見る。
 */
export function checkPlugs(hubs: readonly HubPlugs[], opts: PlugCheckOptions = {}): PlugProblem[] {
  return build(hubs, opts).problems;
}

export class PlugDeclarationError extends Error {
  readonly problems: readonly PlugProblem[];
  constructor(problems: readonly PlugProblem[]) {
    super(`プラグの宣言が正しくありません：${problems.map((p) => `${p.hub}/${p.plug} ${p.code} ${p.message}`).join(" ／ ")}`);
    this.name = "PlugDeclarationError";
    this.problems = problems;
  }
}

/** 宣言から宛先の表を組む。問題があれば動かす前に止める（PlugDeclarationError） */
export function buildPlugTable(hubs: readonly HubPlugs[], opts: PlugCheckOptions = {}): PlugTable {
  const b = build(hubs, opts);
  if (b.problems.length > 0) throw new PlugDeclarationError(b.problems);
  return b.table;
}
