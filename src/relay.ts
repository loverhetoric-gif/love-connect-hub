// 中継エンドポイント（実行機の上で、作業の間だけ開く中継役）。規格書 第25章。
// 中身を書き換えられない道具（Apple の送る道具・データベースの書き出しの道具 pg_dump など）を、
// 宣言したホスト名（と番号）にだけつなぐ。中身は暗号のまま通し、読まない・書き換えない。
// つなぐたびにエンベロープを 1 通作って記録する（どのプラグ・どこへ・いつからいつまで・送った量と受けた量）。
// Node.js の node:net を使うため、src/index.ts からは出さない（Cloudflare Workers の組み立てに入れない）。
// 読み込みは love-connect-hub/relay から。

import net from "node:net";
import { type Envelope, checkEnvelope, redact } from "./envelope.ts";
import { hostAllowed, type PlugRoute, type PlugTable } from "./plug.ts";
import { createSender } from "./sender.ts";

export interface RelayRecord {
  hub: string;
  plug: string;
  plugId?: string;
  /** 宛先（ホスト名:番号） */
  to: string;
  /** エンベロープ（記録に残してよい形） */
  env?: ReturnType<typeof redact>;
  /** つないだ時刻・切れた時刻（ミリ秒） */
  from: number;
  until: number;
  /** 道具から相手へ送った量・相手から受けた量（バイト） */
  sent: number;
  received: number;
  ok: boolean;
  /** 断った・つなげなかった理由 */
  code?: "NOT_DECLARED" | "HUB_OFF" | "BAD_REQUEST" | "CONNECT_FAILED" | "BAD_ENVELOPE";
}

export interface RelayOptions {
  table: PlugTable;
  /** 中継するプラグの形式。https の中継は複数を並べてよい（宛先はそのどれかの hosts）。Web 以外の中継は 1 つだけ */
  plugs: readonly string[];
  co: string;
  now?: () => number;
  /** 待ち受けの番号（既定 0 ＝空いている番号）。待ち受けは 127.0.0.1 だけ */
  port?: number;
  /** この時刻（ミリ秒）で閉じる。作業の間だけ開くため、決めておく */
  closeAt?: number;
  /** 止めているハブ */
  off?: Iterable<string> | ((hub: string) => boolean);
  /** つなぐたびの記録 */
  onRecord?: (r: RelayRecord) => void;
  /** https の中継で受ける番号（既定 [443]） */
  httpsPorts?: readonly number[];
  /** 相手へつなぐ関数（試験で差し替える。既定は net.connect） */
  connect?: (host: string, port: number) => net.Socket;
}

export interface Relay {
  /** 待ち受けている番号 */
  readonly port: number;
  /** 道具に渡すアドレス（https の中継なら HTTPS_PROXY に入れる） */
  readonly url: string;
  /** 閉じる（つながっている物も切る） */
  close(): Promise<void>;
}

const HEAD_MAX = 8192;

/** 中継エンドポイントを開く。宣言に無い宛先は断る（NOT_DECLARED） */
export async function openRelay(opts: RelayOptions): Promise<Relay> {
  const now = opts.now ?? Date.now;
  const routes: PlugRoute[] = opts.plugs.map((f) => {
    const r = opts.table.routes.get(f);
    if (!r?.relay) throw new Error(`中継エンドポイントの宣言がありません：${f.slice(0, 80)}`);
    return r;
  });
  if (routes.length === 0) throw new Error("中継するプラグがありません");
  const kind = routes[0]!.relay!.type;
  if (routes.some((r) => r.relay!.type !== kind)) throw new Error("https の中継と Web 以外の中継は分けて開きます");
  if (kind === "tcp" && routes.length !== 1) throw new Error("Web 以外の中継は 1 つのプラグごとに開きます");
  const off = opts.off;
  const offSet = typeof off === "function" ? undefined : new Set(Array.from(off ?? []));
  const isOff = (hub: string) => (typeof off === "function" ? off(hub) : offSet!.has(hub));
  const httpsPorts = opts.httpsPorts ?? [443];
  const connect = opts.connect ?? ((host: string, port: number) => net.connect({ host, port }));
  const sockets = new Set<net.Socket>();
  const record = (r: RelayRecord) => {
    try {
      opts.onRecord?.(r);
    } catch {
      /* 記録の失敗で中継を止めない */
    }
  };

  async function envelope(route: PlugRoute, m: string, to: string): Promise<Envelope | undefined> {
    try {
      const env = await createSender({ co: opts.co, by: route.hub, now }).make(route.lane, route.f, { c: 1, b: { m, u: to } });
      return checkEnvelope(env, { formats: opts.table.formats }).ok ? env : undefined;
    } catch {
      return undefined;
    }
  }

  /** つないで、両方向に流す。切れたら 1 通記録する */
  function pipe(client: net.Socket, route: PlugRoute, host: string, port: number, env: Envelope, head: Uint8Array | null, onUp: () => void): void {
    const from = now();
    const who = { hub: route.hub, plug: route.name, ...(route.id ? { plugId: route.id } : {}), to: `${host}:${port}`, env: redact(env), from };
    // エンベロープを作る間に道具が切れていたら、相手へはつながない
    if (client.destroyed) {
      record({ ...who, until: now(), sent: 0, received: 0, ok: false, code: "CONNECT_FAILED" });
      return;
    }
    let sent = head ? head.byteLength : 0;
    let received = 0;
    let up = false;
    let done = false;
    const upstream = connect(host, port);
    sockets.add(upstream);
    const finish = () => {
      if (done) return;
      done = true;
      // https の中継でつなげなかった時は、道具に 502 を返す
      if (!up && head !== null && !client.destroyed) client.end("HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n");
      else client.destroy();
      upstream.destroy();
      record({ ...who, until: now(), sent, received, ok: up, ...(up ? {} : { code: "CONNECT_FAILED" as const }) });
    };
    // 相手につながるまでの待ちは 15 秒まで（つながった後は道具の側の時間に任せる）
    upstream.setTimeout(15_000, () => {
      if (!up) finish();
    });
    upstream.once("connect", () => {
      up = true;
      upstream.setTimeout(0);
      onUp();
      if (head && head.byteLength > 0) upstream.write(head);
      client.on("data", (d: Buffer) => {
        sent += d.byteLength;
      });
      upstream.on("data", (d: Buffer) => {
        received += d.byteLength;
      });
      client.pipe(upstream);
      upstream.pipe(client);
    });
    upstream.on("error", finish);
    upstream.on("close", finish);
    client.on("error", finish);
    client.on("close", finish);
  }

  function refuse(client: net.Socket, route: PlugRoute | undefined, to: string, code: RelayRecord["code"], httpReply: string | null): void {
    const t = now();
    record({ hub: route?.hub ?? "", plug: route?.name ?? "", to: to.slice(0, 300), from: t, until: t, sent: 0, received: 0, ok: false, ...(code ? { code } : {}) });
    if (httpReply) client.end(httpReply);
    else client.destroy();
  }

  function onHttps(client: net.Socket): void {
    // CONNECT の見出しが 15 秒で終わらない接続は切る
    client.setTimeout(15_000, () => {
      if (!client.readableFlowing || client.isPaused()) client.destroy();
    });
    let buf = Buffer.alloc(0);
    const onData = async (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) {
        if (buf.byteLength > HEAD_MAX) {
          client.off("data", onData);
          refuse(client, undefined, "", "BAD_REQUEST", "HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n");
        }
        return;
      }
      client.off("data", onData);
      client.setTimeout(0);
      client.pause();
      const line = buf.subarray(0, buf.indexOf("\r\n")).toString("latin1");
      const rest = new Uint8Array(buf.subarray(end + 4));
      const m = /^CONNECT ([A-Za-z0-9.-]{1,253}):(\d{1,5}) HTTP\/1\.[01]$/.exec(line);
      if (!m) return refuse(client, undefined, line.slice(0, 120), "BAD_REQUEST", "HTTP/1.1 405 Method Not Allowed\r\nconnection: close\r\n\r\n");
      const host = m[1]!.toLowerCase();
      const port = Number(m[2]);
      const route = httpsPorts.includes(port) ? routes.find((r) => hostAllowed(r.hosts, host)) : undefined;
      if (!route) return refuse(client, undefined, `${host}:${port}`, "NOT_DECLARED", "HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n");
      if (isOff(route.hub)) return refuse(client, route, `${host}:${port}`, "HUB_OFF", "HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n");
      const env = await envelope(route, "CONNECT", `${host}:${port}`);
      if (!env) return refuse(client, route, `${host}:${port}`, "BAD_ENVELOPE", "HTTP/1.1 500 Internal Server Error\r\nconnection: close\r\n\r\n");
      pipe(client, route, host, port, env, rest, () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        client.resume();
      });
    };
    client.on("data", onData);
  }

  async function onTcp(client: net.Socket): Promise<void> {
    client.pause();
    const route = routes[0]!;
    const to = (route.relay as { to: string }).to;
    const i = to.lastIndexOf(":");
    const host = to.slice(0, i);
    const port = Number(to.slice(i + 1));
    if (isOff(route.hub)) return refuse(client, route, to, "HUB_OFF", null);
    const env = await envelope(route, "TCP", to);
    if (!env) return refuse(client, route, to, "BAD_ENVELOPE", null);
    pipe(client, route, host, port, env, null, () => client.resume());
  }

  const server = net.createServer((client) => {
    sockets.add(client);
    client.on("close", () => sockets.delete(client));
    client.on("error", () => client.destroy());
    if (kind === "https") onHttps(client);
    else void onTcp(client);
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port ?? 0, "127.0.0.1", () => resolve());
  });
  const port = (server.address() as net.AddressInfo).port;

  let closed: Promise<void> | undefined;
  const close = () => {
    closed ??= new Promise<void>((resolve) => {
      if (timer) clearTimeout(timer);
      for (const s of sockets) s.destroy();
      server.close(() => resolve());
    });
    return closed;
  };
  let timer: ReturnType<typeof setTimeout> | undefined;
  if (opts.closeAt !== undefined) {
    timer = setTimeout(() => void close(), Math.max(0, opts.closeAt - now()));
    timer.unref?.();
  }
  return { port, url: kind === "https" ? `http://127.0.0.1:${port}` : `127.0.0.1:${port}`, close };
}
