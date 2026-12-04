// 試験の共通のツール（出す側・台帳・時計）。test/oauth*.test.ts が使う。
import assert from "node:assert/strict";
import {
  type AppClient,
  type AuthorizeFlow,
  type MemoryAppTokenStore,
  createAppTokenServer,
  createMemoryAppTokenStore,
  generateSigningJwk,
  loadSigningKey,
  parsePreviousJwks,
  pkceChallenge,
  toBase64Url,
} from "../src/index.ts";

export const T0 = 1_800_000_000_000;
export const ISSUER = "https://account.example";
export const APP: AppClient = { id: "heavyworker-ios", app: "heavyworker", aud: "heavyworker", redirectUris: ["com.example.heavyworker:/cb", "https://hw.example/cb"] };
export const PERSON = "11111111-1111-4111-8111-111111111111";

export interface Rig {
  clock: { ms: number };
  store: MemoryAppTokenStore;
  server: ReturnType<typeof createAppTokenServer>;
  jwkJson: string;
  /** ログインしている人（null なら未ログイン） */
  session: { person: string | null };
  flows: { flow: AuthorizeFlow; reason: string }[];
  finished: string[];
  logs: Record<string, string>[];
  /** 直接の呼び出し口（fetch の代わり） */
  fetch: typeof fetch;
}

export async function makeRig(over: { ttl?: { access?: number; refresh?: number; code?: number }; previous?: string; clients?: AppClient[] } = {}): Promise<Rig> {
  const clock = { ms: T0 };
  const store = createMemoryAppTokenStore({ now: () => clock.ms });
  store.addPerson(PERSON);
  const { privateJwk } = await generateSigningJwk("k1");
  const jwkJson = JSON.stringify(privateJwk);
  const sk = (await loadSigningKey(jwkJson))!;
  const session = { person: PERSON as string | null };
  const flows: Rig["flows"] = [];
  const finished: string[] = [];
  const logs: Rig["logs"] = [];
  const server = createAppTokenServer({
    issuer: ISSUER,
    clients: over.clients ?? [APP],
    signingKey: sk,
    previousKeys: parsePreviousJwks(over.previous) ?? [],
    store,
    ttl: over.ttl,
    now: () => clock.ms,
    log: (e) => logs.push(e),
    hooks: {
      person: async (_r, o) => (o.forceLogin ? null : session.person),
      startLogin: async (flow, o) => {
        flows.push({ flow, reason: o.reason });
        return new Response(null, { status: 302, headers: { location: "/auth/login" } });
      },
      finish: (res, ev) => {
        finished.push(ev);
        return res;
      },
    },
  });
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    const res = await server.handle(req);
    return res ?? new Response("not found", { status: 404 });
  }) as typeof fetch;
  return { clock, store, server, jwkJson, session, flows, finished, logs, fetch: f };
}

/** JWT の中身を読む（署名は見ない。試験用） */
export function claimsOf(token: string, part = 1): Record<string, any> {
  const seg = token.split(".")[part]!.replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(seg), (c) => c.charCodeAt(0))));
}

export const verifierOf = () => toBase64Url(crypto.getRandomValues(new Uint8Array(32)));

export async function authorizeUrl(verifier: string, over: Record<string, string | null | undefined> = {}): Promise<string> {
  const p: Record<string, string | null | undefined> = {
    response_type: "code",
    client_id: APP.id,
    redirect_uri: APP.redirectUris[0]!,
    code_challenge: await pkceChallenge(verifier),
    code_challenge_method: "S256",
    state: "st-1",
    ...over,
  };
  const u = new URL(`${ISSUER}/app/authorize`);
  for (const [k, v] of Object.entries(p)) if (v !== null && v !== undefined) u.searchParams.set(k, v);
  return u.toString();
}

export const form = (o: Record<string, string>, extra: string = ""): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(o).toString() + extra,
});

/** 認可してコードを受け取る */
export async function getCode(rig: Rig, verifier: string): Promise<string> {
  const res = await rig.server.authorize(new Request(await authorizeUrl(verifier)));
  assert.equal(res.status, 302);
  const loc = new URL(res.headers.get("location")!);
  const code = loc.searchParams.get("code");
  assert.ok(code, "コードが出る");
  return code;
}

