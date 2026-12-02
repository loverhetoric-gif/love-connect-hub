// 相互の確認用の「アプリ向けのトークンを出す側」。TypeScript の createAppTokenServer（src/oauth.ts）を手元で動かし、
// Swift のクライアント（HubOAuthClient）が本物の出す側と話せるかを確かめる（swift/README.md の手順）。
// ログインは常に済んでいる試験用の hooks。キー・人・台帳はその場で作る使い捨て（メモリ）。外へは出さない。
// 出す側の issuer は https だけなので（第18章）、手元の http://localhost の確認では、戻り先の転送（Location）の iss だけを
// 手元のアドレスに書き換えて渡す。コード・トークンの扱いは本物のまま。
import { createServer } from "node:http";
import { createAppTokenServer, createMemoryAppTokenStore, generateSigningJwk, loadSigningKey } from "../../src/index.ts";

const PERSON = "11111111-1111-4111-8111-111111111111";
const ISS = "https://interop.example";
const store = createMemoryAppTokenStore();
store.addPerson(PERSON);
const sk = (await loadSigningKey(JSON.stringify((await generateSigningJwk("interop")).privateJwk)))!;
const app = createAppTokenServer({
  issuer: ISS,
  clients: [{ id: "swift-app", app: "swiftapp", aud: "swiftapp", redirectUris: ["com.example.swiftapp:/cb"] }],
  signingKey: sk,
  store,
  hooks: { person: async () => PERSON, startLogin: async () => new Response("login", { status: 500 }) },
});

let local = "";
const server = createServer(async (req, res) => {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const request = new Request(`${ISS}${req.url}`, { method: req.method, headers: req.headers as Record<string, string>, body: chunks.length ? Buffer.concat(chunks) : null });
  const r = (await app.handle(request)) ?? new Response("not found", { status: 404 });
  const headers = Object.fromEntries(r.headers);
  if (headers.location) {
    const u = new URL(headers.location);
    if (u.searchParams.get("iss") === ISS) {
      u.searchParams.set("iss", local);
      headers.location = u.toString();
    }
  }
  res.writeHead(r.status, headers);
  res.end(Buffer.from(await r.arrayBuffer()));
});
server.listen(0, "127.0.0.1", () => {
  local = `http://localhost:${(server.address() as { port: number }).port}`;
  console.log(JSON.stringify({ url: local }));
});
