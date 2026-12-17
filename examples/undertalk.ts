// サンプル：UnderTalk の代理実行を、LOVE connect HUB の代理実行のインターフェース（KeyBroker）としてつなぐ。
// サーバーは API キーの値を見ない。UnderTalk が、カテゴリで許した接続先・パス・方法の中だけで、送る直前に付ける。
// サーバーが持つのは、UnderTalk の「呼び出し元トークン」だけ（シークレット UNDERTALK_CALLER_TOKEN）。値をこのファイルに書かない。

import { type KeyBroker, callWithKey } from "../src/index.ts";

export interface UnderTalkEnv {
  /** UnderTalk の公開アドレス（https） */
  UNDERTALK_URL: string;
  /** このサーバー用に作った呼び出し元トークン。使えるカテゴリは UnderTalk 側で絞る */
  UNDERTALK_CALLER_TOKEN: string;
}

export function createUnderTalkBroker(env: UnderTalkEnv, doFetch: typeof fetch = fetch): KeyBroker {
  const url = new URL("/v1/call", env.UNDERTALK_URL);
  if (url.protocol !== "https:") throw new Error("UnderTalk の送り先は https にしてください");
  return {
    async call(category, op, args) {
      const res = await doFetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${env.UNDERTALK_CALLER_TOKEN}` },
        body: JSON.stringify({ category, op, args }),
        // 転送は追わない（"error" は Cloudflare の workerd が送る前に例外にするので、"manual" で受けて断る）
        redirect: "manual",
      });
      if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) throw new Error(`UnderTalk が別の場所へ回しました（${res.status}）`);
      const data = (await res.json().catch(() => ({}))) as { result?: unknown; error?: string };
      if (!res.ok) throw new Error(`UnderTalk が断りました（${res.status}）`);
      return data.result;
    },
  };
}

// 使い方（交通費の経路検索の例）：ハブの定義書に「api.transit.navitime は ut:nsc-navitime のキーで送る」と書き、
// サーバーはその参照で代理実行を頼む。返事からキーの値は UnderTalk が消してある。
export async function searchRoute(env: UnderTalkEnv, query: Record<string, string>): Promise<unknown> {
  const broker = createUnderTalkBroker(env);
  return callWithKey("ut:nsc-navitime", broker, "request", {
    method: "GET",
    url: `https://navitime-route-totalnavi.p.rapidapi.com/route_transit?${new URLSearchParams(query)}`,
  });
}
