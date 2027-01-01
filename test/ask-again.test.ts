import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Refused, askAgain, gateway, gatewayJson, postIndex } from "../scripts/lib/gateway.js";

const now = async () => {};
const closing: (() => void)[] = [];
afterEach(() => { closing.splice(0).forEach((f) => f()); vi.unstubAllEnvs(); vi.restoreAllMocks(); });

/** A gateway and GitHub's token address on this computer. `answers` are given one after the other, the last one for good. */
async function serve(...answers: ((q: IncomingMessage, s: ServerResponse) => void)[]) {
  vi.spyOn(console, "log").mockImplementation(() => {});
  const asked: string[] = [];
  const server = createServer((q, s) => {
    q.resume().on("end", () => {
      if (q.url!.startsWith("/oidc")) return void s.end('{"value":"t"}');
      asked.push(`${q.method} ${q.url}`);
      (answers.length > 1 ? answers.shift()! : answers[0]!)(q, s);
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  closing.push(() => { server.closeAllConnections(); server.close(); });
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  for (const [k, v] of Object.entries({ GATEWAY: base, ACTIONS_ID_TOKEN_REQUEST_URL: `${base}/oidc?x=1`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: "b" })) vi.stubEnv(k, v);
  return asked;
}
const say = (status: number, text: string) => (_: IncomingMessage, s: ServerResponse) => void s.writeHead(status).end(text);
const drop = (_: IncomingMessage, s: ServerResponse) => void s.destroy();
const half = (_: IncomingMessage, s: ServerResponse) => { s.writeHead(200, { "content-length": 99 }); s.write('{"mo', () => s.destroy()); };

describe("a gateway in trouble for a moment", () => {
  it("does not end a run, which would leave a revocation to the next day", async () => {
    const asked = await serve(say(503, "{}"), drop, half, say(200, '{"mods":[]}'));
    expect(await gatewayJson("/index-state", now)).toEqual({ mods: [] });
    expect(asked).toHaveLength(4);
  });

  it("is asked four times and no more, and never again after a refusal", async () => {
    const waits: number[] = [];
    const wait = async (ms: number) => void waits.push(ms);
    vi.spyOn(console, "log").mockImplementation(() => {});
    await expect(askAgain(() => Promise.reject(new Error("down")), wait)).rejects.toThrow("down");
    expect(waits).toEqual([5_000, 15_000, 40_000]);
    const asked = await serve(say(403, '{"code":"wrong_workflow"}'));
    await expect(gatewayJson("/index-state")).rejects.toThrow(/403.*wrong_workflow/);
    expect(asked).toHaveLength(1);
  });

  it("gets a report only once, and the signed index until it has it", async () => {
    let asked = await serve(say(502, "{}"), say(200, "{}"));
    await expect(gateway("/rescan", { method: "POST", body: "{}" })).rejects.toThrow("502");
    expect(asked).toHaveLength(1);

    const body = new TextEncoder().encode("{}");
    asked = await serve(drop, say(200, '{"seq":5}'));
    expect(await postIndex(body, now)).toBe('{"seq":5}');
    // it stored the index, but its answer was lost
    const older = say(200, '{"seq":4}'), stale = say(409, '{"code":"stale_seq"}');
    asked = await serve(say(502, "{}"), stale, older, say(200, "{}"));
    expect(await postIndex(body, now)).toContain("earlier try");
    expect(asked.slice(2)).toEqual(["GET /v1/index", "GET /v1/index"]);
    // it was stopped after writing down the number, and still hands out the index before
    await serve(say(502, "{}"), stale, older);
    await expect(postIndex(body, now)).rejects.toThrow("does not hand the index out");
    for (const first of [say(409, '{"code":"stale_seq"}'), say(409, '{"code":"seq_gap"}')]) {
      asked = await serve(first);
      await expect(postIndex(body, now)).rejects.toThrow(Refused);
      expect(asked).toHaveLength(1);
    }
  });
});
