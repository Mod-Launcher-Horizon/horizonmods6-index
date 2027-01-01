// Calls to the gateway's /internal routes with a GitHub Actions OIDC token (the job needs `permissions: id-token: write`).
const WAITS_MS = [5_000, 15_000, 40_000], ANSWER_MS = 30_000;
/** An answer that says no. Asking again would get the same one. */
export class Refused extends Error {
  constructor(message: string, readonly status: number, /** It was asked more than once. */ readonly again = false) { super(message); }
}

/**
 * Asks, and asks again for about a minute when there is no answer, half of one, or one that says the server is in trouble. A run
 * that such a moment ends leaves its approval or revocation to the next decision or the daily run, which can be a day away.
 */
export async function askAgain<T>(ask: (init: RequestInit) => Promise<T>, wait = (ms: number) => new Promise<unknown>((done) => setTimeout(done, ms))): Promise<T> {
  for (let n = 0; ; n++) {
    try {
      return await ask({ signal: AbortSignal.timeout(ANSWER_MS) });
    } catch (e) {
      if (e instanceof Refused) throw n ? new Refused(e.message, e.status, true) : e;
      if (n === WAITS_MS.length) throw e;
      console.log(`asking again in ${WAITS_MS[n]! / 1000} seconds: ${(e as Error).message.replace(/\s+/g, " ").slice(0, 300)}`);
      await wait(WAITS_MS[n]!);
    }
  }
}

/** The error for an answer that is not a success: a busy or broken server is worth asking again, a refusal is not. */
export const notOk = (status: number, message: string) => (status === 429 || status >= 500 ? new Error(message) : new Refused(message, status));

export async function oidcToken(audience: string, init: RequestInit = {}): Promise<string> {
  const url = process.env.ACTIONS_ID_TOKEN_REQUEST_URL, bearer = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!url || !bearer) throw new Refused("no OIDC token available: the job needs permissions: id-token: write", 0);
  const res = await fetch(`${url}&audience=${encodeURIComponent(audience)}`, { ...init, headers: { Authorization: `Bearer ${bearer}` } });
  if (!res.ok) throw notOk(res.status, `OIDC token request failed (${res.status})`);
  return ((await res.json()) as { value: string }).value;
}

/** GATEWAY is the gateway's address, which is also the token audience. */
function address(): string {
  const base = process.env.GATEWAY;
  if (!base) throw new Refused("GATEWAY is not set", 0);
  return base;
}

async function call(path: string, init: RequestInit, token: string): Promise<Response> {
  const res = await fetch(`${address().replace(/\/$/, "")}/internal${path}`, { ...init, headers: { ...init.headers, Authorization: `Bearer ${token}` } });
  if (!res.ok) throw notOk(res.status, `gateway ${path} answered ${res.status}: ${(await res.text()).slice(0, 300)}`);
  return res;
}

/** Sends a report, once: one that arrived twice would count twice. */
export async function gateway(path: string, init: RequestInit = {}): Promise<Response> {
  return call(path, init, await askAgain((i) => oidcToken(address(), i)));
}

/** What the gateway answers to a question, whole. */
export const gatewayJson = <T>(path: string, wait?: (ms: number) => Promise<unknown>): Promise<T> => askAgain(async (init) => (await (await call(path, init, await oidcToken(address(), init))).json()) as T, wait);

/** Ends well once the gateway hands out exactly this index. One stored a moment ago can take a minute to be handed out. */
const served = (body: Uint8Array<ArrayBuffer>, wait?: (ms: number) => Promise<unknown>): Promise<void> => askAgain(async (init) => {
  const res = await fetch(`${address().replace(/\/$/, "")}/v1/index`, { ...init, headers: { "cache-control": "no-cache" } });
  if (!res.ok || !Buffer.from(await res.arrayBuffer()).equals(body)) throw new Error("the gateway took the number of this index but does not hand the index out");
}, wait);

/**
 * Sends the signed index. When the answer to the first try was lost, the gateway may have stored it, and refuses the same number the
 * second time. It may also have been stopped between writing down the number and storing the index, so what it hands out decides:
 * a run that ends well without its index there would hide that a revocation reaches nobody.
 */
export async function postIndex(body: Uint8Array<ArrayBuffer>, wait?: (ms: number) => Promise<unknown>): Promise<string> {
  try {
    return await askAgain(async (init) => (await call("/index", { ...init, method: "POST", headers: { "content-type": "application/json" }, body }, await oidcToken(address(), init))).text(), wait);
  } catch (e) {
    if (e instanceof Refused && e.again && e.status === 409 && e.message.includes("stale_seq")) {
      await served(body, wait);
      return "stored by an earlier try";
    }
    throw e;
  }
}
