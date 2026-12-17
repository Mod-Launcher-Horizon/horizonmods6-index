// Calls to the gateway's /internal routes with a GitHub Actions OIDC token (the job needs `permissions: id-token: write`).
export async function oidcToken(audience: string): Promise<string> {
  const url = process.env.ACTIONS_ID_TOKEN_REQUEST_URL, bearer = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!url || !bearer) throw new Error("no OIDC token available: the job needs permissions: id-token: write");
  const res = await fetch(`${url}&audience=${encodeURIComponent(audience)}`, { headers: { Authorization: `Bearer ${bearer}` } });
  if (!res.ok) throw new Error(`OIDC token request failed (${res.status})`);
  return ((await res.json()) as { value: string }).value;
}

/** GATEWAY is the gateway's address, which is also the token audience. */
export async function gateway(path: string, init: RequestInit = {}): Promise<Response> {
  const base = process.env.GATEWAY;
  if (!base) throw new Error("GATEWAY is not set");
  const token = await oidcToken(base);
  const res = await fetch(`${base.replace(/\/$/, "")}/internal${path}`, { ...init, headers: { ...init.headers, Authorization: `Bearer ${token}` } });
  if (!res.ok) throw new Error(`gateway ${path} answered ${res.status}: ${(await res.text()).slice(0, 300)}`);
  return res;
}
