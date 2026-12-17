# horizonmods6-index

The signed index of HorizonMods releases: which versions moderators approved, the sha256 of every archive and file, and
what was revoked. Launchers install, update and disable mods only from what this index says, and check its signature
with keys built into the launcher (`hz-index` in horizonmods6-app). The gateway decides *which* versions are approved or
revoked; these workflows decide *what the bytes are*, and only they hold the signing key.

| Workflow | Started by | Does |
|---|---|---|
| `check-release.yml` | the gateway, when a version is published | downloads the pack at its pinned commit, hashes it, runs the checks (`checkPack` v2, unlisted code, build output hashes, GitHub attestations, ClamAV), reports to `POST /internal/checks/:id` |
| `sign-index.yml` | the gateway after an approval or revocation, and daily | **build** (no key): state from `GET /internal/index-state`, previous index from the `published` branch, new releases downloaded and re-checked, guards; **sign** (environment `index-signing`, the only job with the key); **publish**: commit to `published`, `POST /internal/index` |
| `ci.yml` | pull requests | tests and typecheck |

Every call to the gateway carries a GitHub Actions OIDC token: the gateway accepts only this repository, its `main`
branch, and the one workflow allowed for each route. There is no shared secret.

## Guards (`scripts/lib/build.ts`)
Any of these fails the run, and the previous index stays live:
1. A signed archive never changes (hashes and locations come from the previous signed index, never from the gateway).
2. Signed entries never disappear; a revocation, once signed, stays.
3. No mass change: more than 5 new revocations or 20 new releases in one run needs a manual run with
   `allow_mass_change`, honoured only when the person who started it is listed in the `INDEX_MAINTAINERS` variable.
A new release whose download differs from what was reviewed, or whose checks now fail, is left out (a warning), not signed.
`expiresAt` is 14 days after signing; the daily run moves it forward.

## Setting it up (admins, once)
1. Create this repository (public) in the org. Protect `main` (reviews required) and `published` (only the workflow pushes).
2. Generate the index keys offline (`index-1`, and `index-2` kept for rotation). Put the base64 PKCS#8 private key of
   `index-1` in the `INDEX_SIGNING_KEY` secret of an environment named `index-signing` that only `main` can use; set
   the variable `INDEX_KEY_ID = index-1`.
3. Put the public halves in `keys/index-public.json` (`{ "index-1": "<base64 raw 32-byte key>" }`) and in
   `app/crates/hz-index/src/keys.rs`. The dev key in `test/dev-keys.json` is public and only for tests.
4. Variables: `GATEWAY` (the gateway's address, also the OIDC audience) and `INDEX_MAINTAINERS` (JSON list of logins).
5. Gateway side: see horizonmods6-backend DEPLOY.md, "Release checks and the signed index".

`shared` is horizonmods6-shared (for `checkPack`). It points at the schema 2 branch until that is merged.

## Tests
`pnpm test`: the guards, the checks on built packs, and the golden vector from the launcher (`test/golden-index.json`),
which this repository's signer must reproduce byte for byte.
