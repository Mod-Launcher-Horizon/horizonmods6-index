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
A separate repository only narrows *who* can reach the signing key: anyone who can change a workflow on `main` can still
make it sign, or print the key. So changes to `main` are locked down, and the key is kept where a workflow change cannot
quietly take it:
1. Create this repository (public) in the org.
2. Protect `main` (ruleset): pull requests only, **2 approving reviews**, review from code owners (`.github/CODEOWNERS`
   covers the workflows, the scripts and the keys), stale approvals dismissed on new commits, no force pushes, no
   bypass. Protect `published`: only the workflow pushes, no force pushes, no deletion.
3. An environment named `index-signing` with **deployment branches limited to `main`**: the signing job runs only from
   `main`, never from another branch, a fork or a pull request.
4. Signing is keyless (see "Key custody" below): no key to create or store. Never reuse a key for development lists: not the app updater's (minisign, in
   `tauri.conf.json`), not the Atlas key. A test in horizonmods6-app fails if an index key equals either.
5. Put the public halves in `keys/index-public.json` (`{ "index-1": "<base64 raw 32-byte key>" }`) and in
   `app/crates/hz-index/src/keys.rs`. The dev key in `test/dev-keys.json` is public and only for tests.
6. Variables: `GATEWAY` (the gateway's address, also the OIDC audience) and `INDEX_MAINTAINERS` (JSON list of logins).
7. Gateway side: see horizonmods6-backend DEPLOY.md, "Release checks and the signed index".

## Key custody
**Decided (2026-12-17): keyless Sigstore.** The sign job requests a short-lived certificate for its own identity
(`sign-index.yml` on `main`) and holds no secret; launchers pin that exact repository, workflow, branch, a GitHub-hosted
runner and the trigger. The signature proves which workflow signed, not that anyone approved, so the branch protection
above stays mandatory. Design and spike results: horizonmods6 proposals, index-signing.md, "Keyless signing".
`scripts/sign-index.ts` signs with sigstore-js; the envelope is `{ index, bundle }`. No `INDEX_SIGNING_KEY` secret is
needed. `keys/index-public.json` and `test/dev-keys.json` only matter for development lists (ed25519).

The options that were weighed:
- **Environment secret** (works today): the private key is the `INDEX_SIGNING_KEY` secret of `index-signing`. Simple,
  but a workflow change that gets through review could print it, and a printed key can then sign anywhere, unseen.
- **Cloud KMS key** (Ed25519, e.g. Google Cloud KMS `EC_SIGN_ED25519`): the key never leaves the KMS; the signing job
  gets permission through GitHub OIDC (this repository, `main`, environment `index-signing`) and asks the KMS to sign.
  A bad workflow change could still get one list signed while it is live, but never the key itself, and every signature
  is in the KMS audit log. Launchers are unchanged (still an ed25519 key).
- **Keyless (Sigstore/cosign)**: no key at all; the signature is bound to this repository's workflow identity and logged
  in a public transparency log. Launchers would need Sigstore verification (a larger change in hz-index).
- **Hardware key**: signing needs a person with the device, so publishing is no longer automatic. Best used as an
  offline *root* that signs the online key's public half with an expiry, so a leaked online key can be replaced quickly.

## Replay protection (in place)
Every signed list has `seq` (previous + 1) and `expiresAt` (14 days after signing). Launchers refuse a lower `seq`, or the
same `seq` with different content, and pause installs and updates once a list expired; the gateway refuses to store a
`seq` that does not go up.

`shared` is horizonmods6-shared (for `checkPack`). It points at the schema 2 branch until that is merged.

## Tests
`pnpm test`: the guards, the checks on built packs, and the golden vector from the launcher (`test/golden-index.json`),
which this repository's signer must reproduce byte for byte.
