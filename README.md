# horizonmods6-index

The signed index of HorizonMods releases: which versions moderators approved, the sha256 of every archive and file, and
what was revoked. Launchers install, update and disable mods only from what this index says, and check that
this repository's `sign-index.yml` workflow signed it; its identity is built into the launcher (`hz-index` in horizonmods6-app).
The gateway decides *which* versions are approved or revoked; the workflows here decide *what the bytes are*, and only
`sign-index.yml` can sign. There is no signing key (see "Key custody").

| Workflow | Started by | Does |
|---|---|---|
| `check-release.yml` | the gateway, when a version is published | downloads the pack at its pinned commit, hashes it, runs the checks (`checkPack` v2, unlisted code, build output hashes, GitHub attestations, a look at each program's imports and addresses, ClamAV, YARA rules from `scripts/rules.yar`), reports to `POST /internal/checks/:id` |
| `sign-index.yml` | the gateway after an approval or revocation, and daily | **state**: the approved releases (`GET /internal/index-state`) and the previous index, both from the gateway, the index never older than the one on the `published` branch (one stored a moment ago may take a minute or more to be handed out: the run asks again for about two minutes); **hash**: hashes the files of new releases; **build**: downloads and checks the new releases again, applies the guards; **sign** (environment `index-signing`): reads the state itself, checks the result and signs it without a key; **publish**: `POST /internal/index`; **mirror**: a copy on the `published` branch |
| `rescan.yml` | daily | scans every published release again with that day's ClamAV signatures and the current YARA rules; findings go to `POST /internal/rescan` as alerts for the moderators |
| `ci.yml` | pull requests | tests and typecheck |

Every call to the gateway carries a GitHub Actions OIDC token: the gateway accepts only this repository, its `main`
branch, and the one workflow allowed for each route. There is no shared secret. What the signing run reads and the index it sends are
asked for or sent again for about a minute when the gateway or GitHub does not answer, answers half or is in trouble: a run that ends
there leaves its revocation to the next decision or the daily run. A refusal ends it at once. Sigstore is asked again in the same way, for
its public root and for the signature. "does not verify: stop and investigate" is said only of a signature that was checked; when the root could
not be fetched, the run says that.

## Guards (`scripts/lib/build.ts`)
Any of these fails the run, and the previous index stays live:
1. A signed archive never changes (hashes and locations come from the previous signed index, never from the gateway).
2. Signed entries never disappear; a revocation, once signed, stays until two admins overturn it.
3. No mass change: more than 5 new revocations, 5 lifted ones, 5 changed 18+ marks or 20 new releases in one run needs a manual run with
   `allow_mass_change`, honoured only when the person who started it is listed in the `INDEX_MAINTAINERS` variable.
   Revoking a creator counts once for each of their mods, so one with more than 5 mods stops here too. The run's page lists
   what is waiting and what to do; until then nothing reaches players, not even other revocations.
The sign job does not take the build job's word (`scripts/lib/successor.ts`). It reads the gateway's state itself and refuses a
payload whose names, revocations or files are not what the gateway reports, whether made up or left out; a signed
revocation still stays until two admins overturned it. Withdrawals and 18+ marks are signed as they are at that moment, so a creator
who hides a mod during a run holds up nobody. A revocation decided between the two jobs stops that run. The gateway
starts a run for every decision, so the next one carries it; if none follows, start `sign-index` by hand.

It also refuses fields it does not know and anything a launcher could not read (`scripts/lib/shape.ts`), because launchers refuse the
whole index over one malformed release. The hashes of a new release's files must be the ones a separate **hash** job got, which
does nothing with the packs but hash them, with another zip reader (`scripts/hash-releases.ts`, `scripts/hash-zip.py`). Each of the
two jobs downloads for at most 5 minutes in all; a release that does not fit waits for the next run, so revocations do not.
The sign job sets `issuedAt` itself, so a slow build or a wait for the signing does not stop a run. It takes the hashes and the
payload only with the sha256 the job that made them gave as its output, and publish and mirror take the signed index the same way.

A new release whose download differs from what was reviewed, whose files are not the ones listed for review, or whose checks now fail, is left out (a warning), not signed.
`expiresAt` is 14 days after signing; the daily run moves it forward.

## Key custody
**Keyless Sigstore.** The sign job requests a short-lived certificate for its own identity
(`sign-index.yml` on `main`) and holds no secret; launchers pin that exact repository, workflow, branch, a GitHub-hosted
runner and the trigger. The signature proves which workflow signed, not that anyone approved, so the protection of
`main` stays mandatory: every change needs a pull request, passing tests and the approval of a code owner
(`.github/CODEOWNERS`) other than the one who pushed last. Design and spike results: horizonmods6 proposals, index-signing.md, "Keyless signing".
`scripts/sign-index.ts` signs with sigstore-js; the envelope is `{ index, bundle }`. The scripts compare
the signer's whole name, as the launcher does (`exactly` in `scripts/lib/canon.ts`). No `INDEX_SIGNING_KEY` secret is
needed. `keys/index-public.json` and `test/dev-keys.json` only matter for development lists (ed25519).

## Replay protection (in place)
Every signed list has `seq` (previous + 1) and `expiresAt` (14 days after signing). Launchers refuse a lower `seq`, or the
same `seq` with different content, and pause installs and updates once a list expired; the gateway refuses to store a
`seq` that does not go up.

`shared` is horizonmods6-shared (for `checkPack`), at a commit of its `main` branch.

## Tests
`pnpm test`: the guards, the checks on built packs, and the golden vector from the launcher (`test/golden-index.json`),
which this repository's signer must reproduce byte for byte.
