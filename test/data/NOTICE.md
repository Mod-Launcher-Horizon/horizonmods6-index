These files are test data from the `sigstore-verify` 0.18.0 crate (sigstore/sigstore-rust, Apache-2.0), unchanged:
- `workflow.sigstore.json` (upstream `bundle_v3_github.whl.sigstore`): a real bundle signed by a GitHub Actions release
  workflow, recorded in the public Rekor log.
- `person.sigstore.json` and `person.txt` (upstream `cosign-v3-blob.*`): a message signature over a file, signed by a
  person through GitHub sign-in.
