# Offline release inventory verification

The additive [release workflow](../.github/workflows/release-attestation.yml)
uses GitHub OIDC and Sigstore through the maintained official `actions/attest`
action. It attests the published release's `SHA256SUMS` only after comparing its
exact bytes with the inventory in the selected tag. It does not attest every
release attachment or rebuild the payload. The release must already contain a
`SHA256SUMS` asset. Stable tags must have the form `vMAJOR.MINOR.PATCH`.

The workflow runs on release publication or an explicit manual tag selection.
It has no pull-request trigger and executes no scripts from the selected tag.
Only the attestation job has `id-token: write` and `attestations: write`;
repository contents remain read-only. The bundle and matching inventory are
saved as an Actions artifact for 90 days, rather than modifying a release.
Download and retain this material before expiration. A missing/failed workflow
or bundle is unavailable provenance, not a successful verification.

## Prepare on a trusted connected machine

Use an already trusted current GitHub CLI with `gh attestation` support. Replace
`OWNER/REPO` with the independently established canonical repository. Download
the intended release's `SHA256SUMS` and the matching workflow artifact (Actions
run page), preserving the bundle filename. Alternatively, after a successful
attestation run, download the bundle through the established CLI:

```sh
gh attestation download SHA256SUMS -R OWNER/REPO
gh attestation trusted-root > trusted_root.jsonl
```

Record the CLI version, acquisition date, canonical repository, intended tag,
workflow revision and the actual bundle filename. Obtain the workflow revision
from the trusted run, independently of the untrusted artifact. Transfer the
inventory, bundle, trusted roots, trusted CLI and intended payload to the offline
machine through an authenticated channel. Protect the roots independently;
roots supplied only alongside an untrusted payload are not a trust anchor.
Refresh roots on a trusted connected machine under your verification policy;
offline verification cannot discover later root changes or revocation events.

While connected, also record the canonical repository's immutable numeric ID:

```sh
gh api repos/OWNER/REPO --jq .id
```

## Verify offline

Substitute the actual downloaded bundle path and the independently trusted full
commit of the workflow that issued the attestation:

```sh
gh attestation verify SHA256SUMS -R OWNER/REPO \
  --bundle BUNDLE.jsonl --custom-trusted-root trusted_root.jsonl \
  --signer-workflow OWNER/REPO/.github/workflows/release-attestation.yml \
  --signer-digest WORKFLOW_COMMIT --deny-self-hosted-runners
```

Require exit status zero before using this inventory. Then, from the extracted
payload root, check its listed files with the platform's checksum tool, for
example `sha256sum --check SHA256SUMS` on Linux. Require every listed file to
pass. Check the expected payload inventory separately: checksum verification
does not reject unlisted additional files. Do not execute the payload to verify
it. The bundle validates the checksum inventory's bytes; hashes alone do not
identify a publisher.

`--signer-digest` binds the workflow revision, which may differ from the release
tag commit for manual runs. This job checks out the requested tag but OIDC
identity describes the workflow invocation ref; do not assume a manual run's
`--source-ref` is the requested release tag. Inspect the verified certificate and
run metadata against your approved revision and selection policy.

With a local bundle, repository/owner names are checked against names recorded
at issuance. Offline verification cannot establish current ownership after a
rename or name reuse. Establish canonical identity while connected and retain
its evidence. Repeat the offline verify command above with these output flags
to extract the signed repository identity:

```sh
--format json --jq '.[].verificationResult.signature.certificate.sourceRepositoryIdentifier'
```

Require every returned identifier to equal the independently saved repository
ID, with a missing identifier treated as failure. Use online verification
separately when current identity matters.

This path establishes conventional Sigstore provenance of the inventory under
the accepted workflow identity. It is not post-quantum verification, QSM or
QCQM validation, a maintainer signature, a code safety assessment, or proof that
the payload was built correctly. Owner signing remains a separate operation.
Local structural checks do not establish working GitHub OIDC issuance or an
offline acceptance test; those remain pending until a real authorized run and
verification with a real bundle.

Primary references: [official action](https://github.com/actions/attest),
[offline verification](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline),
[verify CLI](https://cli.github.com/manual/gh_attestation_verify), and
[trusted roots CLI](https://cli.github.com/manual/gh_attestation_trusted-root).
