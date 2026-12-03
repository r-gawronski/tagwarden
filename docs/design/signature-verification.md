# Cosign signature verification

Status: Implemented (2026-12-03). Backlog TW-2. Threat model T1, T3, T19,
phase 3. Builds on the `sourceVerification` list from
`docs/design/helm-repo.md` (TW-1). Line refs are origin/main a853174.

## Goal

The platform team pins who must have signed what a source publishes. A
sync Job then copies a digest only when a cosign signature on that digest
verifies offline against the pinned identities or keys. This closes the
gap in T3: today whoever holds the TLS-inspecting proxy CA can replace any
mirrored artifact, because the proxy also answers the tag-to-digest
lookup.

Out of scope:

- Re-signing mirrored artifacts with a platform key (T4, later work with
  SBOM step 8).
- Attestation policies (SLSA provenance, vulnerability attestations). Only
  signatures on the digest.
- Notation signatures. They are copied as referrers today and stay
  unverified.
- Classic Helm `.prov` (TW-1, `helmProvenance`).
- Online Rekor or Fulcio calls, and TUF fetches at verify time.

## Constraints

- Verification runs in the sync Job, before anything of the tag is
  pushed. The Job already reaches the source through the proxy and lists
  referrers and cosign tags (sync.go:626-720).
- Offline: the Job verifies against a trusted root it reads from a mounted
  file. It never calls Fulcio, Rekor, a TSA or a TUF repository.
- Policy lives on `ClusterMirrorTarget` only. Tenants cannot disable or
  weaken it. No field on `ArtifactMirror`.
- `CLAUDE.md` already names sigstore as an allowed dependency. Use
  `github.com/sigstore/sigstore-go` for all cryptographic checks. Do not
  hand-roll certificate, SCT or transparency log verification.
- The termination message stays untrusted (T12).

## Facts that shape the design

Rows marked "spike" are checked in step 0.

| Item | Value |
|------|-------|
| go.mod today | No sigstore module. `golang.org/x/crypto` is in the graph only indirectly. sigstore-go brings go-tuf v2, protobuf-specs and the transparency-dev libraries (spike: binary size, `govulncheck`, NOTICE). |
| Signature formats | Legacy: tag `sha256-<hex>.sig`, layers `application/vnd.dev.cosign.simplesigning.v1+json`, signature, certificate, chain and Rekor bundle in layer annotations. Current (cosign v3 default): OCI 1.1 referrer with `artifactType` `application/vnd.dev.sigstore.bundle.v0.3+json`. Spike 2 found the latter on a chart in ghcr. |
| What is signed | The digest the signer named, usually the index of a multi-arch image (`cosign sign image:tag`). `--recursive` also signs each child. |
| Legacy payload | `critical.image.docker-manifest-digest` is the signed digest. `critical.identity.docker-reference` is the repository at signing time; it changes when images move, and cosign does not require it to match. |
| sigstore-go verify | `verify.NewVerifier(trustedMaterial, opts)` with `WithArtifactDigest` and a certificate identity policy (issuer and SAN, exact or regexp). Needs at least one observer timestamp (tlog entry or RFC 3161) for keyless. Legacy `.sig` needs an adapter to `verify.SignedEntity` (spike: cosign has one; copy the idea, not the package). |
| Bundle content for images (spike) | Whether cosign v3 writes a DSSE envelope with an in-toto statement whose subject is the digest, or a message signature over the simplesigning payload. Both reduce to "the signed digest equals d". |
| Trusted root | `trusted_root.json` (protobuf-specs `TrustedRoot`): Fulcio CAs, Rekor keys, CT log keys, TSAs, each with a `validFor` window. It has no expiry of its own. The public-good instance publishes it through TUF. |
| Test helper | sigstore-go `pkg/testing/ca.VirtualSigstore` mints certificates, tlog entries and a matching trusted root, all in memory. |

## Policy API

Each `sourceVerification` entry (TW-1) gets `action` and `cosign`:

```yaml
apiVersion: mirror.tagwarden.dev/v1alpha1
kind: ClusterMirrorTarget
metadata: {name: platform}
spec:
  trustedRoot:                                  # <- needed for keyless
    secretRef: {name: sigstore-trusted-root, key: trusted_root.json}
    notAfter: "2027-06-01T00:00:00Z"
  sourceVerification:                           # <-
  - registry: ghcr.io
    repositoryPrefix: example-org
    action: Block                               # Block (default) or Report
    cosign:
      keyless:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: '^https://github\.com/example-org/[^/]+/\.github/workflows/release\.yaml@refs/tags/v'
      keys:
      - publicKey: |
          -----BEGIN PUBLIC KEY-----
          ...
          -----END PUBLIC KEY-----
```

- Matching: `registry` as in `allowedSources` (Docker Hub names folded),
  `repositoryPrefix` on whole path segments, longest prefix wins (TW-1).
  No matching entry: no verification for that source, as today.
- `keyless[]`: `issuer` (exact) and one of `subject` (exact) or
  `subjectRegExp` (RE2, anchored by the user, at most 512 bytes, compiled
  program capped as tag patterns are, T7). At most 10.
- `keys[]`: PEM public keys inline (ECDSA P-256/P-384, Ed25519, RSA >= 2048).
  Public keys are not secret, and the target is platform-owned. At most 10.
- A signature passes when any listed identity or key verifies it.
  `keyless` and `keys` may both be set.
- `cosign` applies to `Image` and `HelmOCI` mirrors. `helmProvenance`
  applies to `HelmRepo`. An entry that matches a mirror but has no check
  for its type gives `Ready=False` with reason `VerificationUnsupported`
  and no CronJob. This fails loudly instead of verifying nothing.
- `action: Report` copies anyway and reports. `Block` copies nothing of a
  tag that fails. The default is `Block`, as the `.prov` check of TW-1.
- `trustedRoot` is required when any entry has `keyless`; CEL enforces it.
- The controller validates at reconcile: PEM keys parse, regexps compile,
  the trusted root Secret exists and parses. A bad policy sets the target
  `Ready=False` (`InvalidVerificationPolicy`, `InvalidSecret`), so its
  mirrors stop, like other target errors.

### Offline trusted root

Decided (user, 2026-12-03, open question 1): the trusted root comes from a
Secret only, never bundled in the image. Reasons:

- The trust anchors stay a platform decision (T19). A root bundled in the
  image would change with every operator upgrade, without anyone looking.
- Regulated users often run their own Fulcio and Rekor. Their root is
  never in our image.
- A bundled root ages with the image. Old operator versions would verify
  against stale keys or stop working on a date nobody chose.
- One code path: the Job always reads one file.

Key-only policies need no trusted root at all, so the common air-gapped
case of key-signed internal images works without one.

Expiry. `trusted_root.json` has no expiry, so the platform team sets
`trustedRoot.notAfter` when it refreshes the Secret. The controller and
the Job both refuse a root past `notAfter`. The target gets
`TrustedRootReady=False` with reason `Expired`, keyless verification
fails with reason `TrustedRootExpired`, and key checks keep working. The
gauge `tagwarden_trusted_root_not_after_timestamp_seconds{target}` lets
TW-9 alert 14 days ahead. CEL cannot compare with the current time, so
the controller adds a warning to the `TrustedRootReady=True` message when
`notAfter` is more than a year ahead.

Decided (user, 2026-12-03): the expiry is `notAfter`, set by the platform
team (above). Rejected alternative: the Secret also holds the TUF `root.json` and
`targets.json`, and the Job checks their signatures and uses the signed
`targets.json` expiry. That ties expiry to the publisher's signed date,
but needs the TUF client in the Job, does not fit private Sigstore
deployments without TUF, and the public-good expiry periods would force
refreshes on Sigstore's schedule (spike: check them).

Refresh, documented in `docs/install.md`: on a connected machine, fetch
the root through the TUF client (`cosign initialize`, then copy
`trusted_root.json` from the cosign TUF cache; spike confirms the path),
or take it from the private Sigstore deployment. Then update the Secret
and `notAfter` together. Rotation never needs an operator upgrade.

### Tenants and stricter identities

Decided (user, 2026-12-03, open question 2): tenants may not add stricter
identities. Mirrors of one source share a target path (T17), so a
stricter tenant policy would block a tag that another tenant's mirror
copies to the same path, and the result would depend on which Job ran
last. The signatures are copied with the image, so a tenant who wants a
narrower signer checks it at admission in its own cluster (Kyverno or
policy-controller). The docs show how. This keeps the API small; a
per-mirror field can be added later without breaking anything.

## Sync Job

Spec: `syncspec.Spec` gets `verification` (omitted when no entry matches,
so other specs and golden files do not change): `action`, `keyless`,
`keys` and `trustedRoot` (`true` when mounted, plus `notAfter`). The
trusted root Secret is mounted read-only at a fixed path only in pods
whose source has a keyless policy (T11).

Flow of one tag, in `tag` (sync.go:353):

1. Resolve the source tag to digest d once (unchanged).
2. Collect candidates for d from the source: referrers whose
   `artifactType` is a sigstore bundle media type and whose manifest
   `subject` is d (the check sync.go:660 already does), and the
   `sha256-<hex>.sig` tag. At most 20 candidates, each counted in the
   referrer budget (`maxArtifactSize`, T10). Layers must be JSON and at
   most 1 MiB.
3. Verify each candidate with sigstore-go until one passes: the signed
   digest is d, the certificate chains to a Fulcio CA in the trusted root
   valid at the observed time, the identity matches, and there is a
   verified tlog entry or signed timestamp, or the signature verifies
   with a listed key. A keyless signature with no observer timestamp
   fails (`NoTimestamp`).
4. On failure the tag gets a reason: `NoSignature`, `IdentityMismatch`,
   `InvalidSignature`, `NoTimestamp`, `TrustedRootExpired`. Under `Block`
   nothing of the tag is pushed and it is reported `Unverified`, like a
   gate `Blocked` tag. Under `Report` the copy goes on.
5. The referrer copy later in the flow is unchanged. The candidate
   listing of step 2 is kept for it, so the source is listed once.

Multi-arch: verify the digest the tag resolves to, the index. Children
are bound by the index content. A publisher that signs only children
fails `NoSignature`; the docs say to ask for index signatures. No
per-platform option until someone needs it.

Present tags (already on the target with the same digest) are verified
on every run too. The Job lists their referrers anyway, and verification
is local crypto. Status then always reflects the current policy. A
present tag that fails is reported `Unverified` but never untagged, as
with SBOMs (T40). A mutated tag under `Overwrite` is verified before it
moves.

Gate and SBOM: verification runs before the scan, so an unverified tag
under `Block` is never scanned. Re-scan Jobs do not verify; they copy
nothing.

## Status, Events, metrics, audit

- Report: Jobs with `verification` write version 2 with optional fields
  `verified` (count) and `unverified` (at most 10 of tag, digest, reason).
  `ParseReport` checks the reason enum, tag and digest patterns and the
  count (T12). A version 1 report may not carry them.
- Mirror condition `SignatureVerified`: `True`/`Verified`, `False`/
  `Unverified` (message lists tags and reasons), `False`/`Reported` under
  `Report`. Absent when no policy matches.
- Warning Event `SignatureUnverified` per tag and digest, at most 5 per
  run. For generated mirrors the pod relay sends `MirrorRefused` with the
  reason, as for gate blocks.
- Counter `tagwarden_signature_verification_failures_total{target,reason}`
  and the trusted root gauge above. TW-9 rules: failures increased, root
  expires within 14 days.
- Target condition `TrustedRootReady` (`NotConfigured` is not used: no
  keyless policy means no condition).
- Audit line (synccmd.go:498): `signature` (`verified`, `unverified`,
  `reported`) and the signer (issuer and subject, or the key's SHA-256
  fingerprint). This is the T20 record of who vouched for each digest.

## Threat model changes

- T1: cosign verification "in place" for sources with a policy.
- T3: replace "Until phase 3 the proxy CA is fully trusted" with: "For
  sources with a cosign policy the proxy can withhold signatures, which
  fails closed under `Block`, but cannot substitute content. For sources
  without a policy it is still fully trusted." Trust boundary 2 says the
  same.
- T19: "Verification runs offline against `trusted_root.json` from a
  Secret in the operator namespace, set by `spec.trustedRoot`; nothing is
  bundled and nothing is fetched at verify time. A root past `notAfter`
  is refused by the controller and the Job, and key-based checks keep
  working. Identities and keys are set per source and repository prefix
  in `sourceVerification`, on the target only. Tenants cannot disable,
  weaken or extend them. A policy that cannot apply to a mirror's type
  refuses the mirror. Accepted: present tags that fail verification stay
  on the target and are reported. Accepted: the legacy payload's
  `docker-reference` is not checked, as cosign does not check it."
- Resolved questions: move both open questions there with the answers.
- System summary: `ArtifactMirror` no longer lists "verification".
- T11: the trusted root Secret joins the mounted Secrets list.
- T12: the new report fields.

## Tests

- Unit (`internal/verify` or inside `internal/sync`), with
  `VirtualSigstore`: keyless pass, wrong issuer, subject regexp miss,
  expired certificate without timestamp, tlog entry from an unknown log,
  root past `notAfter`, key pass, wrong key, payload digest of another
  image, `.sig` tag and bundle referrer, a referrer whose subject is
  another digest, candidate cap, oversize layer, non-JSON layer.
- Sync (in-process registries): Block pushes nothing, Report copies and
  reports, present tag verified and not untagged, mutation verified
  before overwrite, gate not run on a blocked tag.
- Controller: CEL (trustedRoot required with keyless, regexp limits),
  `VerificationUnsupported`, `TrustedRootReady` reasons, golden files
  unchanged without a policy, report parsing.
- e2e (kind, label `verify`, offline): the test signs with a key it
  generates (ECDSA P-256, standard library) and writes the legacy
  `.sig` artifact with ggcr, so no cosign binary is needed. A keyless
  fixture comes from `VirtualSigstore`: a committed `trusted_root.json`
  and a signed test image pushed to the in-cluster source. Cases: signed
  image mirrored, unsigned image refused, image signed by another key
  refused, keyless identity mismatch refused, `Report` copies with
  `SignatureVerified=False`, `notAfter` in the past gives
  `TrustedRootReady=False` and keyless refusals while the key policy
  still passes.

## Implementation plan

Each step is a PR with tests first.

0. **Spike.** sigstore-go size and vulnerabilities, legacy `.sig`
   adapter, cosign v3 bundle shape for images, `VirtualSigstore` for e2e
   fixtures, the cosign TUF cache path, public-good TUF expiry periods.
   Results in `docs/design/spikes.md`.
1. **Verify package.** Candidate parsing and verification against a
   policy, all unit tests above. Needs TW-1 step 4 only for the shared
   API types; can start in parallel with a local policy struct.
2. **API.** `trustedRoot`, `sourceVerification[].action` and `.cosign`,
   CEL, target conditions, controller validation, envtest.
3. **Rendering and spec.** Spec field, trusted root mount, golden files.
4. **Sync integration.** Flow above, report fields, audit.
5. **Status, Events, metrics, pod relay.**
6. **e2e.**
7. **Docs.** `features.md`, `install.md` (policy examples, refresh,
   consumer-side admission policies for stricter identities),
   `troubleshooting.md`, `metrics.md`, threat model, TW-9 rules.

## Decided after the spike (2026-12-03)

Spike: docs/design/spikes.md, "Cosign signature verification (TW-2)".
Verdict: go.

- Decided (architect): pin `github.com/sigstore/sigstore-go` v1.3.0 and
  keep the `go1.26.11` toolchain. Reason: 1.4.x needs go 1.27, and moving
  the go directive changes gofmt output repo-wide (CI pins go1.26.11 for
  that reason); a toolchain bump is its own change, not part of TW-2.
  Add a dependabot `ignore` for sigstore-go `>= 1.4.0` with a comment
  naming the toolchain bump, so the weekly gomod group does not pull it
  in.
- Decided (architect): a candidate is verified once per policy kind. A
  key candidate never matches an identity policy and the reverse, so the
  Job runs the key verifier (`WithKey`, `WithNoObserverTimestamps`) and
  the identity verifier (`WithTransparencyLog(1)` or a signed timestamp,
  plus the certificate identities) as two separate passes, each only when
  its list is non-empty. A candidate with a certificate skips the key
  pass; one without skips the identity pass. The tag passes when any
  pass on any candidate passes.
- Decided (architect): the legacy `.sig` adapter verifies the signature
  over the payload bytes (`WithArtifact`), and our code compares
  `critical.image.docker-manifest-digest` with d. Compare the parsed
  `v1.Hash` (algorithm and hex) for equality, after the signature passed;
  a payload that is not valid JSON, has no digest, or names another
  digest fails with `InvalidSignature`. The bundle path keeps
  `WithArtifactDigest`. Unit tests cover a payload digest of another
  image on both paths.
- Each layer of a legacy `.sig` manifest is one candidate and counts
  against the cap of 20.
- Fixtures: committed public data (public-good `trusted_root.json`, the
  pause:3.10 `.sig` payload and annotations, the cosign:v3.1.4 bundle)
  for unit tests; `VirtualSigstore` at run time for keyless negative
  cases; key-based e2e with standard library ECDSA. No committed fixture
  that expires.
- Refresh docs use
  `~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`
  after `cosign initialize`.

## Decided after the spike (2026-12-03)

Spike: `spikes.md`, "Cosign signature verification (TW-2)".

- sigstore-go is pinned to v1.3.0 and the toolchain stays go1.26.11:
  1.4.x needs go 1.27, and a toolchain bump is its own change. Dependabot
  ignores sigstore-go >= 1.4.0.
- A candidate is verified once per policy kind. A key candidate never
  matches an identity policy and the reverse. The key pass uses `WithKey`
  and no timestamps; the identity pass needs a transparency log entry, an
  observer timestamp and a signed certificate timestamp. A signed timestamp
  alone is not accepted (sigstore-go cannot express "log entry or timestamp").
- The legacy `.sig` adapter verifies the signature over the payload bytes,
  then compares `critical.image.docker-manifest-digest` with d as a parsed
  `v1.Hash`. The bundle path keeps `WithArtifactDigest`. Each layer of a
  `.sig` manifest is one candidate under the cap of 20.
- Fixtures: committed public data for unit tests, `VirtualSigstore` at run
  time for negative keyless cases (its certificates carry no SCT, so tests
  switch the SCT check off and one test checks the default), standard
  library ECDSA for key-based e2e.
- Refresh docs use
  `~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`
  after `cosign initialize`.

## Decided after the review of the sync PR (2026-12-03)

- Only a cosign signature counts. A bundle must be a DSSE statement with the
  predicate `https://sigstore.dev/cosign/sign/v1`; attestations (same
  artifactType, same subject digest) and bare message signatures are
  refused.
- Under `Block` a run with unverified tags fails (like a gate scan error), so
  the Job retries and the mirror is not `Synced`, and prune is skipped.
  `Report` stays clean.
- Keyless verification requires a signed certificate timestamp, as
  `cosign verify` does by default.
- `action: Report` applies to cosign entries only; `helmProvenance` always
  blocks.
