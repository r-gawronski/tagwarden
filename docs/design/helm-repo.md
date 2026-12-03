# Classic Helm repositories (type HelmRepo)

Status: Accepted (2026-12-03), all DECISION points taken as recommended. Backlog TW-1, also closes TW-6. Threat model
T21, T17. Line refs are origin/main a853174.

## Goal

An `ArtifactMirror` with `type: HelmRepo` mirrors chart versions from a
classic Helm repository (an HTTPS server with `index.yaml`) into the target
registry as OCI Helm charts. Consumers then run
`helm install oci://<registry>/<project>/<path> --version <v>`.

Today the enum value exists (api/v1alpha1/artifactmirror_types.go:25) but
the controller refuses it (artifactmirror_controller.go:429).

Out of scope:

- Fetching chart dependencies. A chart is mirrored as the publisher
  packaged it. Dependencies in `charts/` travel inside the `.tgz`;
  dependencies resolved at install time from other repositories need
  their own mirrors.
- Cosign signatures on classic charts. They do not exist; `.prov` is the
  classic signature. Cosign verification is TW-2.
- Rewriting `index.yaml` or serving a classic repository on the target.
- Caching `index.yaml` across runs (ETag). Each run fetches it once.

## Constraints

- HTTPS only, for the index, every chart and `.prov` URL and every
  redirect hop.
- Digest first. A version resolves once per run, through the index, to the
  sha256 of its `.tgz`. Everything after works on those bytes.
- The source transport does the T16 checks on every request, redirect and
  direct dial (registry/transport.go:263-309, synccmd/synccmd.go:343-346).
  The Helm code uses that transport and nothing else.
- No Helm SDK. Spike 3 (docs/design/spikes.md:89-160) built the OCI chart
  with go-containerregistry in about 60 lines, and `helm pull --verify`
  accepted it. The SDK would add ORAS, a second HTTP stack and 3x the
  binary size.
- Parse `index.yaml` and `Chart.yaml` with `sigs.k8s.io/yaml`, already a
  direct dependency.

## API

No new field on `ArtifactMirror`. The existing source fields name the
repository and the chart:

```yaml
apiVersion: mirror.tagwarden.dev/v1alpha1
kind: ArtifactMirror
metadata: {name: cert-manager, namespace: team-a}
spec:
  targetRef: platform
  schedule: "0 3 * * *"
  type: HelmRepo                     # <-
  source:
    registry: charts.example.com     # <- repository host[:port], HTTPS implied
    repository: stable/cert-manager  # <- <repository path>/<chart name>
  target: {project: mirror}
  tags: {semverRange: ">=1.20.0", keepLatest: 3}
```

- The last segment of `source.repository` is the chart name. The rest is
  the repository path, empty for a repository at the host root. The index
  is `https://<registry>/<path>/index.yaml`, the URL `helm repo add`
  would use plus `/index.yaml`.
- The repository pattern (lowercase, no query string) limits which repos
  fit. Charts with uppercase names cannot be pushed to OCI anyway.
  Repository paths with uppercase letters are not supported; the docs say
  so.
- Tags are chart versions. `tags` selects among the versions of the chart
  in the index, with the same `tags.Policy` code
  (internal/tags/select.go). `maxListedTags` caps the number of versions.
- OCI tags cannot hold `+`. Like `helm push`, the target tag replaces `+`
  with `_`. Explicit `tags.tags` are matched against that form. A version
  that is not a valid OCI tag after the change is dropped and counted as
  missing.
- `requiredPlatforms` with `HelmRepo` is refused (`InvalidSpec`).
- `onTagMutation`, `prune`, `suspend`, sync-now and limits work as for
  images.

Credentials and CAs reuse the per-host lists of the target:

- `sourceCredentials[].secretRef` (dockerconfigjson) with an `auths`
  entry for the host gives `username` and `password` for HTTP basic auth.
  An entry with only `auth`, `identitytoken` or `registrytoken` is a
  config error for a HelmRepo source. Cloud workload identity entries
  refuse HelmRepo sources (CEL already limits them to cloud registry
  hosts).
- `sourceCABundles` applies as for registries.

Provenance keyrings are a new list on `ClusterMirrorTarget`, shared with
TW-2:

```yaml
spec:
  sourceVerification:                      # <-
  - registry: charts.example.com
    repositoryPrefix: stable/cert-manager  # optional, "" = whole host
    helmProvenance:
      keyringSecretRef: {name: cert-manager-keyring, key: pubring.gpg}
```

- `repositoryPrefix` matches whole path segments. The longest matching
  prefix wins, so a chart entry overrides a host entry. CEL keeps
  `(registry, repositoryPrefix)` unique. At most 50 entries.
- The Secret holds an OpenPGP public keyring, binary or armored. The
  target is not Ready (`InvalidSecret`) when it does not parse.
- The keyring is mounted only in sync pods whose source matches the entry,
  at a fixed path, read-only, like `sourceCABundles`.
- TW-2 adds `cosign` and `action` (`Block`, `Report`) to the same entry.
  Until then a matching `helmProvenance` always blocks.

DECISION: the API name and shape `sourceVerification[]` with
`registry` + `repositoryPrefix`, shared by `.prov` keyrings (TW-1) and
cosign policies (TW-2). Recommendation: yes. Per host only is too coarse
for cosign (`ghcr.io` hosts every publisher), and one list keeps "what
counts as signed" in one place.

## Target path and collisions (TW-6)

The default path stays `<project>/<registry segment>/<repository>`
(render.go:156), for example `mirror/charts.example.com/stable/cert-manager`.
Its last segment is the chart name, which is what `helm push` would
produce.

A HelmRepo source and an OCI source on the same host and path now map to
the same default path, with different content. So `canonicalSource`
(render.go:136) takes the artifact type into account: `Image` and
`HelmOCI` stay one class (both copy the same OCI bytes by digest),
`HelmRepo` is another. The conflict check (artifactmirror_controller.go:478)
then gives the younger mirror `TargetConflict`, as for any two sources.
This is TW-6; it ships as the first PR of this work because HelmRepo is
what makes it reachable without an override.

DECISION: should `Image` and `HelmOCI` of the same source also conflict
(TW-6 as literally written)? Recommendation: no. They copy identical
manifests by digest, so sharing the path is harmless, and the gate and
SBOM policy already key on the type of each mirror.

## Sync Job

New package `internal/helmrepo`: index fetch and parse, chart and `.prov`
download, provenance check, OCI build. `internal/sync` branches on the
spec type in `selectTags` (sync.go:298) and `tag` (sync.go:353); the
target side (resolve, mutation policy, push, tag last, prune) is shared.
No interface: one branch, two sources.

Spec: `syncspec.Spec` gets `type` (`omitempty`, set only for `HelmRepo`,
so Image and HelmOCI specs and golden files do not change) and
`provenance` (`true` when a keyring is mounted). An older Job binary
refuses the unknown field (spec.go:331-336) and fails loudly.

### Fetch

- One `http.Client` over the source transport. `CheckRedirect` refuses a
  non-`https` hop, a URL with userinfo, and more than 10 hops.
- Basic auth goes in a wrapping round tripper that adds the header only
  when the request host equals the source host and port (case-insensitive).
  Redirect hosts and other chart hosts never get it. Go's own redirect
  rule would keep it for subdomains, so it is not used.
- `index.yaml`: one GET per run. The body is read through a 16 MiB limit
  on decoded bytes (Go undoes gzip transfer encoding first). Over the
  limit fails the run: "index.yaml of <url> is larger than 16 MiB".
  ponytail: fixed cap; add `limits.maxIndexSize` if a real repository
  needs more. The sync container limit is 512Mi; a unit test measures
  peak heap for a 16 MiB index.
- Bytes alone do not bound memory: a dense 16 MiB flow sequence peaks at
  +1.5 GiB, about 190 B per node. Before parsing, count the bytes
  `\n , : [ ] { }` and refuse more than 1,500,000 (worst case +291 MiB;
  a realistic 16 MiB index has about 740,000).
- Parse with `sigs.k8s.io/yaml` into
  `struct{APIVersion string; Entries map[string]json.RawMessage}`, then
  decode only `entries[<chart>]`. The YAML library refuses excessive
  aliasing (test with an alias bomb). `apiVersion` must be `v1`.
- A version listed twice is refused for that version (failed tag).

### Resolve a version

- The index entry must have `digest` (sha256 of the `.tgz`, hex). Without
  it the tag fails: "index entry <chart> <version> has no digest". Every
  `helm repo index` writes it, and it binds the chart bytes to the index
  from the allowed host.
- The chart URL is `urls[0]`. A relative URL resolves against the index
  URL (`url.ResolveReference`). An absolute URL must be `https`, without
  userinfo.
- Up to date: when the target tag exists and its manifest has config
  media type `application/vnd.cncf.helm.config.v1+json` and a chart layer
  with the index digest, the tag is `Skipped` without any download. This
  compares the chart bytes, not the manifest digest, so a future change
  in how the manifest is built does not look like a mutation. A target
  tag with other content is a mutation and follows `onTagMutation`.

DECISION: chart URLs on hosts other than the index host. Recommendation:
allow any `https` host, with the T16 checks on every request. This is the
same trust as registry blob redirects, and the index digest from the
allowed host pins the bytes. GitHub-hosted repositories need it (spike 3c:
index on `*.github.io`, charts on `github.com`, redirected to
`release-assets.githubusercontent.com`). The alternative, requiring chart
hosts in `allowedSources`, breaks those repositories unless the platform
team allows `github.com` for every mirror.

### Download and check

- GET the chart through a cap: the smaller of `maxArtifactSize` and
  32 MiB (the `.tgz` is held in memory).
  sha256 must equal the index digest, or the tag fails with
  "chart digest mismatch" and nothing is pushed.
- Read `Chart.yaml` from the tar: the first entry named `<dir>/Chart.yaml`
  at depth one, at most 1 MiB, scanning at most 256 MiB of decompressed
  data (gzip bomb). `name` and `version` must equal the index entry and the
  chart name, or the tag fails.
- GET `<chart URL>.prov` (spike 3b: the index never lists it). 404 means
  unsigned. Any other error fails the tag, because pushing without the
  `.prov` would publish a different manifest than the next run. Cap 64 KiB.

### Provenance

With a keyring for the source (`provenance: true` in the spec):

- A missing `.prov` fails the tag ("chart is not signed").
- The `.prov` is an OpenPGP clear-signed message. The signature must
  verify against a key in the keyring, and the key must not be expired or
  revoked at the time of the check.
- The signed body is YAML: the chart metadata, then a `files` map.
  `files["<chart>-<version>.tgz"]` (or the base name of the chart URL)
  must equal `sha256:<index digest>`. That is what `helm verify` checks.
- Failure: the tag fails with a fixed reason (`ProvenanceMissing`,
  `ProvenanceInvalid`, `ProvenanceDigestMismatch`) and nothing is pushed.
  Signer key IDs may appear in the message; key material never does.

Without a keyring the `.prov`, if present, is pushed unchecked, so
consumers can run `helm pull --verify` themselves.

Already mirrored tags are not checked again when a keyring is added: an
up-to-date tag is skipped without download. The docs say how to re-check
(delete the target tag, sync now). TW-2 makes the same choice for cosign.

DECISION: OpenPGP needs a library. The standard library has none, and
`golang.org/x/crypto/openpgp` (in the module graph through other
modules) is deprecated, frozen and does not read Ed25519 keys.
Recommendation: add `github.com/ProtonMail/go-crypto` (BSD-3-Clause,
a maintained fork of the x/crypto package), used only in `internal/helmrepo/prov.go`.
Alternative: ship HelmRepo without `.prov` verification and leave T21
partly open.

### OCI build

Deterministic, after spike 3:

- Config: `yaml.YAMLToJSON(Chart.yaml)` (sorted keys), media type
  `application/vnd.cncf.helm.config.v1+json`.
- Layers in fixed order: chart `.tgz` bytes unchanged
  (`application/vnd.cncf.helm.chart.content.v1.tar+gzip`), then `.prov`
  if present (`application/vnd.cncf.helm.chart.provenance.v1.prov`).
- OCI image manifest, no annotations, no `created`. Same chart bytes give
  the same digest on every run and every cluster. It differs from a manual
  `helm push` (spike 3b); the docs say to compare charts by the `.tgz`
  digest.
- Push blobs, then the manifest by digest, then the tag, through the
  existing target pusher. `status.synced[].digest` is the manifest digest.

## Status, Events, metrics, audit

- No new condition. Tag failures land in `Synced` and Events as today
  (`SyncFailed`, message lists the tags and reasons).
- Run failures (index too large, index unreachable, invalid index) are
  run errors like a failed tag listing.
- Metrics unchanged; mirrors of type HelmRepo use the same series.
- The audit line (synccmd.go:498) gets `chartDigest` (the `.tgz` sha256)
  and `provenance` (`verified`, `unsigned`, `unchecked`) for HelmRepo, so
  the OCI digest can be traced to the upstream file.

## Controller

- Remove the refusal at artifactmirror_controller.go:429.
- Refuse `requiredPlatforms`, and refuse a source whose credentials entry
  is a cloud identity (`InvalidSpec`).
- Mount the matching keyring Secret (T11: one more read-only Secret,
  only in pods of that source). Add it to `securityDrift` checks through
  the existing volume comparison.
- Target condition: `InvalidSecret` for an unreadable keyring, like
  `sourceCABundles`.

## Tests

- Unit (`internal/helmrepo`, httptest TLS servers): relative and absolute
  URLs, redirects to another host (no auth header there), `http` hop
  refused, userinfo refused, internal address refused by the transport,
  index size cap on gzip and plain bodies, alias bomb, duplicate
  version, missing digest, digest mismatch, Chart.yaml name/version
  mismatch, tar without Chart.yaml, gzip bomb, `.prov` 404 / 500 / too
  large, good signature, wrong key, expired key, body digest mismatch,
  build determinism (two builds, one digest), `+` to `_` tags.
- Sync (in-process target registry): copy, skip by chart layer, mutation
  under each `onTagMutation`, prune.
- Controller: golden for a HelmRepo CronJob with and without keyring;
  Image and HelmOCI specs unchanged; TW-6 conflict cases.
- e2e (kind, label `helmrepo`): a pinned unprivileged nginx serves a
  ConfigMap with `index.yaml`, two signed test charts, one unsigned chart
  and their `.prov` files over TLS from the test CA, as
  `charts.example.internal` through the proxy. Fixtures are committed with
  a script that makes them (two test keys). Cases: signed chart mirrored,
  manifest has the Helm media types and the `.prov` layer, `helm`-style
  pull of the layer matches the fixture sha256; a chart signed by the
  other key fails and the target has no tag; an unsigned version fails
  under the keyring and is copied without it; a relative and an absolute
  chart URL.

## Threat model changes

T21 becomes:

| T21 | Tampered classic Helm repository | T, D | HTTPS only for the index, chart and `.prov` URLs and every redirect hop; no userinfo in URLs. The repository host must be in `allowedSources`; chart URLs may name other hosts, and every request and dial passes the T16 checks. Each index entry must carry the `.tgz` sha256, and the downloaded bytes must match it, so a chart host cannot change the content the index names. `Chart.yaml` name and version must match the entry. With a keyring in `sourceVerification` for the source, the `.prov` must exist, verify against the keyring and name the `.tgz` digest; otherwise nothing is pushed. `index.yaml` is capped at 16 MiB decoded, charts at `maxArtifactSize` or 32 MiB, `.prov` at 64 KiB, the `Chart.yaml` scan at 256 MiB decompressed. Basic auth goes only to the repository host. The OCI chart is built deterministically from the `.tgz` and `.prov` bytes. Accepted: without a keyring the index host and the proxy decide the content (T3). Accepted: a keyring added later does not re-check mirrored versions. | 2 |

T17: replace "Phase 2: include artifact type in canonical source
comparison" with "A `HelmRepo` source differs from an `Image` or `HelmOCI`
source with the same host and path; such mirrors conflict." Phase: done.

T11: add the provenance keyring to the list of Secrets mounted in a sync
pod. T8, T24: basic auth for HelmRepo follows the same rules.

## Implementation plan

Each step is a PR with tests first.

1. **TW-6.** Type class in `canonicalSource`, envtest, T17 row.
2. **`internal/helmrepo`.** Index, URL resolution, fetch client with
   auth and redirect rules, chart checks, OCI build. No provenance yet.
   Unit tests above.
3. **Provenance.** Dependency (after the decision), `prov.go`, fixtures
   and their script, unit tests.
4. **API and controller.** `sourceVerification` with CEL, keyring
   validation, spec fields, rendering and mount, refusal removed,
   golden and envtest.
5. **Sync integration.** Branch in `internal/sync`, audit fields,
   report, in-process registry tests.
6. **e2e.**
7. **Docs.** `features.md` (HelmRepo section and `sourceVerification`),
   `install.md` (proxy allowlist for GitHub-hosted repos:
   `github.com`, `release-assets.githubusercontent.com`,
   `objects.githubusercontent.com`), `troubleshooting.md`, threat model.
