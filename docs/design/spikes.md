# Phase 0 spike results

Status: spikes 1, 2 and 3 finished. Vulnerability gate spike (#21) and SBOM spike (#69, step 0) finished, see the last sections.

## Environment

- macOS arm64, Docker 27.5.1, Go 1.27.3
- go-containerregistry v0.22.1
- cosign v3.1.4, helm v4.1.4
- TLS-inspecting proxy: mitmproxy 11.1.3 in Docker, regular mode, with a throwaway CA.
  - Squid not used: the `ubuntu/squid` image has no OpenSSL build, so no ssl_bump.
  - mitmproxy 12.3.1 (latest arm64 image) exits with SIGILL (code 132) on Docker Desktop arm64. 11.1.3 works.
- zot: latest image, distSpecVersion 1.1.1, TLS from a throwaway CA, port 5443.
- Harbor 2.15.4 with a publicly trusted certificate, temporary project (deleted afterwards).

Spike code is not part of this repository. It had a transport package `tr` and three programs: `cmd/proxy` (spike 1), `cmd/copy` (spikes 2 and 3a) and `cmd/helmpush` (spike 3b).

## Spike 1: proxy + TLS inspection -- WORKS

Transport: clone of `http.DefaultTransport`, `Proxy = http.ProxyFromEnvironment`,
`RootCAs = SystemCertPool() + extra PEM files`, `MinVersion = TLS1.2`.

| Check | Result |
|---|---|
| (a) with proxy CA: `remote.List`, `remote.Get` (index), layer pull of registry.k8s.io/pause:3.10 | works, 33 tags, 7-entry index, layer downloaded |
| (b) without proxy CA | fails: `tls: failed to verify certificate: x509: "registry.k8s.io" certificate is not trusted` |
| (c) NO_PROXY bypass to zot | works. Without NO_PROXY the request went through the proxy and got `502 Bad Gateway` (proxy does not trust the zot CA). With NO_PROXY set, zero zot requests in the proxy log. |
| (d) proxy log shows requests | yes, every request URL and status is logged |

Caveat for (c): Go's `ProxyFromEnvironment` always bypasses the proxy for
`localhost` and `127.0.0.1`, whatever NO_PROXY says. The NO_PROXY test used the host LAN IP
(added to the zot certificate SANs) to prove the env var really takes effect.

### Upstream hosts seen by the proxy

A proxy with a host allowlist must allow all of these. Blob downloads are redirected.

| Source | API host | Redirect / blob hosts |
|---|---|---|
| registry.k8s.io | registry.k8s.io | `<region>-docker.pkg.dev` (manifests and tags/list, 307; seen: europe-west10), `cdn.registry.k8s.io` (blobs, 307) |
| ghcr.io | ghcr.io | pkg-containers.githubusercontent.com (blobs) |
| Docker Hub (docker.io) | index.docker.io, auth.docker.io | production.cloudfront.docker.com (blobs) |
| quay.io | quay.io | cdn01.quay.io (blobs) |

Notes:
- registry.k8s.io picks the redirect target by client location. The pkg.dev region and blob CDN can differ per site. Allowlist `*.pkg.dev` and `cdn.registry.k8s.io`, or test from the target site.
- Redirects also apply to manifests and tag lists on registry.k8s.io, not only blobs.
- ggcr normalises `docker.io` to `index.docker.io`. Helm and other clients use `registry-1.docker.io`. Allow both.
- quay.io CDN host numbering (cdn01, cdn02...) may vary.

## Spike 2: index + signatures + referrers copy -- WORKS

Program `cmd/copy`: `remote.Get` the source, write by digest (`WriteIndex` / `Write`),
then for the index and every child: probe `sha256-<hex>.sig|.att|.sbom` tags and
`remote.Referrers`, copy each by digest, re-tag tag-scheme artifacts. After each write it
does `remote.Head` on the target and asserts the digest is unchanged.

Images:
- ghcr.io/sigstore/cosign/cosign:v3.1.4 -- signed only via OCI 1.1 referrers
  (artifactType `application/vnd.dev.sigstore.bundle.v0.3+json`), 2 on the index, 2 on each of 6 platform manifests. No `.sig` tags.
- ghcr.io/sigstore/cosign/cosign:v2.5.0 -- tag scheme only: `.sig` and `.sbom` tags on the index and on each platform manifest.

| Check | zot | Harbor 2.15.4 |
|---|---|---|
| Index with all platforms copied | yes | yes |
| Digests identical after `Write` / `WriteIndex` | yes, all 15 (v3.1.4) and 18 (v2.5.0) manifests | yes, same |
| `.sig` / `.sbom` tag scheme copied | yes | yes |
| OCI 1.1 referrers (subject field) accepted | yes | yes |
| `/v2/<name>/referrers/<digest>` lists them | yes | yes, also honours `?artifactType=` (`OCI-Filters-Applied: artifactType`) |
| Fallback `sha256-<hex>` referrers tags created at target | no (native API used) | no |
| `cosign verify` v3.1.4 (bundle referrers) | pass | pass |
| `cosign verify` v2.5.0 (`.sig` tag) | pass | pass |

Verify flags that work for sigstore's own cosign images:
`--certificate-identity=keyless@projectsigstore.iam.gserviceaccount.com --certificate-oidc-issuer=https://accounts.google.com`.
The GitHub workflow identity (`https://github.com/sigstore/cosign/.github/workflows/release.yml@refs/tags/...` with issuer `token.actions.githubusercontent.com`) does NOT match; the container images are signed from Google Cloud Build.
For zot with a private CA, cosign needs `--registry-cacert`.

Harbor behaviour:
- Referrer bundles and `.sig` tags both show up as `signature.cosign` accessories of the subject artifact.
- `.sbom` tag-scheme artifacts are NOT treated as accessories. They appear as separate top-level artifacts in the repository.

Caveats:
1. ghcr.io has no referrers API (`/v2/.../referrers/<digest>` returns 404). ggcr falls back to the `sha256-<hex>` tag.
2. That fallback is unsafe. On ghcr, cosign v2.5.0 has a tag `sha256-<index digest>` that points to the image index itself. ggcr `remote.Referrers` returned the 6 platform manifests as "referrers" (empty artifactType, no subject). The sync engine must check that each returned descriptor's manifest has `subject.digest == <target digest>` and drop the rest.
3. cosign verification still needs the sigstore trust root (TUF) and, by default, Rekor/Fulcio. Offline or air-gapped verification needs a pre-fetched trusted root. Not tested here.
4. `remote.Write` / `WriteIndex` keep the original manifest bytes, so digests are preserved. Do not decode and re-encode manifests anywhere in the pipeline.

## Spike 3: Helm -- WORKS

Program `cmd/helmpush`: ggcr only, no Helm SDK. Reads `<chart>.tgz` and `<chart>.tgz.prov`,
builds config (Chart.yaml as JSON), chart layer and provenance layer, writes blobs with
`remote.WriteLayer` and the manifest bytes with `remote.Put`. `tr/tr.go` was recreated from the
spike 1 description (the original was lost with the temp module).

### (a) OCI chart copy: ghcr.io/stefanprodan/charts/podinfo:6.17.0 -> Harbor 2.15.4

| Check | Result |
|---|---|
| `cmd/copy` by digest, then tag | works, no code change needed |
| Manifest digest source = target | yes, `sha256:258d0da545724b4eea8de5d5e724cd9a75aab3de79a87ba8d82ec402745cea58` |
| `helm pull oci://<harbor>/<project>/podinfo --version 6.17.0` | works, same `Digest:` line, `.tgz` sha256 identical to a pull from ghcr |
| Harbor artifact type | `CHART` (config media type `application/vnd.cncf.helm.config.v1+json`) |
| Signatures | 2 OCI 1.1 referrers, both with `subject` = chart digest: a cosign bundle (`application/vnd.dev.sigstore.bundle.v0.3+json`) and a Notation signature (config `application/vnd.cncf.notary.signature`, layer `application/cose`). No `.sig` tag. Both copied with identical digests. |
| Harbor accessories | `signature.cosign` and `signature.notation` on the chart |
| `cosign verify` on the Harbor copy | pass (`--certificate-identity-regexp '^https://github.com/stefanprodan/podinfo/' --certificate-oidc-issuer https://token.actions.githubusercontent.com`) |

Notes:
- The podinfo chart manifest has no `mediaType` field. ggcr takes the type from the
  `Content-Type` header and keeps the raw bytes, so the digest is preserved.
- An OCI chart is just an OCI manifest. The image sync path covers it. Notation signatures
  ride along through the referrers copy; they are not cosign-specific.

### (b) Classic repo with provenance

| Repo | `.prov` next to `.tgz` | Public key |
|---|---|---|
| https://charts.jetstack.io | yes (cert-manager v1.21.3) | yes, URL in the `artifacthub.io/signKey` chart annotation (binary keyring on cert-manager.io) |
| https://prometheus-community.github.io/helm-charts | yes (alertmanager 2.1.4) | no `signKey` annotation, not tested |
| https://helm.cilium.io | no (404) | - |
| https://kubernetes.github.io/ingress-nginx | no (404) | - |

`index.yaml` never lists `.prov` files. The convention is `<chart url>.prov`; probe it with a HEAD/GET and treat 404 as unsigned.

Test chart: cert-manager v1.21.3 from charts.jetstack.io, key fingerprint `1020CF3C033D4F35BAE1C19E1226061C665DF13E`.
Chart `.tgz` sha256: `9ec67938b2981d8b333af61b3fcf53e26b4f6f5deb7ccda3de4ea116bb373a17`.

| Check | `helm push` (CLI 4.1.4) | `cmd/helmpush` (ggcr) |
|---|---|---|
| Local `helm verify --keyring` before push | pass | pass |
| `.prov` pushed | yes, automatically when `<chart>.tgz.prov` sits next to the `.tgz`. No flag. | yes |
| Layer order | sorted by digest (prov first here) | chart, then prov |
| Config blob | `json.Marshal(chart.Metadata)`: Go struct field order, HTML-escaped (`\u003e`) | `yaml.YAMLToJSON(Chart.yaml)`: sorted keys |
| Manifest annotations | 10: OCI title/version/description/url/source/authors/created plus chart annotations | none |
| Manifest digest | `sha256:09241c1e694e...` | `sha256:e0c6d8d6798c...` |
| Harbor type | `CHART` | `CHART` |
| `helm pull --verify --keyring` | pass, `Chart Hash Verified` | pass, `Chart Hash Verified` |

Digests: NOT equal. Both carry the identical chart and prov blobs; the config blob and the
manifest annotations differ. Provenance survives both ways because it signs the `.tgz` bytes,
not the OCI manifest.

Caveats:
1. `helm push` is not reproducible across machines. `org.opencontainers.image.created` is the
   local file mtime of the `.tgz`, formatted in the local time zone. Same file, same mtime: same
   digest (pushed twice, identical). `touch` to another date: new digest. Same file with `TZ=UTC`:
   new digest. The SDK (`registry.Client.Push`) uses `time.Now()` unless `PushOptCreationTime` is set.
2. So two mirrors of the same classic chart get different OCI digests. Any digest pinning on
   mirrored classic charts must come from our own deterministic build, not from "what helm push gives".
3. `helm pull --verify` with a wrong or empty keyring fails (`openpgp: signature made by unknown entity`,
   exit 1) but still leaves the `.tgz` and `.prov` on disk. Do not treat file presence as success.
4. `helm pull -d <dir>` fails if `<dir>` does not exist.
5. `helm registry login` writes to the OS credential store when a docker `credsStore` is
   configured, even with `HELM_REGISTRY_CONFIG` pointing elsewhere. Log out after tests.

Simplicity for the operator:
- Hand-built ggcr: about 60 lines of logic, one extra module (`sigs.k8s.io/yaml`), binary 11 MB,
  64 non-stdlib packages. Same transport and auth as the image path.
- Helm SDK `helm.sh/helm/v4/pkg/registry`: one `Push(data, ref, PushOptProvData, PushOptCreationTime)`
  call, but it pulls ORAS and its own auth/transport stack: binary 34 MB, 429 non-stdlib packages,
  and a second HTTP client to configure for proxy and CA.

### (c) Download hosts for proxy allowlists

| Repo | index.yaml host | Chart / prov host |
|---|---|---|
| charts.jetstack.io | charts.jetstack.io | same, no redirect |
| helm.cilium.io | helm.cilium.io | same, no redirect |
| ingress-nginx | kubernetes.github.io | github.com -> release-assets.githubusercontent.com (302) |
| prometheus-community | prometheus-community.github.io | github.com -> release-assets.githubusercontent.com (302) |

Notes:
- GitHub release downloads now redirect to `release-assets.githubusercontent.com`, not
  `objects.githubusercontent.com`. Allow both; older docs list the latter.
- Chart URLs in `index.yaml` can be relative (jetstack, cilium) or absolute on another host
  (GitHub releases). Resolve relative URLs against the index URL.
- The redirect targets are signed, short-lived URLs (`se=` expiry about one hour). Do not cache them.

## Recommendations

Task 1.3 transport:
- Use the transport as spiked: DefaultTransport clone, `ProxyFromEnvironment`, system pool + user CA bundle, TLS 1.2 minimum. It works through a TLS-inspecting proxy.
- Document that `localhost`/`127.0.0.1` always bypass the proxy (Go behaviour).
- Surface x509 errors verbatim with a hint to configure the proxy CA. That is the most likely first failure.
- Ship a per-source host allowlist table in the docs (table above). Redirect hosts are mandatory, not optional.

Task 1.4 sync engine:
- Copy by digest with `remote.Write` / `remote.WriteIndex`. Then `remote.Head` the target and fail on digest mismatch. Cheap, and it caught nothing here, which is the point.
- `WriteIndex` copies children recursively. Tag after the digest write, never before.
- Treat `remote.Referrers` output as untrusted: keep only descriptors whose manifest `subject` equals the target digest.

Phase 3 signatures:
- Copy both schemes: `sha256-<hex>.sig|.att|.sbom` tags and OCI 1.1 referrers, for the index and every child manifest. Current cosign (v3) uses referrers only; older releases use tags only.
- Harbor 2.15.4 and zot both serve the referrers API natively. No fallback tags are needed at the target.
- Do not hardcode signer identities from project docs. Read them from the certificate once (as done here) and configure them per source.
- Plan for an offline sigstore trusted root if verification runs inside the air-gapped cluster.

Phase 2 Helm:
- OCI chart sources: reuse the image sync path unchanged (copy by digest, then tag, plus referrers). No Helm-specific code.
- Classic repo sources: build the OCI artifact with ggcr (`cmd/helmpush` pattern), not the Helm SDK. One transport, one auth path, a third of the binary size.
- Make the build deterministic: fixed layer order, config bytes derived only from Chart.yaml, no `created` annotation (or one taken from the index.yaml `created` field). Then every mirror produces the same digest and re-syncs are no-ops.
- Expect digests to differ from a manual `helm push` of the same chart. Document it; compare on chart `.tgz` digest when matching against charts pushed by other tools.
- Fetch `<chart url>.prov` for every version; 404 means unsigned. Push it as the provenance layer. Optionally verify it before push with a per-source keyring (`helm verify` semantics: OpenPGP, binary or armored keyring).
- Add `release-assets.githubusercontent.com` and `objects.githubusercontent.com` to the allowlist table for GitHub-hosted classic repos.

## Vulnerability gate: Trivy client/server -- WORKS, with caveats

Step 0 of `docs/design/vulnerability-gate.md` (#21), run 2026-11-03.

Environment: Docker 27.5.1, linux/arm64 VM (8 GiB, 10 CPUs). One scan repeated
as linux/amd64 under emulation gave the same output. A throwaway CA, `registry:2`
with TLS and htpasswd (separate push and pull accounts) as the platform mirror,
`trivy-db:2` and `trivy-java-db:1` copied in with `crane copy`. Clients ran on an
internal Docker network that could reach only the Trivy server. Timings are
local-network numbers, so DB downloads are optimistic.

Pinned image: `ghcr.io/aquasecurity/trivy@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c`
(index, version 0.76.1, 4 platforms plus 4 attestation manifests, `USER` empty,
entrypoint `trivy`).

### Server

Worked as uid 65532, read-only root FS, all capabilities dropped,
no-new-privileges:

    trivy server --listen 0.0.0.0:4954 --cache-dir /cache \
      --token-header Trivy-Token \
      --db-repository registry.example.internal/platform/ghcr.io/aquasecurity/trivy-db:2
    # env: TRIVY_TOKEN, SSL_CERT_FILE=/ca.crt, DOCKER_CONFIG=/dockercfg,
    #      HOME=/tmp, TMPDIR=/tmp

| Check | Result |
|---|---|
| `--listen` | required; default is `localhost:4954` |
| DB pull from a private registry | works with a docker config (`{"auths":{"<host>":{"auth":"<base64>"}}}`) or `TRIVY_USERNAME`/`TRIVY_PASSWORD`; CA via `SSL_CERT_FILE`. DB pull 6 s. |
| Wrong password or missing CA | FATAL `failed to download vulnerability DB`, server exits |
| `--cache-dir` | `db/trivy.db` 1,690,918,912 B, `fanal/fanal.db` 3 MiB after ~10 images. Must be owned by 65532 (`fsGroup`), else `mkdir /cache/fanal: permission denied` |
| `/tmp` | holds the DB tarball during download. 256 MiB tmpfs failed (`no space left on device`); peak seen 265 MiB. Read-only: `failed to create a temp dir` |
| DB refresh (source, v0.76.1) | hourly ticker; downloads when `now > NextUpdate` (24 h after `UpdatedAt`) and the last download is over 1 h old. Swap waits for running requests. A failed refresh logs and keeps the old DB. Not observed live. |
| TLS | none. `trivy server` has no TLS flags; it serves plain HTTP. |

Memory:

| State | Value |
|---|---|
| idle | ~83 MiB, RSS ~106 MB after restart |
| after an alpine, nginx, JVM or tomcat scan | VmHWM 110 to 151 MB |
| after a python image (13,642 findings) | VmHWM 373 MB, cgroup peak 205 MiB |

The DB is memory-mapped, so most of it is page cache.

### Client

Worked as uid 65532, read-only root FS, layout mounted read-only, no upstream
network:

    trivy image --server http://<server>:4954 \
      --input /work/<layout>@sha256:<manifest digest> \
      --scanners vuln --format json \
      --skip-version-check --disable-telemetry --skip-java-db-update \
      --skip-files '**/*.jar,**/*.war,**/*.ear,**/*.par'
    # env: TRIVY_TOKEN, TMPDIR=<writable dir>; https: --cacert or SSL_CERT_FILE

- No DB download in server mode; the cache dir stays empty. Only a writable
  `TMPDIR` is needed (a 1 MiB tmpfs was enough for a 419 MiB image). Without
  it: FATAL `failed to create a cache layers temp dir`.
- Wire: Twirp over HTTP, protobuf, header `Trivy-Token`. `PutBlob` carries
  per-layer analysis (OS, package records, history lines, diff IDs), no file
  content. `Scan` carries the `--input` string, so the layout path reaches the
  server. Sent: python 419 MiB layout 1.55 MB, tomcat 0.64 MB, nginx 0.24 MB.
- Wrong token: exit 1, `twirp error unauthenticated: invalid token`. Exit 0 with
  findings, 1 on any error. Stdout is clean JSON, progress on stderr.
- UNKNOWN is `"Severity": "UNKNOWN"`. The Debian DLA entries checked had no
  `SeveritySource`.
- An EOSL OS is flagged (`Metadata.OS.EOSL: true`); the scan still succeeds.

### Java DB

JAR detection runs on the client. The server has no Java DB.

| Mode | Result |
|---|---|
| no flags, no upstream | tries `mirror.gcr.io/aquasec/trivy-java-db:1`, FATAL |
| `--skip-java-db-update`, no Java DB | FATAL `The first run cannot skip downloading Java DB` on any image with a JAR, WAR, EAR or PAR, including nginx (`libintl.jar` from gettext). `--offline-scan` does not help. |
| plus `--skip-files '**/*.jar,**/*.war,**/*.ear,**/*.par'` | works; JAR findings silently missing |
| Java DB in `<cache-dir>/java-db` | tomcat 9.0.50: 547 findings vs 500 without (47 in JARs: 8 CRITICAL, 20 HIGH, 14 MEDIUM, 5 LOW) |

Cost of the Java DB per Job: 948 MiB compressed download (13 s from a local
mirror, much longer over a WAN), 1.5 GiB unpacked, about 2.5 GiB of ephemeral
disk with the tarball. Scan time unchanged; client peak 531 MiB vs 395 MiB on
tomcat.

### Version and `/version`

    GET /version   (no token)
    {"Version":"0.76.1","VulnerabilityDB":{"Version":2,"NextUpdate":"...",
     "UpdatedAt":"2026-11-03T19:16:30Z","DownloadedAt":"..."}}
    GET /healthz -> 200 ok
    POST /twirp/... with a bad token -> 401 unauthenticated

Clients 0.75.0 and 0.60.0 against a 0.76.1 server: exit 0, same findings, no
warning. Nothing enforces a version match.

### Multi-arch layouts

| Layout and `--input` | Result |
|---|---|
| nested index (`crane pull --format oci`), no digest | first child (amd64) only |
| same, `--platform linux/arm64` | `--platform` ignored, amd64 |
| same, `@<child digest>` | FATAL, not in `index.json` |
| one top-level `index.json` entry per child, `@sha256:<child>` | that child scanned |
| same, `@sha256:<attestation child>` | FATAL `archive/tar: invalid tar header` |

Blobs are copied as they are, so digests round-trip unchanged.

### Report size

| Image | Findings | Full JSON | `--list-all-pkgs=false` | Minimal template |
|---|---|---|---|---|
| alpine 3.19 | 10 | 46 KB | 25 KB | 1.2 KB |
| nginx 1.25 | 836 | 3.7 MB | 3.2 MB | - |
| tomcat 9.0.50 | 500 | 3.2 MB | 2.4 MB | - |
| python 3.9 | 13,642 | 59.2 MB | 57.3 MB | 1.67 MB |

`--format template` output is valid JSON with one entry per finding (template
in the design). A template sees only the results, not `Trivy.Server`.

### Scan time and memory

Cold server cache per row, DB loaded. Client peak is the cgroup peak and
includes page cache.

| Image | Layout | Findings (no Java DB / Java DB) | Wall | Client peak | Server RSS |
|---|---|---|---|---|---|
| alpine 3.19 | 22 MiB | 10 / 10 | 0.5 s | 37 MiB | 110 MB |
| nginx 1.25 (all platforms) | 541 MiB | 836 / 836 | 1.1 s | 148 MiB | 151 MB |
| eclipse-temurin 17 jre | 107 MiB | 57 / 57 | 1.0 s | 153 MiB | 121 MB |
| tomcat 9.0.50 | 342 MiB | 500 / 547 | 2.1 s | 395 / 531 MiB | 141 MB |
| python 3.9 | 419 MiB | 13,642 / 13,642 | 4.7 s | 927 / 941 MiB | 373 MB |

Warm server cache: alpine 0.5 s, tomcat 0.6 s. Concurrency not measured.

### Corrections to the design

- The design's client flags crash on any image with a JAR. Disabled mode needs
  `--skip-files`.
- Full JSON can exceed the 32 MiB report cap. Use the minimal template.
- `--platform` does not select a child of a layout; write one top-level
  descriptor per child and scan by digest.
- No in-process TLS on the server.
- A version mismatch is not detected by Trivy.

## SBOM: Trivy SBOM from an OCI layout -- WORKS

Measured 2026-11-20 for `docs/design/sbom.md` step 0.

- Trivy 0.76.2, `aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb`.
- Container: `--network none`, read-only root, `HOME` set to a writable
  directory, layout mounted read-only.
- Command:

```
trivy image --input /work/layout@sha256:<child digest> --format cyclonedx|spdx-json \
  --skip-db-update --skip-java-db-update --offline-scan --skip-version-check \
  --disable-telemetry --config /dev/null --ignorefile /dev/null
```

No vulnerability DB and no network are needed. With an SBOM format Trivy
logs that it does not run the vulnerability scanner.

### Size, time and memory

| Image (linux/amd64) | Format | Version | Entries | Size | Time | RSS |
|---|---|---|---|---|---|---|
| nginx:1.29-alpine | CycloneDX | 1.7 | 73 components | 125,701 B | < 1 s | ~29 MiB |
| nginx:1.29-alpine | SPDX | SPDX-2.3, `SPDXRef-DOCUMENT` | 74 packages | 169,960 B | < 1 s | ~29 MiB |
| tomcat:11-jre21, JARs skipped | CycloneDX | 1.7 | 154 components | 348,260 B | - | - |

The 64 MiB cap leaves a wide margin.

### Java DB

Without a Java DB, tomcat:11-jre21 exits FATAL: "The first run cannot skip
downloading Java DB". With
`--skip-files=**/*.jar,**/*.war,**/*.ear,**/*.par` it exits 0 and the
SBOM lists no JAR content, as in the gate. So SBOM generation needs the
same two modes as the gate: skip JARs (`javaDB: Disabled`) or a Java DB per
Job.

### Layer cache

Standalone Trivy writes a layer analysis cache under `$HOME/.cache/trivy`
(512 KiB for nginx:1.29-alpine). In the sidecar `HOME` is the 64 MiB scan
volume, shared with the SBOM files, and the cache grows with every image
of a run. `--cache-backend memory` (marked experimental in 0.76) writes
nothing besides the output and gives the same SBOM. The sidecar uses it.

### Registries

Harbor 2.15.4 serves `/v2/<repo>/referrers/<digest>` (401 without auth, so
the route exists). The in-process go-containerregistry registry is tested
with and without the referrers API. Other registries of the design list
and the signing questions of step 0 are left for steps 6 and 8.

## Cosign signature verification (TW-2) -- WORKS, with one toolchain caveat

Checked on 2026-12-03 with a throwaway module (a copy of the repo plus
sigstore-go), the cosign CLI 3.1.4 and read-only requests to public
registries. Nothing was pushed anywhere.

### sigstore-go, size, vulnerabilities

| Item | Result |
|------|--------|
| Version | v1.3.0 (go directive 1.25.8, builds with the pinned `go1.26.11`). v1.4.0 and v1.4.1 require go 1.27.0, so they need a toolchain bump first. Pin v1.3.0 until then. |
| Added to go.mod | 41 lines: sigstore-go, sigstore, protobuf-specs, rekor, rekor-tiles/v2, timestamp-authority/v2, go-tuf/v2, transparency-dev formats and merkle, certificate-transparency-go, digitorus timestamp and pkcs7. Existing requirements only moved for `go.uber.org/zap` and a few `go-openapi/swag` patch levels. |
| Binary (linux/amd64, `-trimpath -s -w`, `cmd/main.go`) | 56,758,434 B before, 59,768,994 B after, +2.87 MiB (+5.3%). The sync Job runs the same binary, so both images grow by that. |
| `govulncheck ./...` | 0 affected. Two findings are not called: GO-2026-6094 (cel-go 0.29.2, fixed in 0.30.0) and GO-2026-5932 (x/crypto openpgp). Neither is new with this change; rerun with the real code in PR 2. |
| NOTICE | Only go-tuf has a NOTICE file; `make notice` picks it up. |

### Public-good trusted root and its expiry

`cosign initialize` with `TUF_ROOT=<dir>` writes
`<dir>/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json` (6.8 KB; the
default `TUF_ROOT` is `~/.sigstore/root`, so the file is at
`~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`).
It has `mediaType` `application/vnd.dev.sigstore.trustedroot+json;version=0.1`
and loads with `root.NewTrustedRootFromPath`. Verification never touches
TUF or the network (go-tuf is linked in but not called).

Signed TUF expiry of the public-good repository, which the rejected
alternative in the design would have followed:

| Role | Expires |
|------|---------|
| root.json (v16) | 2027-04-22 |
| targets.json | 2036-05-09 |
| snapshot.json | 2036-10-04 |
| timestamp.json | one week ahead, renewed continuously |

A verifier following those dates would have to refresh at least yearly
(root) and could not run offline at all against the timestamp role. This
supports the decision for a platform-set `trustedRoot.notAfter`.

### Real signatures found

| Image | Format | Result |
|-------|--------|--------|
| registry.k8s.io/pause:3.10 (index sha256:ee6521f2...) | legacy `sha256-<hex>.sig` tag, one layer, keyless: certificate, chain and Rekor bundle in layer annotations. No OCI referrers (empty list). Signer `krel-trust@k8s-releng-prod.iam.gserviceaccount.com`, issuer `https://accounts.google.com`. | verified offline, see below |
| ghcr.io/sigstore/cosign/cosign:v2.4.1 | legacy `.sig` tag, two layers; layer 0 key-signed (cosign release key, no certificate) with a Rekor bundle, layer 1 signed by another signer | layer 0 verified with the key, layer 1 correctly fails against that key |
| ghcr.io/sigstore/cosign/cosign:v3.1.4 (index sha256:0f061548...) | 2 OCI referrers, `artifactType` `application/vnd.dev.sigstore.bundle.v0.3+json`: one key-signed, one keyless | both verified offline |

ghcr.io has no referrers API (404 `MANIFEST_UNKNOWN`). go-containerregistry
falls back to the `sha256-<hex>` tag; the existing code already filters
that tag's entries (sync.go:654).

### cosign v3 bundle as referrer (images)

- Referrer manifest: `artifactType` the bundle media type, one layer with
  the same media type (4.5 KB key-signed, 6.9 KB keyless),
  `subject` the signed digest.
- The layer is the sigstore bundle JSON. Content is a DSSE envelope with
  payload type `application/vnd.in-toto+json`: an in-toto Statement v1,
  `predicateType` `https://sigstore.dev/cosign/sign/v1`, one subject whose
  `sha256` digest is the signed image or index digest. No simplesigning
  payload.
- `verify.WithArtifactDigest("sha256", d)` checks the subject digest of the
  statement. The signed digest is the one that must equal d; it is bound
  by the signature itself, not by the referrer's `subject` field, so the
  referrer filter at sync.go:660 is only a pre-selection.
- A key-signed bundle has no certificate. A policy that lists identities
  rejects it with "transparency log certificate does not match"; with
  `WithKey()` and a key it verifies. A bundle with a certificate fails a
  key policy with "expected key signature, not certificate". So a
  candidate is verified once per policy kind.

### Legacy `.sig` adapter

sigstore-go has no reader for the legacy layout; cosign's own conversion
is not importable as a small package. An adapter of about 60 lines works:

1. Read the layer (the simplesigning payload JSON, at most 1 MiB) and its
   annotations.
2. Check `critical.image.docker-manifest-digest` equals the digest d.
3. Build a `protobundle.Bundle`: media type `...bundle+json;version=0.1`
   (v0.1 is the only version that allows an inclusion promise without a
   proof), `MessageSignature` with SHA-256 of the payload and the
   `dev.cosignproject.cosign/signature` value, an `X509CertificateChain`
   with the leaf from `dev.sigstore.cosign/certificate` (the trusted root
   supplies the chain), and a `TransparencyLogEntry` from the
   `dev.sigstore.cosign/bundle` JSON: `SignedEntryTimestamp`,
   `Payload.body` as canonicalized body, `integratedTime`, `logIndex`,
   `logID` (hex) as key id, kind `hashedrekord`, version `0.0.1`.
4. Verify with `verify.WithArtifact(bytes.NewReader(payload))`, not the
   image digest: the signature covers the payload bytes. Step 2 binds the
   payload to d.

Results with the public-good root: pause:3.10 passes with the right issuer
and SAN; a wrong SAN and a wrong issuer fail with "no matching
CertificateIdentity" naming the expected and actual value; a payload with
a changed digest fails ASN.1 signature verification. For key signatures
the annotation set is just the signature; the verifier is a
`root.NewTrustedPublicKeyMaterialFromMapping` entry with
`verify.WithNoObserverTimestamps()` and `verify.WithKey()`, which needs no
trusted root and no tlog. The Rekor bundle of a key-signed `.sig` is then
ignored. The design already says key-only policies need no root; this
confirms that it works with sigstore-go.

`docker-reference` in the legacy payload is not stable: it is
`gcr.io/projectsigstore/cosign` for an image now served from ghcr.io, and
`registry.k8s.io/pause` for pause. Not checking it, as the design says, is
required.

### Offline fixtures

- `pkg/testing/ca.VirtualSigstore` produces a `TestEntity` that implements
  `verify.SignedEntity` and a matching trusted root (CAs, Rekor and CT log
  keys, TSA) in memory. It is a regular package, so importing it from
  tests adds modules to go.mod but nothing to the binary. Its log
  validity windows are now minus one hour to now plus one hour, so a
  committed fixture would expire within hours. Use it at run time only.
- `TestEntity` cannot be serialized. For an e2e keyless fixture the test
  builds a `protobundle.Bundle` from its accessors (certificate, message
  signature, `tlog.Entry`, timestamps) and writes the trusted root with
  `root.NewTrustedRoot(...).MarshalJSON()`. If that conversion is not
  worth it, keyless e2e cases can sign the `.sig` payload through the same
  adapter, and the e2e can stay key-based plus run-time keyless.
- Committed fixtures from real data do not expire: the public-good
  `trusted_root.json` (6.8 KB) plus the pause:3.10 `.sig` layer payload
  and annotations (about 5 KB) verify offline whatever the date, because
  the root's `validFor` windows and the certificate's integrated time are
  fixed. The unit tests use them for the legacy keyless path and the
  v3 bundle JSON captured from cosign:v3.1.4 for the bundle path. Their
  content is public. They are never used for e2e, since the signature is
  bound to the real pause digest.
- Key-based fixtures need no library: ECDSA P-256 from the standard
  library signs the simplesigning payload, and ggcr writes the `.sig`
  artifact, as the design says.

### Consequences for the design

1. Pin sigstore-go v1.3.0 and record that 1.4+ needs go 1.27.
2. A candidate is either a legacy `.sig` layer or a bundle layer. Both
   are verified through sigstore-go; the legacy path is the adapter above
   and verifies the payload, then compares the digest in it with d.
3. Key candidates and identity candidates use two verifier configurations
   (`WithNoObserverTimestamps` plus `WithKey`, or timestamps plus a
   certificate identity); a policy with both lists is tried with both.
4. Trusted root path for the refresh docs:
   `~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`
   after `cosign initialize`.

## SBOM attestations: key-signed in-toto statements as bundle referrers (TW-3, step 8a) -- WORKS with cosign and Kyverno, NOT with policy-controller

Checked on 2026-12-03 in a throwaway module (sigstore-go v1.3.0) and a
local kind cluster (kind v0.33.0). Nothing ran on the dev cluster.

### Setup

- Registry: distribution 3.1.2 (`registry:3`, no referrers API, so go-containerregistry
  and cosign use the `sha256-<hex>` fallback index) and zot v2.1.23
  (referrers API, distribution-spec 1.1.1). Both on localhost; the first
  also on the kind network, so the admission webhooks pull from it over HTTP
  (go-containerregistry takes RFC 1918 addresses as plain HTTP).
- Key: `cosign generate-key-pair` (cosign v3.1.4), file type
  `ENCRYPTED SIGSTORE PRIVATE KEY`, ECDSA P-256.
- Producer: the scratch program builds an in-toto Statement
  (`https://in-toto.io/Statement/v1`, subject = the image digest,
  predicate type `https://cyclonedx.org/bom`, predicate = the SBOM JSON),
  signs it with `sign.Bundle(&sign.DSSEData{PayloadType:
  "application/vnd.in-toto+json"}, keypair, sign.BundleOptions{})` and
  pushes it as an OCI 1.1 referrer. The keypair is a 30-line adapter over
  a loaded `*ecdsa.PrivateKey`: hint = base64 of the SHA-256 of the PKIX
  public key, algorithm `PKIX_ECDSA_P256_SHA_256`, `SignData` hashes with
  SHA-256 and signs ASN.1. No Fulcio, Rekor or TSA options.
- Referrer layout, as `cosign attest` v3 writes it: manifest
  `artifactType` and the one layer `application/vnd.dev.sigstore.bundle.v0.3+json`,
  empty config `application/vnd.oci.empty.v1+json`, annotations
  `dev.sigstore.bundle.content: dsse-envelope` and
  `dev.sigstore.bundle.predicateType: <predicate type>` (plus ours:
  `dev.tagwarden.attestation`, `dev.tagwarden.signing.key`). The bundle JSON
  has `verificationMaterial.publicKey.hint` and `dsseEnvelope`, no
  certificate, no tlog entry.
- cosign v3.1.4 reference run: `cosign attest --yes --key cosign.key
  --predicate bom.json --type cyclonedx --signing-config sc.json <image>@<digest>`,
  where `sc.json` is the output of `cosign signing-config create` with no
  services. `--tlog-upload=false` is refused together with the default
  signing config, so a signing config without a log is the way. It writes the
  referrer above, with an in-toto Statement v0.1 body.

### Results

| Check | Result |
|-------|--------|
| `sign.Bundle` + `DSSEData` with a plain key | Works. The bundle has only the key hint. |
| Referrer pushed to distribution 3.1.2 (fallback index) and zot v2.1.23 (referrers API) | Works. zot lists it under `artifactType` `application/vnd.dev.sigstore.bundle.v0.3+json`. |
| `cosign verify-attestation --key cosign.pub --type cyclonedx --insecure-ignore-tlog=true` v3.1.4 | Passes for our Statement v1 bundle and for cosign's own Statement v0.1 bundle, on both registries. |
| `ENCRYPTED SIGSTORE PRIVATE KEY` from cosign decrypts with `go-securesystemslib/encrypted` | Yes. The package is in the dependency closure of `sigstore-go/pkg/sign` (`go list -deps`), so no new module; `golang.org/x/crypto` is already required by sigstore-go. Confirm with `go mod why` in the real PR. |
| Kyverno v1.20.0 (chart 3.10.0), `ImageValidatingPolicy` (`policies.kyverno.io/v1`) | Admits the attested image (Statement v1 and cosign's v0.1), refuses the unattested one, one attested only by another key, and one with only a SPDX attestation. |
| Kyverno v1.19.2 (chart 3.9.2), `ImageValidatingPolicy` v1beta1 | Same result as 1.20.0. |
| Kyverno v1.19.2, legacy `ClusterPolicy` `verifyImages[].attestations` | Refuses the attested image ("no matching attestations"), also with `rekor.ignoreTlog`. The same policy admits an image with a legacy `sha256-<hex>.att` tag, so the policy is valid and the bundle referrer is what it cannot read. |
| Kyverno v1.20.0, legacy `ClusterPolicy` | Cannot be created at all: the admission webhook says v1.20 removed execution of `kyverno.io` policy types. |
| policy-controller v0.13.1 (chart 0.10.8) and v0.15.1 (latest), `ClusterImagePolicy` with `key.data` and `attestations[].predicateType: cyclonedx` | Refuses the bundle referrer ("no matching attestations"). Admits an image with a legacy `.att` tag under the same policy. v0.15.1 lists OCI 1.1 referrers (PR 1894) but does not read the bundle v0.3 layout; issue 1958 (key-based signatures made with cosign v3) is open. |
| Harbor | Not tested: the instance was not reachable from the test machine. The referrer is a plain OCI 1.1 image manifest with `subject`, like the SBOM referrers already pushed there, so no new registry feature is needed; recheck in the e2e step. |

Kyverno policy that passed (v1.20.0; the key is the PEM public key from
`cosign.pub`, indented under `data: |`):

```yaml
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata: {name: sbom-intoto}
spec:
  validationActions: [Deny]
  matchConstraints:
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}
  matchImageReferences:
    - glob: "registry.example.internal/*"
  attestors:
    - name: key
      cosign:
        key: {data: "<PEM public key>"}
        ctlog: {insecureIgnoreTlog: true, insecureIgnoreSCT: true}
  attestations:
    - name: cdx
      intoto: {type: https://cyclonedx.org/bom}
  validations:
    - expression: >-
        images.containers.map(image, verifyAttestationSignatures(image, attestations.cdx, [attestors.key])).all(e, e > 0)
      message: no valid signed CycloneDX attestation
```

The `referrer: {type: ...}` variant of `attestations` fails with
"cosgin verifier only supports intoto referrers" (sic): use `intoto`, which
finds the bundle referrer.

### Consequences for the design

1. Keep the format: Statement v1 in a DSSE bundle v0.3 referrer. cosign
   v3 and Kyverno 1.19 and later (through `ImageValidatingPolicy`) read it.
2. policy-controller (up to v0.15.1) cannot read it. The docs say so. Do not
   fall back to `.att` (the decision stands: Tagwarden copies upstream `.att`
   tags and would overwrite its own). Revisit when issue 1958 or a bundle
   reader lands.
3. The consumer docs show `ImageValidatingPolicy`, not the legacy
   `ClusterPolicy`. Kyverno before 1.19 is not tested; state "1.19 or later".
4. The design lists the Kyverno `ClusterPolicy` form (`verifyImages`) and the
   `ctlog.ignoreSCT` and `rekor.ignoreTlog` settings: replace them with the
   `ImageValidatingPolicy` above, whose attestor sets
   `ctlog.insecureIgnoreTlog` and `insecureIgnoreSCT`.
5. The Statement version is ours to choose. Use v1 as decided; cosign v3.1.4
   still writes v0.1 and both verify.
6. Index-level copies: attach the attestation to the index digest too, as
   decided. The spike checked a single-platform image only; Kyverno resolves a
   pod image to the digest in the pod spec, so the index case is covered by the
   same code path, but the e2e should confirm it.

## Harbor tag delete (TW-4, issue #71) -- WORKS

Date: 2026-12-03. Harbor v2.15.4, publicly trusted certificate. A throwaway
project and two project-level robot accounts, all deleted afterwards.

- Robot A: repository pull and push, artifact read, tag create, tag delete.
  No artifact delete.
- Robot B: the same without tag delete.
- Opt-in test: `go test -tags harbor -run TestHarborIntegration
  ./internal/registry` (env variables in the test header). Run from a
  golang container on the same network as the Harbor.

| Check | Result |
|---|---|
| Two tags (`vuln`, `keep`) on one digest, `HarborDeleteTag(vuln, digest)` | no error; `vuln` gone, `keep` still resolves to the digest, artifact still present |
| `keep` moved to a second digest, delete `keep` with the old digest | `ErrTagNotFound` (404); `keep` unchanged, so a concurrent overwrite is never undone |
| Robot B deletes a tag | HTTP 403, tag kept |
| Wrong robot secret | HTTP 401 |
| Immutability rule matching the tag, robot A deletes it | HTTP 412, tag kept |

Not run: a project named with digits only (the account cannot create
one). The `X-Is-Resource-Name` header is asserted in the unit tests.
Test repositories were removed with the project.

### Kyverno against what Tagwarden writes (TW-3, step 8, 2026-12-03)

The spike above used attestations built by a scratch program. This run uses
the real output of a sync Job, from the e2e of step 8 on a kind cluster:

- A target with `sbom {mode: Generate, required: true, signing}` mirrored a
  two-platform index. The index holds one attestation per platform child
  and, on the index digest, one per platform (annotation
  `dev.tagwarden.sbom.platform`). The e2e also pushed one attestation signed
  by another key onto the index.
- The index and all its referrers were copied (by digest, with a small
  program that follows referrers) to a plain HTTP registry in the cluster,
  next to a copy of a multi-arch `alpine:3.20` index with no attestation.
- Kyverno v1.20.0 (chart 3.10.0) with the `ImageValidatingPolicy` of
  [sbom.md](../sbom.md#signed-sbom-attestations), its key set to
  `status.sbom.signingPublicKey` of the target.

| Pod image | Result |
|-----------|--------|
| The mirrored index, by its index digest | Admitted. Only the index-level attestations are about this digest, so Kyverno finds them. The attestation of the other key next to them does not matter. |
| The multi-arch `alpine:3.20` index without an attestation | Refused: `no valid signed CycloneDX attestation`. |
