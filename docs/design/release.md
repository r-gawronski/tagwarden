# Release

`.github/workflows/build.yaml` builds the operator image and the Helm chart.

## What is built

- Image: the `Dockerfile`, built with docker buildx for `linux/amd64` and
  `linux/arm64`. The builder stage cross-compiles on the runner platform, so
  no emulation runs. The binary is built with `-trimpath` and
  `-ldflags "-s -w -X main.version=<version>"`. The base is
  `gcr.io/distroless/static:nonroot` and the builder is `golang:1.26`, both
  pinned by digest and bumped by Dependabot. Release builds set
  `SOURCE_DATE_EPOCH` to the commit time. Builds are not verified to be
  bit-for-bit reproducible.
- Chart: `make chart-package` copies `dist/chart`, sets `version` and
  `appVersion` to the release version and the default
  `manager.image.repository` to `ghcr.io/<owner>/tagwarden`, then packages
  and lints it. The committed chart keeps its placeholder repository.

ko was not used: ko puts the binary at `/ko-app/<name>`, while the manager
Deployment runs `/manager`. The Dockerfile also stays the single build
definition for `make docker-build` and the e2e tests.

## Where it goes

| Trigger | Result |
|---------|--------|
| Pull request | Skipped when only docs changed. Otherwise both platforms built, not pushed. Trivy scans the `linux/amd64` image and fails on fixed CRITICAL or HIGH findings. The release chart is packaged and linted with version `0.0.0-ci.<shortsha>`. A newer push cancels the older run. |
| Push to `main` | Skipped when only docs changed (no new image). Otherwise image `ghcr.io/<owner>/tagwarden:main-<shortsha>`, scanned per platform, signed, with an SBOM attestation per platform and SLSA provenance for the image index. |
| Tag `v<semver>` (pushed, or dispatched by the Release workflow) | Always runs. Image `ghcr.io/<owner>/tagwarden:<version>` as for `main`, and chart `oci://ghcr.io/<owner>/charts/tagwarden:<version>`, signed. The image index and the chart also get SLSA provenance. Then a GitHub Release for the tag (see below). |

`<owner>` is the lowercased repository owner and `<version>` is the tag
without the leading `v`. The job fails for a tag that is not strict
`v<major>.<minor>.<patch>[-<pre-release>]` semver, or that points at a commit
not on `main`.

Only the `publish` job can write packages and request an OIDC token. It runs
after the build, scan and chart jobs pass. After the push, Trivy scans each
platform image of the pushed index (CRITICAL and HIGH, fixed only). A finding
stops the job before anything is signed.

GHCR packages start private. After the first push, the maintainer makes the
image and chart packages public once.

## Cutting a release

First prepare the changelog. Feature pull requests do not touch
`CHANGELOG.md`; the release pull request does. [git-cliff](https://git-cliff.org)
builds the entries from the conventional commit subjects on `main`
(`cliff.toml`, pinned in the Makefile as `GIT_CLIFF_IMAGE`):

```sh
git switch -c chore/changelog-0.1.0 origin/main
make changelog VERSION=0.1.0    # needs Docker and tags fetched
```

For a pre-release (`0.2.0-rc.1`) the target takes the commits since the
last tag. For a final release (`0.2.0`) it takes every commit since the last
final tag and ignores the release candidate tags in between, so the final
section lists all changes of its release candidates. Someone upgrading from
one final release to the next reads one section. The candidate sections stay
below it. The target turns those commits into a
`## [0.1.0](<compare link>) (<date>)` section below `## [Unreleased]`. It
opens with Breaking changes: the `BREAKING CHANGE:` footer of each breaking
commit, or its subject when there is no footer. Then one section per
component, taken from the commit scope: API, Controller, Sync, Tags,
Registry, Vulnerability gate, SBOM, CLI, Chart, Docs, Dependencies, and
Other for no or an unknown scope (the mapping is in `cliff.toml`). Each
component lists Features (`feat`), Bug fixes (`fix`), Performance (`perf`)
and Reverts (`revert`), with links to the pull request, the commit and the
issue a `Closes #N` or `Fixes #N` footer names. `docs`, `refactor`, `ci`,
`build`, `chore`, `test` and Dependabot bumps are left out. Then edit by
hand: add a short Highlights paragraph after the heading for a notable
release, fix wording, merge duplicates.
Open the pull request `chore: changelog for v0.1.0` and merge it.

Then run the **Release** workflow (`.github/workflows/release.yaml`) from the
Actions tab on `main`, or from a terminal:

```sh
gh workflow run release.yaml --ref main -f version=0.1.0-rc.1
```

`version` is strict semver without the leading `v`. The workflow refuses to
run off `main`, refuses a version whose tag exists, creates the annotated tag
`v<version>` on the `main` commit it runs on (after checking that
`CHANGELOG.md` on that commit has a `## [<version>]` heading), and dispatches `build.yaml` on
that tag. Only that dispatch publishes; a dispatch of `build.yaml` on a branch
fails.

Before a final release, run the [cloud smoke test](cloud-smoke-test.md) and
record the results in the changelog pull request.

Tags created with `GITHUB_TOKEN` do not trigger `push` workflows, which is why
the Release workflow dispatches `build.yaml` explicitly (`workflow_dispatch`
is allowed from `GITHUB_TOKEN`). The signing identity stays
`build.yaml@refs/tags/v<version>`. An admin can still push a `v*` tag by hand;
that triggers `build.yaml` through `push`.

The `release tags` ruleset blocks moving and deleting `v*` tags; only
repository admins can bypass it. Creating a tag is not restricted by the
ruleset, because a personal repository cannot list the GitHub Actions app as
a bypass actor. Creating one still needs write access: a collaborator with
write, or a workflow on `main` with `contents: write`. Fork pull requests get
a read-only token, and the default workflow token is read-only.

## GitHub Release

For a `v*` tag, the `release` job runs after `publish` and both provenance jobs
succeed, that is after the scan, signing, verification and provenance. It is the only job with
`contents: write`. It runs
`gh release create <tag> --verify-tag`, with `--prerelease` when the version
has a pre-release suffix (`v0.1.0-rc.1`).

Attached files: the packaged chart `tagwarden-<version>.tgz` and one SPDX SBOM
per platform, `tagwarden_<version>_linux_<arch>.spdx.json`. `publish` hands
them over as a workflow artifact. The notes are the `CHANGELOG.md` section of that version, heading
included, followed by Artifacts and verification: a table of the image and
chart digests and the SBOM files, and commands that verify the image
signature, the SBOM attestation of each platform image, the chart
signature and the provenance of the image index and the chart, then install
the chart by digest. A tag
pushed by hand without a changelog section still gets a release: the job
warns and falls back to GitHub generated notes, grouped by label through
`.github/release.yml`. Those miss commits from before the history rewrite,
so prefer the changelog.

## Signatures and SBOM

Signing is keyless: cosign uses the workflow's GitHub OIDC token, Fulcio
issues a short-lived certificate and Rekor records the signature. Images and
charts are signed by digest, never by tag. `cosign sign --recursive` signs
the image index and each platform image. syft generates an SPDX JSON SBOM for
each platform image, and `cosign attest --type spdxjson` attaches it to that
platform digest. The workflow verifies every signature and attestation
against its exact identity (`build.yaml@<ref>`) before it ends.

Keyless signing writes the repository name, workflow path and ref to the
public Rekor transparency log.

Verify a release:

```sh
IDENTITY='^https://github\.com/<owner>/tagwarden/\.github/workflows/build\.yaml@refs/tags/v.+$'
ISSUER=https://token.actions.githubusercontent.com

cosign verify ghcr.io/<owner>/tagwarden:<version> \
  --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

# SBOMs are attached to the platform images. List their digests:
docker buildx imagetools inspect ghcr.io/<owner>/tagwarden:<version>
cosign verify-attestation --type spdxjson ghcr.io/<owner>/tagwarden@<platform-digest> \
  --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

cosign verify ghcr.io/<owner>/charts/tagwarden:<version> \
  --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

# SLSA provenance is signed by provenance.yaml, not build.yaml.
PROVENANCE='^https://github\.com/<owner>/tagwarden/\.github/workflows/provenance\.yaml@refs/tags/v.+$'
cosign verify-attestation --type slsaprovenance1 ghcr.io/<owner>/tagwarden:<version> \
  --certificate-identity-regexp "$PROVENANCE" --certificate-oidc-issuer "$ISSUER"
gh attestation verify oci://ghcr.io/<owner>/tagwarden:<version> --repo <owner>/tagwarden \
  --signer-workflow <owner>/tagwarden/.github/workflows/provenance.yaml
```

For `main` images, use `@refs/heads/main$` at the end of the identity. Pin
the digest that `cosign verify` reports when you deploy.

## Provenance

Each publish attests SLSA build provenance to the image index. A tag also
attests it to the chart. The reusable workflow
`.github/workflows/provenance.yaml` does it with `actions/attest`. The
attestation is a Sigstore bundle stored as an OCI referrer in GHCR and in
the repository attestations API. Tagwarden copies referrers, so a mirrored
image carries its provenance into an air-gapped registry.

Why this is SLSA Build L3:

- The provenance job is a separate job on a fresh GitHub-hosted runner. Its
  only inputs are the artifact name and digest. It checks out nothing and
  runs no repository code.
- Fulcio binds the certificate to `job_workflow_ref`, here
  `provenance.yaml@<caller ref>`. A local reusable workflow takes the
  caller's ref, for example `refs/tags/v1.0.0`.
- The `publish` job runs the Dockerfile, syft and helm and holds
  `id-token: write`. It can only mint `build.yaml` identities, so nothing it
  signs verifies against the `provenance.yaml` identity. Build steps cannot
  forge the provenance.

Limits:

- `provenance.yaml` trusts the digest that `publish` hands it.
- `publish` must not use a shared build cache (`cache-from: gha`), or an
  earlier run could poison the build.
- Only the image index and the chart carry provenance, not the platform
  images. Add them if a policy engine needs them.
- BuildKit's own provenance stays off (`provenance: false`). It is unsigned
  and adds unknown/unknown manifests to the index.

`slsa-github-generator` is not used: it was archived on 2026-12-02 and its
maintainers point to artifact attestations. goreleaser is not used: nothing
here needs it, the Dockerfile and `make chart-package` build everything.
