# Contributing

Thanks for helping. Keep changes small and focused: one logical change per pull request.

## Developer Certificate of Origin

Every commit must be signed off. Use `git commit -s`. This adds a line like:

```
Signed-off-by: Jane Doe <jane@example.com>
```

The sign-off states that you wrote the change or have the right to submit it under the project license. See the full text at https://developercertificate.org/. A CI check fails any pull request that contains a commit whose sign-off does not match the commit author email.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat(scope): ...`, `fix: ...`, `test: ...`, `docs: ...`, `ci: ...`, `chore: ...`.

## Tests first

Write a failing test before the code that makes it pass. Use table tests for pure logic, envtest for controllers, in-process registries for sync code and kind for end-to-end tests.

## Before opening a pull request

Run:

```sh
make lint test chart-check vulncheck
```

If you changed API types or markers, also run `make manifests generate fmt vet`.

If you changed Go dependencies, also run `make notice`. CI fails when `NOTICE` is out of date.

Commit any generated files that change. CI runs the same checks.

## End-to-end tests

`make test-e2e` needs Docker, kubectl and Helm. It creates a kind cluster
(kindnet enforces NetworkPolicy), builds the operator image, loads it into
kind, installs the chart from `dist/chart` and deletes the cluster when the
tests pass.

The mirror tests deploy into `e2e-infra` a source and a target registry
(zot, TLS from a CA the test generates, basic auth on the target) and a
Squid proxy with basic auth. The source is reachable as
`source.example.internal` only through the proxy. NetworkPolicies let the
sync pods reach DNS, the proxy and the target, nothing else. The tests seed
the source, start sync Jobs with `kubectl create job --from=cronjob/...`
and check the target, the referrers and the mirror status. CI needs no
internet access beyond pulling images.

`E2E_TARGET` picks the target registry: `zot` (default), `registry2`,
`registry3` or `harbor`. `make test-e2e-target E2E_TARGET=harbor` runs only the
specs that depend on the target (labels `mirror`, `prune`, `helmrepo` and
`sbom`: pushes, referrers, token auth, Helm OCI, tag delete) against that
backend; signatures, admission, HA, gate and upgrade stay on zot. registry:2
cannot delete a tag, so its prune spec asserts the failure is reported.
Harbor runs from its chart, which `make` downloads into `bin/` and checks
against `test/e2e/testdata/harbor-chart.sha256`. Its images are amd64 only and
it needs a Docker with about 8 GB of memory, so on Apple Silicon use CI.

The SBOM tests (Ginkgo label `sbom`) use the same infrastructure. Each kind
node pulls the pinned Trivy image from ghcr.io as the generator. They need
no vulnerability DB.

The upgrade test (Ginkgo label `upgrade`, `make test-e2e-upgrade`) installs
the latest final release of the chart and image from ghcr.io, creates a
target, an image mirror, a Helm OCI mirror and a `VulnerabilityException`,
lets them sync, then runs `helm upgrade` to the chart and image of this
checkout. It checks that the CRDs equal the ones of the checkout, that the
objects are unchanged and Ready, that a `sync-now` of both mirrors copies a
new tag and that the manager logs no errors. It needs internet access and
uses its own kind cluster, so it can run next to `make test-e2e`. All kind
targets write `bin/kubeconfig-<cluster>` and never touch `~/.kube/config`. The release is the highest non-prerelease
tag of `oci://ghcr.io/r-gawronski/charts/tagwarden`, so no variable needs a
bump at release time; `E2E_UPGRADE_FROM=<version>` pins it. `make test-e2e`
skips this test.

`E2E_INTERNET=1 make test-e2e` also mirrors `registry.k8s.io/pause`
through the proxy. `E2E_SKIP_IMAGE_BUILD=1` skips `make docker-build` and
loads an image you built as `example.com/tagwarden:v0.0.1`. CI uses it to
build the image with a layer cache first. That cache only helps when the Go
sources are unchanged: BuildKit cache mounts are not exported, so a code
change recompiles the manager (about 3 minutes).

## CI

Every pull request reports all required checks. A pull request that
changes only docs (`**/*.md`, `docs/`, `LICENSE`, `.github/CODEOWNERS`,
`.github/ISSUE_TEMPLATE/`, `.github/pull_request_template.md`,
`.github/release.yml`) skips the heavy jobs, which then show as success.
`docs/features.md` and `docs/helm-values.md` are the exceptions: `test/docs`
applies the examples of the first, and the chart tests check that the second
lists every value, so a change to either runs everything.
Anything else counts as code and runs everything. The same rule applies to
pushes to `main`: a docs-only merge skips CI, CodeQL, the image build (no new
`main-<sha>` image) and e2e. If the check cannot tell, it runs everything.
DCO and secret scanning always run.

A new push to a pull request or to `main` cancels the older run of the same
workflow, except Build on `main` and on tags: a publish run always finishes,
so no image is left pushed but unsigned. Scorecard runs weekly and
on demand, not on every push.

On pull requests the e2e workflow runs only when the pull request has the
`e2e` label: when the label is added and on every push after that. Without
the label the job is skipped, and a skipped check shows as success in the
pull request. It always runs on pushes to `main` and weekly.

The three `test-e2e-target` jobs (registry:2, registry:3, Harbor, newest
Kubernetes only) follow the same `e2e` label rule.

The upgrade test is a separate job of the e2e workflow. It runs on every
pull request, label or not, and in parallel with the labelled job.

The vulnerability gate tests download the scanner database (about 1.6 GiB)
and pull images from the internet, so they run separately: `make
test-e2e-gate`. In CI they run on pull requests with the `e2e-gate` label,
nightly and on manual dispatch. Add the label when a change touches
`internal/vuln/` or the gate code.

Add the `e2e` label before merge when a change touches the controller, the
sync code, the registry transport, the chart or the e2e tests. Leave it off
while you iterate on review fixes if you like, but add it before the last
push.

## Merge checklist

Maintainers merge with squash. The pull request title becomes the commit
message, so write it as a Conventional Commit.

- CI, CodeQL and DCO are green.
- A pull request that touches the controller, sync, registry, chart or e2e
  code has a green e2e run on its last commit. A skipped e2e check does not
  count. A ruleset on main requires a pull request, squash merge, linear
  history and green lint, test, generate-check, govulncheck, chart,
  analyze, dco and gitleaks checks. The e2e runs are opt-in by label, so
  the reviewer enforces this item.

## Cutting a release

Do not edit `CHANGELOG.md` in feature pull requests. It is generated from the
conventional commit subjects, so make the pull request title a good changelog
line: lower case, says what changes for the user. The scope picks the
changelog component (`api`, `controller`, `sync`, `tags`, `registry`, `gate`,
`sbom`, `cmd`, `chart`, `docs`, `deps`; see `cliff.toml`). A breaking change
uses `!` and a `BREAKING CHANGE:` footer that says what breaks and what the
user must do; that footer is the changelog entry. Maintainers run `make changelog VERSION=X.Y.Z`, tidy the result and merge
it in a `chore: changelog for vX.Y.Z` pull request. Then they run the Release
workflow from the Actions tab, or
`gh workflow run release.yaml --ref main -f version=X.Y.Z`. It refuses a
version without a changelog section, tags `main` and starts the build. See [docs/design/release.md](docs/design/release.md).

## Security

Never report vulnerabilities in public issues or pull requests. See [SECURITY.md](SECURITY.md).

If your change touches a trust boundary (network, credentials, signatures), update [docs/threat-model.md](docs/threat-model.md) in the same pull request.
