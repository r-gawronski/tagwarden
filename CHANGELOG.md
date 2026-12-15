# Changelog

All notable changes to this project are documented in this file.

Entries come from the Conventional Commits on `main`, grouped by component.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0](https://github.com/r-gawronski/tagwarden/compare/v0.2.0...v1.0.0) (2026-12-15)

### Highlights

Same code as 1.0.0-rc.2. Tagwarden is now stable: API v1 follows the compatibility and deprecation policy in `docs/compatibility.md`. Compared with 0.2.0, the image index and the chart carry signed SLSA Build L3 provenance, and the e2e suite runs against registry:2, registry:3 and Harbor (registry:2 cannot delete a tag, so prune and Untag need registry:3, zot or Harbor). The chart dashboard gains panels for mirror state, sync queue and signature checks, with matching alerts. The image is built with Go 1.26.12 and golang.org/x/net v0.64.0, which fix GO-2026-7037, GO-2026-7039, GO-2026-7051, GO-2026-7052 and three more standard library issues in net/http and mime/multipart. Kubernetes client libraries move to 0.37.3 and controller-runtime to 0.25.3.

### Chart

#### Features

* add dashboard panels and alerts for mirror state, queue and signatures ([#179](https://github.com/r-gawronski/tagwarden/pull/179)) ([e8c7f79](https://github.com/r-gawronski/tagwarden/commit/e8c7f7976f6512c2fc19555f13494c1ea3ccd82f))

### Dependencies

#### Bug fixes

* bump Go module minor and patch versions, hold sigstore below go 1.27 ([#182](https://github.com/r-gawronski/tagwarden/pull/182)) ([1b4bf2b](https://github.com/r-gawronski/tagwarden/commit/1b4bf2b8fd3999080e29d19483123d94e89230e5))
* bump Go to 1.26.12 and golang.org/x/net to v0.64.0 ([#180](https://github.com/r-gawronski/tagwarden/pull/180)) ([817c52d](https://github.com/r-gawronski/tagwarden/commit/817c52d877e4d652e0045ef3f55dfa2483ad5248))

## [1.0.0-rc.2](https://github.com/r-gawronski/tagwarden/compare/v1.0.0-rc.1...v1.0.0-rc.2) (2026-12-14)

### Highlights

The chart dashboard gets panels for mirror state, sync queue and signature checks, with matching alerts. The image is built with Go 1.26.12 and golang.org/x/net v0.64.0, which fix GO-2026-7037, GO-2026-7039, GO-2026-7051, GO-2026-7052 and three more standard library issues in net/http and mime/multipart. Kubernetes client libraries move to 0.37.3 and controller-runtime to 0.25.3.

### Chart

#### Features

* add dashboard panels and alerts for mirror state, queue and signatures ([#179](https://github.com/r-gawronski/tagwarden/pull/179)) ([e8c7f79](https://github.com/r-gawronski/tagwarden/commit/e8c7f7976f6512c2fc19555f13494c1ea3ccd82f))

### Dependencies

#### Bug fixes

* bump Go module minor and patch versions, hold sigstore below go 1.27 ([#182](https://github.com/r-gawronski/tagwarden/pull/182)) ([1b4bf2b](https://github.com/r-gawronski/tagwarden/commit/1b4bf2b8fd3999080e29d19483123d94e89230e5))
* bump Go to 1.26.12 and golang.org/x/net to v0.64.0 ([#180](https://github.com/r-gawronski/tagwarden/pull/180)) ([817c52d](https://github.com/r-gawronski/tagwarden/commit/817c52d877e4d652e0045ef3f55dfa2483ad5248))

## [1.0.0-rc.1](https://github.com/r-gawronski/tagwarden/compare/v0.2.0...v1.0.0-rc.1) (2026-12-08)

### Highlights

First release candidate for 1.0. The operator code is the same as 0.2.0. Tagwarden is now stable: API v1 follows the compatibility and deprecation policy in `docs/compatibility.md`. The image index and the chart carry signed SLSA Build L3 provenance, and the release notes show how to verify it. The e2e suite now also runs against registry:2, registry:3 and Harbor. registry:2 cannot delete a tag, so prune and Untag need registry:3, zot or Harbor.

## [0.2.0](https://github.com/r-gawronski/tagwarden/compare/v0.1.1...v0.2.0) (2026-12-07)

### Highlights

Same code as 0.2.0-rc.1, promoted after it ran without problems. Compared with 0.1.1: API version v1 is now stored and v1alpha1 is deprecated, with stored objects migrated by the controller. Kubernetes 1.33 is the new minimum. Tagwarden can mirror classic Helm repositories, verify cosign signatures before copying a tag, and sign generated SBOMs as attestations. Harbor tag delete is hardened, 429 and 503 responses honour Retry-After, and the chart ships optional alerts, a Grafana dashboard and a PodDisruptionBudget.

### Breaking changes

* Kubernetes floor 1.33, e2e on the oldest and newest version ([#164](https://github.com/r-gawronski/tagwarden/pull/164))
* **api:** add API version v1, stored, v1alpha1 deprecated (TW-18, 1/2) ([#166](https://github.com/r-gawronski/tagwarden/pull/166))

### API

#### Features

* add API version v1, stored, v1alpha1 deprecated (TW-18, 1/2) ([#166](https://github.com/r-gawronski/tagwarden/pull/166)) ([e93be55](https://github.com/r-gawronski/tagwarden/commit/e93be557deb2c42c0bc643b9d88d19709f0b48b8))
* additive API v1 prep: observedGeneration, categories, columns, ECR region rule (TW-15, TW-16) ([#162](https://github.com/r-gawronski/tagwarden/pull/162)) ([d942f66](https://github.com/r-gawronski/tagwarden/commit/d942f66e29bf73127ae180db0713f707befd9c48))
* cosign verification policy and offline trusted root (TW-2, 1/3) ([#152](https://github.com/r-gawronski/tagwarden/pull/152)) ([b503aad](https://github.com/r-gawronski/tagwarden/commit/b503aad2b2926acf39acfceef66dcd15e2311b29))
* sourceVerification on ClusterMirrorTarget, HelmRepo source semantics (TW-1) ([#149](https://github.com/r-gawronski/tagwarden/pull/149)) ([99421a1](https://github.com/r-gawronski/tagwarden/commit/99421a145476b98034d4315cff5b9ba624c50480))

### Controller

#### Features

* cap running sync Jobs globally and per registry ([#147](https://github.com/r-gawronski/tagwarden/pull/147)) ([1a8f376](https://github.com/r-gawronski/tagwarden/commit/1a8f376506980a3db484031671399db4986a5ea7))
* check the SBOM signing key and mount it into signing Jobs (TW-3, 2/3) ([#161](https://github.com/r-gawronski/tagwarden/pull/161)) ([0f00cd9](https://github.com/r-gawronski/tagwarden/commit/0f00cd9f0ef5de5065a951d1e6f33fa90d0c2bd5))
* configurable reconcile concurrency, scale test, sizing guide ([#143](https://github.com/r-gawronski/tagwarden/pull/143)) ([11d1b28](https://github.com/r-gawronski/tagwarden/commit/11d1b283c87cbd23a1fead7fb0389f057be4480f))
* enforce cosign policy, status, Events, metrics, docs and e2e (TW-2, 3/3) ([#154](https://github.com/r-gawronski/tagwarden/pull/154)) ([6137b19](https://github.com/r-gawronski/tagwarden/commit/6137b19d10d144c05f09c0a6708d9077f2bdc2c8))
* migrate stored objects to API version v1 (TW-18, 2/2) ([#169](https://github.com/r-gawronski/tagwarden/pull/169)) ([ff494e6](https://github.com/r-gawronski/tagwarden/commit/ff494e6614d29111fbef91f1e96265afe4cb5e1d))
* mirror classic Helm repositories, docs and e2e (TW-1) ([#151](https://github.com/r-gawronski/tagwarden/pull/151)) ([0f428ec](https://github.com/r-gawronski/tagwarden/commit/0f428ecbf4bb09f701c7d1745c0b2d1d789163bb))

#### Bug fixes

* treat a HelmRepo source as distinct in the path collision check (TW-6) ([#148](https://github.com/r-gawronski/tagwarden/pull/148)) ([3af4e8a](https://github.com/r-gawronski/tagwarden/commit/3af4e8a2bccc0f0159bf9b3f60d9ce58918cf412))

### Sync

#### Features

* mirror classic Helm repositories (TW-1, sync engine) ([#150](https://github.com/r-gawronski/tagwarden/pull/150)) ([dd2abe3](https://github.com/r-gawronski/tagwarden/commit/dd2abe379fa253e58422d8cc5c4fdb3e82444a67))
* sign generated SBOMs as in-toto attestations and publish them as referrers (TW-3, 3/3) ([#163](https://github.com/r-gawronski/tagwarden/pull/163)) ([ebbb7fe](https://github.com/r-gawronski/tagwarden/commit/ebbb7fe1a468337b3f7cbe5b05cee0d62bc836c4))
* verify cosign signatures before copying a tag (TW-2, 2/3) ([#153](https://github.com/r-gawronski/tagwarden/pull/153)) ([f9b9e79](https://github.com/r-gawronski/tagwarden/commit/f9b9e799bb5912bfbe57ae0c782a88280b742075))

### Registry

#### Features

* harden Harbor tag delete and prove it on a real Harbor (TW-4) ([#157](https://github.com/r-gawronski/tagwarden/pull/157)) ([c339aff](https://github.com/r-gawronski/tagwarden/commit/c339affd14216beef2a09a938eec1aa33f94b7b7)), closes [#71](https://github.com/r-gawronski/tagwarden/issues/71)

#### Bug fixes

* honour Retry-After on 429 and 503 ([#139](https://github.com/r-gawronski/tagwarden/pull/139)) ([2539e1f](https://github.com/r-gawronski/tagwarden/commit/2539e1fe9fb65b07717cbb97923a723e670a72fc))

### SBOM

#### Features

* sign SBOM attestations as sigstore bundle referrers (TW-3, 1/3) ([#159](https://github.com/r-gawronski/tagwarden/pull/159)) ([c0af4cb](https://github.com/r-gawronski/tagwarden/commit/c0af4cba827fd36b49d86a466eef55b25be6bcdb))

### Chart

#### Features

* make sync Job TTL and history configurable ([#140](https://github.com/r-gawronski/tagwarden/pull/140)) ([e571c2c](https://github.com/r-gawronski/tagwarden/commit/e571c2c55341a8f65b5ea70d3c3fb52f91f60443))
* optional manager PodDisruptionBudget and HA docs ([#141](https://github.com/r-gawronski/tagwarden/pull/141)) ([3f6d774](https://github.com/r-gawronski/tagwarden/commit/3f6d7744e9b50299ea636be9e518b91ae9214537))
* ship optional PrometheusRule alerts and a Grafana dashboard ([#144](https://github.com/r-gawronski/tagwarden/pull/144)) ([f9e8ee8](https://github.com/r-gawronski/tagwarden/commit/f9e8ee8068347d12c6711ac8413e4fea03484bf7))

### Other

#### Features

* add sync outcome metrics ([#142](https://github.com/r-gawronski/tagwarden/pull/142)) ([7c1749f](https://github.com/r-gawronski/tagwarden/commit/7c1749fe691d88f1fb5beb903859c9fdbdd9c1e2))
* mirror readiness gauge and alerts for NotReady mirrors and queued sync Jobs ([#156](https://github.com/r-gawronski/tagwarden/pull/156)) ([0291e7e](https://github.com/r-gawronski/tagwarden/commit/0291e7e5611479cc50509f9a9a1b589139a6975d))

#### ci

* Kubernetes floor 1.33, e2e on the oldest and newest version ([#164](https://github.com/r-gawronski/tagwarden/pull/164)) ([ae0c0b8](https://github.com/r-gawronski/tagwarden/commit/ae0c0b87463f3eb7edb199c56b735759ec866dc7))

## [0.2.0-rc.1](https://github.com/r-gawronski/tagwarden/compare/v0.1.1...v0.2.0-rc.1) (2026-12-04)

### Highlights

Two breaking changes: the chart now requires Kubernetes 1.33 or newer, and the CRDs store objects as `mirror.tagwarden.dev/v1` (`v1alpha1` still works but is deprecated; no downgrade to 0.1.x once upgraded). Read the upgrade notes below before upgrading. New: mirroring classic Helm repositories, cosign signature verification before a tag is copied, signed SBOM attestations published as OCI referrers, safer Harbor tag deletion, caps on running sync Jobs, readiness metrics with alerts, and an optional Grafana dashboard. The go-jose dependency is updated to 4.1.6 (GHSA-mgcc-cww5-fp2q).

### Breaking changes

* Kubernetes floor 1.33, e2e on the oldest and newest version ([#164](https://github.com/r-gawronski/tagwarden/pull/164))
* **api:** add API version v1, stored, v1alpha1 deprecated (TW-18, 1/2) ([#166](https://github.com/r-gawronski/tagwarden/pull/166))

### API

#### Features

* add API version v1, stored, v1alpha1 deprecated (TW-18, 1/2) ([#166](https://github.com/r-gawronski/tagwarden/pull/166)) ([e93be55](https://github.com/r-gawronski/tagwarden/commit/e93be557deb2c42c0bc643b9d88d19709f0b48b8))
* additive API v1 prep: observedGeneration, categories, columns, ECR region rule (TW-15, TW-16) ([#162](https://github.com/r-gawronski/tagwarden/pull/162)) ([d942f66](https://github.com/r-gawronski/tagwarden/commit/d942f66e29bf73127ae180db0713f707befd9c48))
* cosign verification policy and offline trusted root (TW-2, 1/3) ([#152](https://github.com/r-gawronski/tagwarden/pull/152)) ([b503aad](https://github.com/r-gawronski/tagwarden/commit/b503aad2b2926acf39acfceef66dcd15e2311b29))
* sourceVerification on ClusterMirrorTarget, HelmRepo source semantics (TW-1) ([#149](https://github.com/r-gawronski/tagwarden/pull/149)) ([99421a1](https://github.com/r-gawronski/tagwarden/commit/99421a145476b98034d4315cff5b9ba624c50480))

### Controller

#### Features

* cap running sync Jobs globally and per registry ([#147](https://github.com/r-gawronski/tagwarden/pull/147)) ([1a8f376](https://github.com/r-gawronski/tagwarden/commit/1a8f376506980a3db484031671399db4986a5ea7))
* check the SBOM signing key and mount it into signing Jobs (TW-3, 2/3) ([#161](https://github.com/r-gawronski/tagwarden/pull/161)) ([0f00cd9](https://github.com/r-gawronski/tagwarden/commit/0f00cd9f0ef5de5065a951d1e6f33fa90d0c2bd5))
* configurable reconcile concurrency, scale test, sizing guide ([#143](https://github.com/r-gawronski/tagwarden/pull/143)) ([11d1b28](https://github.com/r-gawronski/tagwarden/commit/11d1b283c87cbd23a1fead7fb0389f057be4480f))
* enforce cosign policy, status, Events, metrics, docs and e2e (TW-2, 3/3) ([#154](https://github.com/r-gawronski/tagwarden/pull/154)) ([6137b19](https://github.com/r-gawronski/tagwarden/commit/6137b19d10d144c05f09c0a6708d9077f2bdc2c8))
* migrate stored objects to API version v1 (TW-18, 2/2) ([#169](https://github.com/r-gawronski/tagwarden/pull/169)) ([ff494e6](https://github.com/r-gawronski/tagwarden/commit/ff494e6614d29111fbef91f1e96265afe4cb5e1d))
* mirror classic Helm repositories, docs and e2e (TW-1) ([#151](https://github.com/r-gawronski/tagwarden/pull/151)) ([0f428ec](https://github.com/r-gawronski/tagwarden/commit/0f428ecbf4bb09f701c7d1745c0b2d1d789163bb))

#### Bug fixes

* treat a HelmRepo source as distinct in the path collision check (TW-6) ([#148](https://github.com/r-gawronski/tagwarden/pull/148)) ([3af4e8a](https://github.com/r-gawronski/tagwarden/commit/3af4e8a2bccc0f0159bf9b3f60d9ce58918cf412))

### Sync

#### Features

* mirror classic Helm repositories (TW-1, sync engine) ([#150](https://github.com/r-gawronski/tagwarden/pull/150)) ([dd2abe3](https://github.com/r-gawronski/tagwarden/commit/dd2abe379fa253e58422d8cc5c4fdb3e82444a67))
* sign generated SBOMs as in-toto attestations and publish them as referrers (TW-3, 3/3) ([#163](https://github.com/r-gawronski/tagwarden/pull/163)) ([ebbb7fe](https://github.com/r-gawronski/tagwarden/commit/ebbb7fe1a468337b3f7cbe5b05cee0d62bc836c4))
* verify cosign signatures before copying a tag (TW-2, 2/3) ([#153](https://github.com/r-gawronski/tagwarden/pull/153)) ([f9b9e79](https://github.com/r-gawronski/tagwarden/commit/f9b9e799bb5912bfbe57ae0c782a88280b742075))

### Registry

#### Features

* harden Harbor tag delete and prove it on a real Harbor (TW-4) ([#157](https://github.com/r-gawronski/tagwarden/pull/157)) ([c339aff](https://github.com/r-gawronski/tagwarden/commit/c339affd14216beef2a09a938eec1aa33f94b7b7)), closes [#71](https://github.com/r-gawronski/tagwarden/issues/71)

#### Bug fixes

* honour Retry-After on 429 and 503 ([#139](https://github.com/r-gawronski/tagwarden/pull/139)) ([2539e1f](https://github.com/r-gawronski/tagwarden/commit/2539e1fe9fb65b07717cbb97923a723e670a72fc))

### SBOM

#### Features

* sign SBOM attestations as sigstore bundle referrers (TW-3, 1/3) ([#159](https://github.com/r-gawronski/tagwarden/pull/159)) ([c0af4cb](https://github.com/r-gawronski/tagwarden/commit/c0af4cba827fd36b49d86a466eef55b25be6bcdb))

### Chart

#### Features

* make sync Job TTL and history configurable ([#140](https://github.com/r-gawronski/tagwarden/pull/140)) ([e571c2c](https://github.com/r-gawronski/tagwarden/commit/e571c2c55341a8f65b5ea70d3c3fb52f91f60443))
* optional manager PodDisruptionBudget and HA docs ([#141](https://github.com/r-gawronski/tagwarden/pull/141)) ([3f6d774](https://github.com/r-gawronski/tagwarden/commit/3f6d7744e9b50299ea636be9e518b91ae9214537))
* ship optional PrometheusRule alerts and a Grafana dashboard ([#144](https://github.com/r-gawronski/tagwarden/pull/144)) ([f9e8ee8](https://github.com/r-gawronski/tagwarden/commit/f9e8ee8068347d12c6711ac8413e4fea03484bf7))

### Other

#### Features

* add sync outcome metrics ([#142](https://github.com/r-gawronski/tagwarden/pull/142)) ([7c1749f](https://github.com/r-gawronski/tagwarden/commit/7c1749fe691d88f1fb5beb903859c9fdbdd9c1e2))
* mirror readiness gauge and alerts for NotReady mirrors and queued sync Jobs ([#156](https://github.com/r-gawronski/tagwarden/pull/156)) ([0291e7e](https://github.com/r-gawronski/tagwarden/commit/0291e7e5611479cc50509f9a9a1b589139a6975d))

#### ci

* Kubernetes floor 1.33, e2e on the oldest and newest version ([#164](https://github.com/r-gawronski/tagwarden/pull/164)) ([ae0c0b8](https://github.com/r-gawronski/tagwarden/commit/ae0c0b87463f3eb7edb199c56b735759ec866dc7))

### Upgrade notes

* New API version `mirror.tagwarden.dev/v1` with exactly the schema of `v1alpha1`. The CRDs serve both with conversion strategy None, `v1` is the storage version and `v1alpha1` is deprecated (the API server prints a warning on use). Existing `v1alpha1` objects and manifests keep working. A downgrade to 0.1.x after objects are stored in `v1` is not supported: back up your objects before upgrading. The manager rewrites the stored objects in `v1` shortly after the upgrade (leader only, 20 writes per second) and sets `status.storedVersions` of the three CRDs to `["v1"]`; `tagwarden_storage_migration_done{kind}` reports it. The ClusterRole gains `get` on those three CRDs and `get` and `patch` on their `status`, by name only.
* Naming review: no field, condition type or reason is renamed. Every value has one meaning, and renaming would break users for no gain.
* Condition types and reasons are exported from `api/v1/conditions.go` with unchanged values.
* `status.observedGeneration` on ClusterMirrorTarget and VulnerabilityException. Every condition already carried `observedGeneration`.
* `kubectl get tagwarden` lists all three kinds. ArtifactMirror shows Registry and Synced columns.
* Upper bounds (`maxLength`) on duration strings, Azure IDs, digests, vulnerability IDs, platforms and exact tags, so CEL cost estimates stay in budget. Valid values are unchanged.
* **May reject specs that were accepted before:** an ECR registry (target `registry` with `auth.awsWorkloadIdentity`, or a `sourceCredentials` entry with `awsWorkloadIdentity`) must be in `workloadIdentity.aws.region`. The sync Job already refused a mismatch at run time; now `kubectl apply` refuses it. Existing objects that violate it keep working until their `spec` changes.

## [0.1.1](https://github.com/r-gawronski/tagwarden/compare/v0.1.0...v0.1.1) (2026-11-30)

### Highlights

Same code as 0.1.1-rc.6, promoted after it ran without problems. SBOM generation for mirrored images: set `spec.sbom` on a ClusterMirrorTarget and every image mirror of it attaches a Trivy-generated CycloneDX or SPDX SBOM to each platform as an OCI 1.1 referrer. Opt-in prune (`spec.tags.prune`) deletes target tags a mirror copied and no longer selects. Harbor targets delete tags through the Harbor API. Go 1.26.11 and klauspost/compress v1.20.2 fix GO-2026-6859 and GO-2026-6865. This section lists every change since 0.1.0.

### API

#### Features

* SBOM policy on ClusterMirrorTarget (#69, step 2) ([#98](https://github.com/r-gawronski/tagwarden/pull/98)) ([17bd910](https://github.com/r-gawronski/tagwarden/commit/17bd910b1e57f23d9bbb3dd28907c7daeaea861c))
* configurable maxListedTags limit per ClusterMirrorTarget ([#87](https://github.com/r-gawronski/tagwarden/pull/87)) ([43dadee](https://github.com/r-gawronski/tagwarden/commit/43dadee806ec07d9d04bf9515ea395369aa1a1c5)), closes [#86](https://github.com/r-gawronski/tagwarden/issues/86)

### Controller

#### Features

* SBOM status, Events and metrics (#69, step 5) ([#127](https://github.com/r-gawronski/tagwarden/pull/127)) ([b55702d](https://github.com/r-gawronski/tagwarden/commit/b55702dea7866a188f2b0b31d3f8886a8b669ec3))
* per-mirror onTagMutation limited by the target ([#118](https://github.com/r-gawronski/tagwarden/pull/118)) ([3d1118d](https://github.com/r-gawronski/tagwarden/commit/3d1118d73435b0ff4fd716d00037ce3bee6038c1)), closes [#117](https://github.com/r-gawronski/tagwarden/issues/117)
* record VulnerabilityExceptionApplied Event ([#113](https://github.com/r-gawronski/tagwarden/pull/113)) ([c47bdee](https://github.com/r-gawronski/tagwarden/commit/c47bdee6512f137679c870b4725b5daee03a272e)), closes [#74](https://github.com/r-gawronski/tagwarden/issues/74)
* render the SBOM generator in sync Jobs (#69, step 4) ([#126](https://github.com/r-gawronski/tagwarden/pull/126)) ([8195242](https://github.com/r-gawronski/tagwarden/commit/8195242c09bf87fa48608bdec6da38443681d57d))

#### Bug fixes

* read the sync pod from the API server when the cache has no result ([#115](https://github.com/r-gawronski/tagwarden/pull/115)) ([69b31a2](https://github.com/r-gawronski/tagwarden/commit/69b31a27f82a4b567459fa3584c9038cc40799b9))

### Sync

#### Features

* generate and attach SBOMs in sync Jobs (#69, step 3) ([#125](https://github.com/r-gawronski/tagwarden/pull/125)) ([e820ea6](https://github.com/r-gawronski/tagwarden/commit/e820ea66c0700fa8f2a3955e718e90666efdcb49))

#### Bug fixes

* split auth checks out of Spec.validate ([#92](https://github.com/r-gawronski/tagwarden/pull/92)) ([6a458f2](https://github.com/r-gawronski/tagwarden/commit/6a458f24b020389679e4aaac0972dd5cb92b9bd7))

### SBOM

#### Features

* design and SBOM referrer package ([#69](https://github.com/r-gawronski/tagwarden/issues/69)) ([#85](https://github.com/r-gawronski/tagwarden/pull/85)) ([df374b0](https://github.com/r-gawronski/tagwarden/commit/df374b041588d90eb06c1d45fd4a5c548ed225df))

### Dependencies

#### Bug fixes

* bump Go to 1.26.11 (GO-2026-6859) ([#108](https://github.com/r-gawronski/tagwarden/pull/108)) ([4a6906c](https://github.com/r-gawronski/tagwarden/commit/4a6906c2476099a2324aae897d658d9feb2b5728))
* bump klauspost/compress to v1.20.2 (GO-2026-6865) ([#100](https://github.com/r-gawronski/tagwarden/pull/100)) ([6440ed5](https://github.com/r-gawronski/tagwarden/commit/6440ed5ba2f84064ad1bd0dd7561b945ed00e69f))

### Other

#### Features

* Harbor tag delete through the Harbor API ([#71](https://github.com/r-gawronski/tagwarden/issues/71)) ([#88](https://github.com/r-gawronski/tagwarden/pull/88)) ([d940f48](https://github.com/r-gawronski/tagwarden/commit/d940f48b8680784fcda9bd25af54cb676d7a9de1))
* prune tags a mirror no longer selects ([#95](https://github.com/r-gawronski/tagwarden/pull/95)) ([5ee5f0d](https://github.com/r-gawronski/tagwarden/commit/5ee5f0d8b88ae954110c594c51652a44483a4da1))

#### Bug fixes

* clearer sync summary in status ([#110](https://github.com/r-gawronski/tagwarden/pull/110)) ([7536839](https://github.com/r-gawronski/tagwarden/commit/7536839befeb094e4236916977a14471b03ab58a))
* raise message length caps and pass the target name to sync Jobs ([#109](https://github.com/r-gawronski/tagwarden/pull/109)) ([3356783](https://github.com/r-gawronski/tagwarden/commit/335678389e6669d9b67d99f7f0f4ca801b8f0fb9))
* requeue status update conflicts instead of logging Reconciler error ([#103](https://github.com/r-gawronski/tagwarden/pull/103)) ([bbf4d4f](https://github.com/r-gawronski/tagwarden/commit/bbf4d4f4a2f695c5a2629c37d6efc298edd17676)), closes [#102.](https://github.com/r-gawronski/tagwarden/issues/102.)
* use helm --wait=legacy to avoid kstatus watcher panic ([#112](https://github.com/r-gawronski/tagwarden/pull/112)) ([f7b85a9](https://github.com/r-gawronski/tagwarden/commit/f7b85a983d5b288dea85015d1edcb7fea0a538af)), closes [#83](https://github.com/r-gawronski/tagwarden/issues/83)

## [0.1.1-rc.6](https://github.com/r-gawronski/tagwarden/compare/v0.1.1-rc.5...v0.1.1-rc.6) (2026-11-20)

Highlights: SBOM generation for mirrored images. Set `spec.sbom` on a ClusterMirrorTarget and every image mirror of it attaches a Trivy-generated CycloneDX or SPDX SBOM to each platform as an OCI 1.1 referrer. Upstream referrers that carry `dev.tagwarden.*` annotations are no longer copied.

### API

#### Features

* SBOM policy on ClusterMirrorTarget (#69, step 2) ([#98](https://github.com/r-gawronski/tagwarden/pull/98)) ([17bd910](https://github.com/r-gawronski/tagwarden/commit/17bd910b1e57f23d9bbb3dd28907c7daeaea861c))

### Controller

#### Features

* SBOM status, Events and metrics (#69, step 5) ([#127](https://github.com/r-gawronski/tagwarden/pull/127)) ([b55702d](https://github.com/r-gawronski/tagwarden/commit/b55702dea7866a188f2b0b31d3f8886a8b669ec3))
* render the SBOM generator in sync Jobs (#69, step 4) ([#126](https://github.com/r-gawronski/tagwarden/pull/126)) ([8195242](https://github.com/r-gawronski/tagwarden/commit/8195242c09bf87fa48608bdec6da38443681d57d))

### Sync

#### Features

* generate and attach SBOMs in sync Jobs (#69, step 3) ([#125](https://github.com/r-gawronski/tagwarden/pull/125)) ([e820ea6](https://github.com/r-gawronski/tagwarden/commit/e820ea66c0700fa8f2a3955e718e90666efdcb49))

## [0.1.1-rc.5](https://github.com/r-gawronski/tagwarden/compare/v0.1.1-rc.4...v0.1.1-rc.5) (2026-11-13)

### Controller

#### Features

* per-mirror onTagMutation limited by the target ([#118](https://github.com/r-gawronski/tagwarden/pull/118)) ([3d1118d](https://github.com/r-gawronski/tagwarden/commit/3d1118d73435b0ff4fd716d00037ce3bee6038c1)), closes [#117](https://github.com/r-gawronski/tagwarden/issues/117)


## [0.1.1-rc.4](https://github.com/r-gawronski/tagwarden/compare/v0.1.1-rc.3...v0.1.1-rc.4) (2026-11-13)

### Controller

#### Features

* record VulnerabilityExceptionApplied Event ([#113](https://github.com/r-gawronski/tagwarden/pull/113)) ([c47bdee](https://github.com/r-gawronski/tagwarden/commit/c47bdee6512f137679c870b4725b5daee03a272e)), closes [#74](https://github.com/r-gawronski/tagwarden/issues/74)

#### Bug fixes

* read the sync pod from the API server when the cache has no result ([#115](https://github.com/r-gawronski/tagwarden/pull/115)) ([69b31a2](https://github.com/r-gawronski/tagwarden/commit/69b31a27f82a4b567459fa3584c9038cc40799b9))

### Other

#### Bug fixes

* use helm --wait=legacy to avoid kstatus watcher panic ([#112](https://github.com/r-gawronski/tagwarden/pull/112)) ([f7b85a9](https://github.com/r-gawronski/tagwarden/commit/f7b85a983d5b288dea85015d1edcb7fea0a538af)), closes [#83](https://github.com/r-gawronski/tagwarden/issues/83)


## [0.1.1-rc.3](https://github.com/r-gawronski/tagwarden/compare/v0.1.1-rc.2...v0.1.1-rc.3) (2026-11-12)

### Dependencies

#### Bug fixes

* bump Go to 1.26.11 (GO-2026-6859) ([#108](https://github.com/r-gawronski/tagwarden/pull/108)) ([4a6906c](https://github.com/r-gawronski/tagwarden/commit/4a6906c2476099a2324aae897d658d9feb2b5728))
* bump klauspost/compress to v1.20.2 (GO-2026-6865) ([#100](https://github.com/r-gawronski/tagwarden/pull/100)) ([6440ed5](https://github.com/r-gawronski/tagwarden/commit/6440ed5ba2f84064ad1bd0dd7561b945ed00e69f))

### Other

#### Bug fixes

* clearer sync summary in status ([#110](https://github.com/r-gawronski/tagwarden/pull/110)) ([7536839](https://github.com/r-gawronski/tagwarden/commit/7536839befeb094e4236916977a14471b03ab58a))
* raise message length caps and pass the target name to sync Jobs ([#109](https://github.com/r-gawronski/tagwarden/pull/109)) ([3356783](https://github.com/r-gawronski/tagwarden/commit/335678389e6669d9b67d99f7f0f4ca801b8f0fb9))
* requeue status update conflicts instead of logging Reconciler error ([#103](https://github.com/r-gawronski/tagwarden/pull/103)) ([bbf4d4f](https://github.com/r-gawronski/tagwarden/commit/bbf4d4f4a2f695c5a2629c37d6efc298edd17676)), closes [#102](https://github.com/r-gawronski/tagwarden/issues/102)

## [0.1.1-rc.2](https://github.com/r-gawronski/tagwarden/compare/v0.1.1-rc.1...v0.1.1-rc.2) (2026-11-05)

### Highlights

Opt-in prune: with `spec.tags.prune: true` a mirror deletes target tags it copied and no longer selects. Only tags in `status.owned` are pruned, never a digest; tags pushed before the upgrade are not adopted.

### Other

#### Features

* prune tags a mirror no longer selects ([#95](https://github.com/r-gawronski/tagwarden/pull/95)) ([5ee5f0d](https://github.com/r-gawronski/tagwarden/commit/5ee5f0d8b88ae954110c594c51652a44483a4da1))

## [0.1.1-rc.1](https://github.com/r-gawronski/tagwarden/compare/v0.1.0...v0.1.1-rc.1) (2026-11-05)

### Highlights

Harbor targets delete tags through the Harbor API. A ClusterMirrorTarget can set its own `maxListedTags` limit. Adds the SBOM design and the SBOM referrer package.

### API

#### Features

* configurable maxListedTags limit per ClusterMirrorTarget ([#87](https://github.com/r-gawronski/tagwarden/pull/87)) ([43dadee](https://github.com/r-gawronski/tagwarden/commit/43dadee806ec07d9d04bf9515ea395369aa1a1c5)), closes [#86](https://github.com/r-gawronski/tagwarden/issues/86)

### Sync

#### Bug fixes

* split auth checks out of Spec.validate ([#92](https://github.com/r-gawronski/tagwarden/pull/92)) ([6a458f2](https://github.com/r-gawronski/tagwarden/commit/6a458f24b020389679e4aaac0972dd5cb92b9bd7))

### SBOM

#### Features

* design and SBOM referrer package ([#69](https://github.com/r-gawronski/tagwarden/issues/69)) ([#85](https://github.com/r-gawronski/tagwarden/pull/85)) ([df374b0](https://github.com/r-gawronski/tagwarden/commit/df374b041588d90eb06c1d45fd4a5c548ed225df))

### Other

#### Features

* Harbor tag delete through the Harbor API ([#71](https://github.com/r-gawronski/tagwarden/issues/71)) ([#88](https://github.com/r-gawronski/tagwarden/pull/88)) ([d940f48](https://github.com/r-gawronski/tagwarden/commit/d940f48b8680784fcda9bd25af54cb676d7a9de1))

## [0.1.0] (2026-11-05)

### Highlights

First stable release. Same code as 0.1.0-rc.2, promoted after it ran without problems. Mirrors container images and Helm OCI charts with tag selection by regex, semver range and keep-latest, through an HTTP proxy and custom CA bundles. Tenants are isolated with ClusterMirrorTarget projects and policy limits. A Trivy vulnerability gate with VulnerabilityException objects re-scans mirrored tags. A sync that selects no tags is a warning (`NoTagsSelected`). Images and charts are signed with cosign and carry an SBOM. This section lists every change in the release.

### Breaking changes

* **api:** `spec.platforms` of ArtifactMirror is renamed to `spec.requiredPlatforms`. Rename the field in existing ArtifactMirror objects before upgrading.

### API

#### Features

* add AWS IRSA and Amazon ECR registry auth to ClusterMirrorTarget ([5b98a7e](https://github.com/r-gawronski/tagwarden/commit/5b98a7ece0fcca8353f52c6e2cc5ab2c2e2d61b3))
* add ClusterMirrorTarget spec.limits ([7a8ae99](https://github.com/r-gawronski/tagwarden/commit/7a8ae993bf865e43e6c2bca5a9ccc3b43f1ef7fb))
* add GCP workload identity federation and Artifact Registry auth to ClusterMirrorTarget ([7504244](https://github.com/r-gawronski/tagwarden/commit/7504244af74bbd8386dc2b0b68e0523e16235cde))
* add allowRepositoryOverride to target projects ([169f38d](https://github.com/r-gawronski/tagwarden/commit/169f38d3628ec5acdec592cc3b7a7ff4f097f713))
* add autoMirror to ClusterMirrorTarget ([dc38ca0](https://github.com/r-gawronski/tagwarden/commit/dc38ca067cc6a1e3e37ce386f74d696f5f4deb97))
* add sourceCredentials and sourceCABundles to ClusterMirrorTarget ([cbc3219](https://github.com/r-gawronski/tagwarden/commit/cbc32198d7acbe7e8a0a8b92221cef128d29a6a2))
* add sync-now annotation and sync request status ([62621d9](https://github.com/r-gawronski/tagwarden/commit/62621d9b733a1da0fc31ee5be28d96b2aaaac097))
* add v1alpha1 types with CEL validation ([d3e0d81](https://github.com/r-gawronski/tagwarden/commit/d3e0d8108db120f142416e0fa1c90884853ce544))
* add workload identity and Azure registry auth to ClusterMirrorTarget ([dc07116](https://github.com/r-gawronski/tagwarden/commit/dc07116a3114188476bc0c2fb8394daa852b6fd4))
* per-project namespace access, stricter hosts, paths and schedules ([dd88597](https://github.com/r-gawronski/tagwarden/commit/dd88597b48e5208302c4b9c7bc1a75bb6231bcdf))
* rename platforms to requiredPlatforms ([bc59f43](https://github.com/r-gawronski/tagwarden/commit/bc59f43d3539401b8e933cf2e92ccbb068ec0ce1))

### Controller

#### Features

* cap mirrors per namespace, keepLatest and explicit tags ([c6ff61d](https://github.com/r-gawronski/tagwarden/commit/c6ff61d73d938373e40520fe2d539f99e7b0442d))
* label sync pods with target and egress mode ([6c8cb6e](https://github.com/r-gawronski/tagwarden/commit/6c8cb6e277b72a28ca611ee1b75493ad502fa480))
* mirror images of annotated pods ([70fe897](https://github.com/r-gawronski/tagwarden/commit/70fe8977a4d9b45c3ef91c269eeffcf3c0b3d46b))
* mount only the source Secrets of a mirror's registry ([4ed52a6](https://github.com/r-gawronski/tagwarden/commit/4ed52a6d9f5b0d64c6451d6977a86ea78f9878ff))
* parse pod image refs for auto-mirror ([5d82ae2](https://github.com/r-gawronski/tagwarden/commit/5d82ae23d73c14f8b1569039fe46bac12f90447c))
* probe the Trivy server for scanner readiness ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#55](https://github.com/r-gawronski/tagwarden/pull/55)) ([a1a5413](https://github.com/r-gawronski/tagwarden/commit/a1a5413281bead15a24db0299112dde478136469))
* readable names for generated CronJobs and ConfigMaps ([#40](https://github.com/r-gawronski/tagwarden/pull/40)) ([1e87439](https://github.com/r-gawronski/tagwarden/commit/1e8743900f222f6c09c200d8385614ce44c43006))
* record gate results in status and relay them to pods ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#59](https://github.com/r-gawronski/tagwarden/pull/59)) ([257b7a0](https://github.com/r-gawronski/tagwarden/commit/257b7a0b54ee59e6db3f1e0dd8ace06f2782b024))
* refuse schedules below minSyncInterval ([11353dd](https://github.com/r-gawronski/tagwarden/commit/11353dde8b273147a991625468d896b6a012f6ba))
* render each ArtifactMirror into a hardened CronJob ([9656610](https://github.com/r-gawronski/tagwarden/commit/9656610d7a16eb2a810053261e34aff9e2f95a2f))
* render the Trivy sidecar for gated sync Jobs ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#57](https://github.com/r-gawronski/tagwarden/pull/57)) ([a822946](https://github.com/r-gawronski/tagwarden/commit/a8229468930438d5932aba118b836cfd99dc476b))
* report ClusterMirrorTarget Secret readiness ([ce5226c](https://github.com/r-gawronski/tagwarden/commit/ce5226ce9fb0acec2eef4b44256c1166bbab31bf))
* report sync results from finished Jobs ([a2662af](https://github.com/r-gawronski/tagwarden/commit/a2662af8d996b54e448a6a30fd3fbe9e667abd8f))
* run AWS-auth sync pods with a projected STS-audience token ([039144a](https://github.com/r-gawronski/tagwarden/commit/039144ade0b96b51a04bc3f0a1ea37ac80857bb6))
* run Azure-auth sync pods with a projected workload identity token ([aaefe8f](https://github.com/r-gawronski/tagwarden/commit/aaefe8f39e1e9a1a78edf349d9a94826df20e0d7))
* run GCP-auth sync pods with a projected provider-audience token ([96a9337](https://github.com/r-gawronski/tagwarden/commit/96a933790e021b28e22451a66cb9d6891519b742))
* show sync CronJobs under the mirror's Argo CD app ([ee4e944](https://github.com/r-gawronski/tagwarden/commit/ee4e94411360ea92673bf334b9dacff568dc5e53))
* start a sync Job for each new sync-now request ([a1db0a0](https://github.com/r-gawronski/tagwarden/commit/a1db0a04b90192b8d3185879984de710701be324))
* validate source credential and CA Secrets of a target ([81bf41c](https://github.com/r-gawronski/tagwarden/commit/81bf41c53ba24791f0d86cf4b51d006cd14c77e9))

#### Bug fixes

* check schedule gaps over five years ([4a3d3f5](https://github.com/r-gawronski/tagwarden/commit/4a3d3f5b2d511ec5867d9b659e88518c65fa5c39))
* compare host, DNS and scheduling fields of sync pods ([c3e56da](https://github.com/r-gawronski/tagwarden/commit/c3e56dad7111e83bdd7ac76e882c285449af7de6))
* guard foreign objects and re-check shared target paths ([0f5e14f](https://github.com/r-gawronski/tagwarden/commit/0f5e14f9ef75665734afd4a9f525f84118422278))
* harden auto-mirror against bad images, drift and name clashes ([b28a5af](https://github.com/r-gawronski/tagwarden/commit/b28a5aff4f00645d91c239d151058743677f486a))
* keep the LimitExceeded message stable for mirror counts ([ebd850b](https://github.com/r-gawronski/tagwarden/commit/ebd850bbc34dfcbaf77f50b77baadff488fa2dcf))
* make the CronJob the controller of manual sync Jobs ([33686ed](https://github.com/r-gawronski/tagwarden/commit/33686ed2920e8d2360c571e934a449651d21a522))
* read Jobs past the cache when handling sync requests ([6dc88bc](https://github.com/r-gawronski/tagwarden/commit/6dc88bcaa7c872efc50143b59cc4ebfa51002fca))
* refuse a sync-now value whose Job already finished ([78f8f2b](https://github.com/r-gawronski/tagwarden/commit/78f8f2b91abd06dbc19b4a68a86b67bafabcae2e))
* refuse target repository overrides in shared projects ([59c0224](https://github.com/r-gawronski/tagwarden/commit/59c0224a725b9659f5881c764b6cb56172ecaceb))
* refuse targets whose allowedSources share a path segment ([25c2c6a](https://github.com/r-gawronski/tagwarden/commit/25c2c6a0663600c950a80e2f179cdcee6b674744))
* restore hand-edited security fields of sync CronJobs ([48cdfac](https://github.com/r-gawronski/tagwarden/commit/48cdfac4fe454c9ebc3b9a67e1cfc863aee35d20))
* restore only tagwarden.dev pod labels ([79274a0](https://github.com/r-gawronski/tagwarden/commit/79274a0cef93c71250febe55eba751650ba56324))
* set SYNC_IMAGE from the final manager image in config/default ([f1eb014](https://github.com/r-gawronski/tagwarden/commit/f1eb0146fd990e3eb952a310e58013f859e991d3))

#### Performance

* cache schedule gap checks ([#33](https://github.com/r-gawronski/tagwarden/pull/33)) ([b574050](https://github.com/r-gawronski/tagwarden/commit/b57405067262c1092bf717bffb970b6918859175))
* re-check namespace mirror counts only when they can change ([29e5552](https://github.com/r-gawronski/tagwarden/commit/29e5552a3490dd2d0d58db5073131c380918d1dd))

### Sync

#### Features

* add spec contract between controller and sync job ([7f7670e](https://github.com/r-gawronski/tagwarden/commit/7f7670ec7aeb8174b7dcbcfea94e7b001ff96257))
* authenticate to Amazon ECR with IRSA ([d673f25](https://github.com/r-gawronski/tagwarden/commit/d673f25a8bbd8aef2563a0eb5236da52b93756fb))
* authenticate to Azure Container Registry with workload identity ([7a8ac22](https://github.com/r-gawronski/tagwarden/commit/7a8ac22180a3e132bcd5d31b8da17df5a409e881))
* authenticate to Google Artifact Registry with workload identity federation ([514bf8b](https://github.com/r-gawronski/tagwarden/commit/514bf8b674062c71cb288b089e6c3e07c51c34fe))
* copy selected tags by digest with referrers and mutation policy ([e8940f6](https://github.com/r-gawronski/tagwarden/commit/e8940f6d1eb9ce297c77c1ea6c2279bedaf95ae4))
* pull with source credentials and trust a per-source CA ([7486d60](https://github.com/r-gawronski/tagwarden/commit/7486d60f8613d0ba35e3ac3781575212566a7cfe))
* record per-artifact audit details ([5761eb0](https://github.com/r-gawronski/tagwarden/commit/5761eb0100564eb62a15daf4d8957457a65484bd))
* refuse artifacts larger than maxArtifactSize ([34ef2bd](https://github.com/r-gawronski/tagwarden/commit/34ef2bda9fce3bacb916900624fa2e6c1a83d967))
* report the selected tags in order ([c30e2a4](https://github.com/r-gawronski/tagwarden/commit/c30e2a463e137b4c56a782e0f55b8a0bf3c5ecfb))
* scan gated tags through the Trivy sidecar before copying ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#56](https://github.com/r-gawronski/tagwarden/pull/56)) ([5c35140](https://github.com/r-gawronski/tagwarden/commit/5c351409fc2436133c676870c01eace23f37c91a))
* sync referrers of up-to-date tags ([baa3fec](https://github.com/r-gawronski/tagwarden/commit/baa3fec11a7a09ea7e2c62c84e0d2502e18e4ad7))

#### Bug fixes

* cap referrers of an artifact at maxArtifactSize ([3a264b2](https://github.com/r-gawronski/tagwarden/commit/3a264b26144fe2841bd458e1a9249a0ae9ca91dd))
* check target before fetching referrers of up-to-date tags ([ed5dcfa](https://github.com/r-gawronski/tagwarden/commit/ed5dcfa4812d7faac0d8dd3bb7aa7afaeeaf3bc4))
* drop the default port from the ACR token exchange host ([31bd745](https://github.com/r-gawronski/tagwarden/commit/31bd7453fe183f54700cfd97f1f68f2168fbdf31))
* fall back to GET when HEAD gives no digest ([938a642](https://github.com/r-gawronski/tagwarden/commit/938a6424800da210878602928a344a053131fe10))
* fold only ASCII letters when matching ACR hosts ([d6e2b07](https://github.com/r-gawronski/tagwarden/commit/d6e2b0752c56c99fe67029c69dc571d60c7bb404))
* keep Google access tokens on the registry host and narrow the impersonated scope ([deba708](https://github.com/r-gawronski/tagwarden/commit/deba7081edbf2795b415dbd520e26247be00dcb3))
* never turn a registry error on HEAD into a GET ([e98bd60](https://github.com/r-gawronski/tagwarden/commit/e98bd6053643951860d8bb00aaca6feb4ca28673))
* report an overwritten tag as mutated only after the copy ([a810b48](https://github.com/r-gawronski/tagwarden/commit/a810b48761639b157f391cd80d21786b953ba166))
* report the target digest of an ignored mutated tag ([a1d73fd](https://github.com/r-gawronski/tagwarden/commit/a1d73fd03d18ae8a2c44b69a1099113c1e70a34c))
* request one-hour STS sessions for ECR tokens and expand IRSA docs ([8c2eefe](https://github.com/r-gawronski/tagwarden/commit/8c2eefe2da8ec421927ea6f13e46b70f397991ae))
* resolve explicit-only tags without listing the source ([#62](https://github.com/r-gawronski/tagwarden/pull/62)) ([8358243](https://github.com/r-gawronski/tagwarden/commit/83582439144cd1a9932a4682a1b6597e67c9d163))
* rune-safe messages, fixed page cap and review comments ([c02d665](https://github.com/r-gawronski/tagwarden/commit/c02d6658f3867cf756cd8c56e3ce86d74a0f70a4))
* treat arm64 and arm64/v8 as the same platform ([929c6ef](https://github.com/r-gawronski/tagwarden/commit/929c6ef6665c10d73569dc215d84e88c48ee22b3))

### Tags

#### Features

* add tag selection with regex, semver range and keep latest ([34a17e5](https://github.com/r-gawronski/tagwarden/commit/34a17e50e3f349f44a67aaf378b803c5fe670a08))

#### Bug fixes

* reject leading zeros and clarify prerelease opt-in ([0e556c7](https://github.com/r-gawronski/tagwarden/commit/0e556c779bf4fc8338fe945d83afa275c4a07e72))
* strict semver tags, prerelease opt-in, explicit tags and program size cap ([4e9ba71](https://github.com/r-gawronski/tagwarden/commit/4e9ba71450a3a93aae8e4a74bea76e743194ad49))

### Registry

#### Features

* add host and dial checks to the transport ([7290bc9](https://github.com/r-gawronski/tagwarden/commit/7290bc9ba08adc4f666cdb28ccf96e8125b1762f))
* add transport with proxy, custom CA and mTLS ([a0a741a](https://github.com/r-gawronski/tagwarden/commit/a0a741a719ff4fd055eacd95199b50261e51b383))

#### Bug fixes

* retry connection errors while network policy settles ([039512c](https://github.com/r-gawronski/tagwarden/commit/039512c1a3e9f665f0fb92f7bb87f0f647898851))
* retry only during a shared startup window ([22ed7b2](https://github.com/r-gawronski/tagwarden/commit/22ed7b24406a22165e5d02065cb397cd429b4646))

### Vulnerability gate

#### Features

* report parser and verdicts for the vulnerability gate ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#53](https://github.com/r-gawronski/tagwarden/pull/53)) ([5d0a6bf](https://github.com/r-gawronski/tagwarden/commit/5d0a6bfa6e8bdc39cb82e05541018de3c77c5441))

#### Bug fixes

* fail fast and loud when the scanner sidecar does not start ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#63](https://github.com/r-gawronski/tagwarden/pull/63)) ([9a0049d](https://github.com/r-gawronski/tagwarden/commit/9a0049dd0b7e61dcab250a1bab5ff370b1641316))

### CLI

#### Features

* add sync subcommand with termination-log result and audit log ([331a04e](https://github.com/r-gawronski/tagwarden/commit/331a04e405ba9f1ec388307d930c19da92f01916))
* check every source request, redirect and connection ([8406b18](https://github.com/r-gawronski/tagwarden/commit/8406b1832032e1f57a9ea50a7caade559bab245a))
* check the source registry before any network call ([5703e1c](https://github.com/r-gawronski/tagwarden/commit/5703e1c5ed1fa2a28ce12e684ca1e9760b041226))

#### Bug fixes

* deterministic auth choice and clearer audit lines ([d9e776c](https://github.com/r-gawronski/tagwarden/commit/d9e776c2e1ba869d0eba25b7f206758e3a5abe9b))
* exit 3 on config errors and 1 on panics and transient errors ([9f0b3d9](https://github.com/r-gawronski/tagwarden/commit/9f0b3d909a616c82767c6a6050e89bc532dfeaee))
* ignore env proxy, cache lookups and document crash exit code ([0fc80a1](https://github.com/r-gawronski/tagwarden/commit/0fc80a1590129b5b8e2fc9b19a417f714dc9f0ba))
* keep the first errors when truncating the termination message ([54ad94b](https://github.com/r-gawronski/tagwarden/commit/54ad94b4ccdab68bf7dac52efab1d849a7265a13))
* retry temporary DNS errors while network policy settles ([66e556e](https://github.com/r-gawronski/tagwarden/commit/66e556e576920c27acd4b2a6f3c1fa471be657b1))

### Chart

#### Features

* add argocd.tracking and argocd.instanceLabel values ([3dc4266](https://github.com/r-gawronski/tagwarden/commit/3dc42661393c57c28f06a878f3cc10ea74af8171))
* add schema, image digests, sync image, denied CIDRs and mirrors ([5008a9b](https://github.com/r-gawronski/tagwarden/commit/5008a9bc3d28044f88f5b4f6d08a93f1c4709c45))
* add the in-chart Trivy server for the vulnerability gate ([#52](https://github.com/r-gawronski/tagwarden/pull/52)) ([de56736](https://github.com/r-gawronski/tagwarden/commit/de5673686365f85bc1b11cd408c797cffb077175))
* allow manager pod annotations and labels ([074ec04](https://github.com/r-gawronski/tagwarden/commit/074ec0497c64b4eafe40e7bf2b3bf57a07451a9c))

#### Bug fixes

* default the sync image tag to the manager image tag ([2abbc40](https://github.com/r-gawronski/tagwarden/commit/2abbc407b9efe8225027031d8cdf19d06f53f26a))
* keep chart-managed targets and mirrors on uninstall ([fdd307d](https://github.com/r-gawronski/tagwarden/commit/fdd307d4338ba95ea95b95c37b80182ae177f7f5))
* require the sync image and denied CIDR flags in manager.args ([6ee2b07](https://github.com/r-gawronski/tagwarden/commit/6ee2b0798c57afa93f2570eaaeb96aa2989a6113))

### Dependencies

#### Bug fixes

* bump google.golang.org/grpc to v1.83.2 (CVE-2026-84445) ([d5be2ea](https://github.com/r-gawronski/tagwarden/commit/d5be2ea7eca3fc6d38cad0a45aeb1ef36dbfd0c3))

### Other

#### Features

* re-scan mirrored tags of gated mirrors and untag vulnerable ones ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#65](https://github.com/r-gawronski/tagwarden/pull/65)) ([0ed4e61](https://github.com/r-gawronski/tagwarden/commit/0ed4e61442da08326177e2050b029220cc730966))
* vulnerability gate API and VulnerabilityException ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#54](https://github.com/r-gawronski/tagwarden/pull/54)) ([ccb5c3f](https://github.com/r-gawronski/tagwarden/commit/ccb5c3f25f2312c18b755c00e783092bfb722e31))
* wire the controllers with operator namespace, sync image and RBAC ([561c8dd](https://github.com/r-gawronski/tagwarden/commit/561c8dd5a82fde6400ef56e036d76844218b15d0))

#### Bug fixes

* report an empty tag selection loudly ([#81](https://github.com/r-gawronski/tagwarden/pull/81)) ([754c8f3](https://github.com/r-gawronski/tagwarden/commit/754c8f3757901c2aa0ea82187f4875d6badd4532)), closes [#80](https://github.com/r-gawronski/tagwarden/issues/80)
* limit Azure workload identity to ACR hosts, known authorities and the ACR scope ([0923260](https://github.com/r-gawronski/tagwarden/commit/09232609c63dca3d7aac4d296cebe0ff06ec3a98))

## [0.1.0-rc.2](https://github.com/r-gawronski/tagwarden/compare/v0.1.0-rc.1...v0.1.0-rc.2) (2026-11-04)

### Highlights

A sync that selects no tags is now a warning (`NoTagsSelected`) instead of a silent success. Release notes come from this changelog.

### Other

#### Bug fixes

* report an empty tag selection loudly ([#81](https://github.com/r-gawronski/tagwarden/pull/81)) ([754c8f3](https://github.com/r-gawronski/tagwarden/commit/754c8f3757901c2aa0ea82187f4875d6badd4532)), closes [#80](https://github.com/r-gawronski/tagwarden/issues/80)

## [0.1.0-rc.1] (2026-11-04)

### Highlights

First release candidate. Mirrors container images and Helm OCI charts with tag selection by regex, semver range and keep-latest. Reaches registries through an HTTP proxy and custom CA bundles. Isolates tenants with ClusterMirrorTarget projects and policy limits. Pulls with source credentials and authenticates to Azure Container Registry, Amazon ECR and Google Artifact Registry with workload identity. Mirrors images of annotated pods automatically. A vulnerability gate scans with Trivy, accepts VulnerabilityException objects, and re-scans mirrored tags to untag vulnerable ones. Images and charts are signed with cosign and carry an SBOM.

### Breaking changes

* **api:** `spec.platforms` of ArtifactMirror is renamed to `spec.requiredPlatforms`. Rename the field in existing ArtifactMirror objects before upgrading.

### API

#### Features

* add AWS IRSA and Amazon ECR registry auth to ClusterMirrorTarget ([5b98a7e](https://github.com/r-gawronski/tagwarden/commit/5b98a7ece0fcca8353f52c6e2cc5ab2c2e2d61b3))
* add ClusterMirrorTarget spec.limits ([7a8ae99](https://github.com/r-gawronski/tagwarden/commit/7a8ae993bf865e43e6c2bca5a9ccc3b43f1ef7fb))
* add GCP workload identity federation and Artifact Registry auth to ClusterMirrorTarget ([7504244](https://github.com/r-gawronski/tagwarden/commit/7504244af74bbd8386dc2b0b68e0523e16235cde))
* add allowRepositoryOverride to target projects ([169f38d](https://github.com/r-gawronski/tagwarden/commit/169f38d3628ec5acdec592cc3b7a7ff4f097f713))
* add autoMirror to ClusterMirrorTarget ([dc38ca0](https://github.com/r-gawronski/tagwarden/commit/dc38ca067cc6a1e3e37ce386f74d696f5f4deb97))
* add sourceCredentials and sourceCABundles to ClusterMirrorTarget ([cbc3219](https://github.com/r-gawronski/tagwarden/commit/cbc32198d7acbe7e8a0a8b92221cef128d29a6a2))
* add sync-now annotation and sync request status ([62621d9](https://github.com/r-gawronski/tagwarden/commit/62621d9b733a1da0fc31ee5be28d96b2aaaac097))
* add v1alpha1 types with CEL validation ([d3e0d81](https://github.com/r-gawronski/tagwarden/commit/d3e0d8108db120f142416e0fa1c90884853ce544))
* add workload identity and Azure registry auth to ClusterMirrorTarget ([dc07116](https://github.com/r-gawronski/tagwarden/commit/dc07116a3114188476bc0c2fb8394daa852b6fd4))
* per-project namespace access, stricter hosts, paths and schedules ([dd88597](https://github.com/r-gawronski/tagwarden/commit/dd88597b48e5208302c4b9c7bc1a75bb6231bcdf))
* rename platforms to requiredPlatforms ([bc59f43](https://github.com/r-gawronski/tagwarden/commit/bc59f43d3539401b8e933cf2e92ccbb068ec0ce1))

### Controller

#### Features

* cap mirrors per namespace, keepLatest and explicit tags ([c6ff61d](https://github.com/r-gawronski/tagwarden/commit/c6ff61d73d938373e40520fe2d539f99e7b0442d))
* label sync pods with target and egress mode ([6c8cb6e](https://github.com/r-gawronski/tagwarden/commit/6c8cb6e277b72a28ca611ee1b75493ad502fa480))
* mirror images of annotated pods ([70fe897](https://github.com/r-gawronski/tagwarden/commit/70fe8977a4d9b45c3ef91c269eeffcf3c0b3d46b))
* mount only the source Secrets of a mirror's registry ([4ed52a6](https://github.com/r-gawronski/tagwarden/commit/4ed52a6d9f5b0d64c6451d6977a86ea78f9878ff))
* parse pod image refs for auto-mirror ([5d82ae2](https://github.com/r-gawronski/tagwarden/commit/5d82ae23d73c14f8b1569039fe46bac12f90447c))
* probe the Trivy server for scanner readiness ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#55](https://github.com/r-gawronski/tagwarden/pull/55)) ([a1a5413](https://github.com/r-gawronski/tagwarden/commit/a1a5413281bead15a24db0299112dde478136469))
* readable names for generated CronJobs and ConfigMaps ([#40](https://github.com/r-gawronski/tagwarden/pull/40)) ([1e87439](https://github.com/r-gawronski/tagwarden/commit/1e8743900f222f6c09c200d8385614ce44c43006))
* record gate results in status and relay them to pods ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#59](https://github.com/r-gawronski/tagwarden/pull/59)) ([257b7a0](https://github.com/r-gawronski/tagwarden/commit/257b7a0b54ee59e6db3f1e0dd8ace06f2782b024))
* refuse schedules below minSyncInterval ([11353dd](https://github.com/r-gawronski/tagwarden/commit/11353dde8b273147a991625468d896b6a012f6ba))
* render each ArtifactMirror into a hardened CronJob ([9656610](https://github.com/r-gawronski/tagwarden/commit/9656610d7a16eb2a810053261e34aff9e2f95a2f))
* render the Trivy sidecar for gated sync Jobs ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#57](https://github.com/r-gawronski/tagwarden/pull/57)) ([a822946](https://github.com/r-gawronski/tagwarden/commit/a8229468930438d5932aba118b836cfd99dc476b))
* report ClusterMirrorTarget Secret readiness ([ce5226c](https://github.com/r-gawronski/tagwarden/commit/ce5226ce9fb0acec2eef4b44256c1166bbab31bf))
* report sync results from finished Jobs ([a2662af](https://github.com/r-gawronski/tagwarden/commit/a2662af8d996b54e448a6a30fd3fbe9e667abd8f))
* run AWS-auth sync pods with a projected STS-audience token ([039144a](https://github.com/r-gawronski/tagwarden/commit/039144ade0b96b51a04bc3f0a1ea37ac80857bb6))
* run Azure-auth sync pods with a projected workload identity token ([aaefe8f](https://github.com/r-gawronski/tagwarden/commit/aaefe8f39e1e9a1a78edf349d9a94826df20e0d7))
* run GCP-auth sync pods with a projected provider-audience token ([96a9337](https://github.com/r-gawronski/tagwarden/commit/96a933790e021b28e22451a66cb9d6891519b742))
* show sync CronJobs under the mirror's Argo CD app ([ee4e944](https://github.com/r-gawronski/tagwarden/commit/ee4e94411360ea92673bf334b9dacff568dc5e53))
* start a sync Job for each new sync-now request ([a1db0a0](https://github.com/r-gawronski/tagwarden/commit/a1db0a04b90192b8d3185879984de710701be324))
* validate source credential and CA Secrets of a target ([81bf41c](https://github.com/r-gawronski/tagwarden/commit/81bf41c53ba24791f0d86cf4b51d006cd14c77e9))

#### Bug fixes

* check schedule gaps over five years ([4a3d3f5](https://github.com/r-gawronski/tagwarden/commit/4a3d3f5b2d511ec5867d9b659e88518c65fa5c39))
* compare host, DNS and scheduling fields of sync pods ([c3e56da](https://github.com/r-gawronski/tagwarden/commit/c3e56dad7111e83bdd7ac76e882c285449af7de6))
* guard foreign objects and re-check shared target paths ([0f5e14f](https://github.com/r-gawronski/tagwarden/commit/0f5e14f9ef75665734afd4a9f525f84118422278))
* harden auto-mirror against bad images, drift and name clashes ([b28a5af](https://github.com/r-gawronski/tagwarden/commit/b28a5aff4f00645d91c239d151058743677f486a))
* keep the LimitExceeded message stable for mirror counts ([ebd850b](https://github.com/r-gawronski/tagwarden/commit/ebd850bbc34dfcbaf77f50b77baadff488fa2dcf))
* make the CronJob the controller of manual sync Jobs ([33686ed](https://github.com/r-gawronski/tagwarden/commit/33686ed2920e8d2360c571e934a449651d21a522))
* read Jobs past the cache when handling sync requests ([6dc88bc](https://github.com/r-gawronski/tagwarden/commit/6dc88bcaa7c872efc50143b59cc4ebfa51002fca))
* refuse a sync-now value whose Job already finished ([78f8f2b](https://github.com/r-gawronski/tagwarden/commit/78f8f2b91abd06dbc19b4a68a86b67bafabcae2e))
* refuse target repository overrides in shared projects ([59c0224](https://github.com/r-gawronski/tagwarden/commit/59c0224a725b9659f5881c764b6cb56172ecaceb))
* refuse targets whose allowedSources share a path segment ([25c2c6a](https://github.com/r-gawronski/tagwarden/commit/25c2c6a0663600c950a80e2f179cdcee6b674744))
* restore hand-edited security fields of sync CronJobs ([48cdfac](https://github.com/r-gawronski/tagwarden/commit/48cdfac4fe454c9ebc3b9a67e1cfc863aee35d20))
* restore only tagwarden.dev pod labels ([79274a0](https://github.com/r-gawronski/tagwarden/commit/79274a0cef93c71250febe55eba751650ba56324))
* set SYNC_IMAGE from the final manager image in config/default ([f1eb014](https://github.com/r-gawronski/tagwarden/commit/f1eb0146fd990e3eb952a310e58013f859e991d3))

#### Performance

* cache schedule gap checks ([#33](https://github.com/r-gawronski/tagwarden/pull/33)) ([b574050](https://github.com/r-gawronski/tagwarden/commit/b57405067262c1092bf717bffb970b6918859175))
* re-check namespace mirror counts only when they can change ([29e5552](https://github.com/r-gawronski/tagwarden/commit/29e5552a3490dd2d0d58db5073131c380918d1dd))

### Sync

#### Features

* add spec contract between controller and sync job ([7f7670e](https://github.com/r-gawronski/tagwarden/commit/7f7670ec7aeb8174b7dcbcfea94e7b001ff96257))
* authenticate to Amazon ECR with IRSA ([d673f25](https://github.com/r-gawronski/tagwarden/commit/d673f25a8bbd8aef2563a0eb5236da52b93756fb))
* authenticate to Azure Container Registry with workload identity ([7a8ac22](https://github.com/r-gawronski/tagwarden/commit/7a8ac22180a3e132bcd5d31b8da17df5a409e881))
* authenticate to Google Artifact Registry with workload identity federation ([514bf8b](https://github.com/r-gawronski/tagwarden/commit/514bf8b674062c71cb288b089e6c3e07c51c34fe))
* copy selected tags by digest with referrers and mutation policy ([e8940f6](https://github.com/r-gawronski/tagwarden/commit/e8940f6d1eb9ce297c77c1ea6c2279bedaf95ae4))
* pull with source credentials and trust a per-source CA ([7486d60](https://github.com/r-gawronski/tagwarden/commit/7486d60f8613d0ba35e3ac3781575212566a7cfe))
* record per-artifact audit details ([5761eb0](https://github.com/r-gawronski/tagwarden/commit/5761eb0100564eb62a15daf4d8957457a65484bd))
* refuse artifacts larger than maxArtifactSize ([34ef2bd](https://github.com/r-gawronski/tagwarden/commit/34ef2bda9fce3bacb916900624fa2e6c1a83d967))
* report the selected tags in order ([c30e2a4](https://github.com/r-gawronski/tagwarden/commit/c30e2a463e137b4c56a782e0f55b8a0bf3c5ecfb))
* scan gated tags through the Trivy sidecar before copying ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#56](https://github.com/r-gawronski/tagwarden/pull/56)) ([5c35140](https://github.com/r-gawronski/tagwarden/commit/5c351409fc2436133c676870c01eace23f37c91a))
* sync referrers of up-to-date tags ([baa3fec](https://github.com/r-gawronski/tagwarden/commit/baa3fec11a7a09ea7e2c62c84e0d2502e18e4ad7))

#### Bug fixes

* cap referrers of an artifact at maxArtifactSize ([3a264b2](https://github.com/r-gawronski/tagwarden/commit/3a264b26144fe2841bd458e1a9249a0ae9ca91dd))
* check target before fetching referrers of up-to-date tags ([ed5dcfa](https://github.com/r-gawronski/tagwarden/commit/ed5dcfa4812d7faac0d8dd3bb7aa7afaeeaf3bc4))
* drop the default port from the ACR token exchange host ([31bd745](https://github.com/r-gawronski/tagwarden/commit/31bd7453fe183f54700cfd97f1f68f2168fbdf31))
* fall back to GET when HEAD gives no digest ([938a642](https://github.com/r-gawronski/tagwarden/commit/938a6424800da210878602928a344a053131fe10))
* fold only ASCII letters when matching ACR hosts ([d6e2b07](https://github.com/r-gawronski/tagwarden/commit/d6e2b0752c56c99fe67029c69dc571d60c7bb404))
* keep Google access tokens on the registry host and narrow the impersonated scope ([deba708](https://github.com/r-gawronski/tagwarden/commit/deba7081edbf2795b415dbd520e26247be00dcb3))
* never turn a registry error on HEAD into a GET ([e98bd60](https://github.com/r-gawronski/tagwarden/commit/e98bd6053643951860d8bb00aaca6feb4ca28673))
* report an overwritten tag as mutated only after the copy ([a810b48](https://github.com/r-gawronski/tagwarden/commit/a810b48761639b157f391cd80d21786b953ba166))
* report the target digest of an ignored mutated tag ([a1d73fd](https://github.com/r-gawronski/tagwarden/commit/a1d73fd03d18ae8a2c44b69a1099113c1e70a34c))
* request one-hour STS sessions for ECR tokens and expand IRSA docs ([8c2eefe](https://github.com/r-gawronski/tagwarden/commit/8c2eefe2da8ec421927ea6f13e46b70f397991ae))
* resolve explicit-only tags without listing the source ([#62](https://github.com/r-gawronski/tagwarden/pull/62)) ([8358243](https://github.com/r-gawronski/tagwarden/commit/83582439144cd1a9932a4682a1b6597e67c9d163))
* rune-safe messages, fixed page cap and review comments ([c02d665](https://github.com/r-gawronski/tagwarden/commit/c02d6658f3867cf756cd8c56e3ce86d74a0f70a4))
* treat arm64 and arm64/v8 as the same platform ([929c6ef](https://github.com/r-gawronski/tagwarden/commit/929c6ef6665c10d73569dc215d84e88c48ee22b3))

### Tags

#### Features

* add tag selection with regex, semver range and keep latest ([34a17e5](https://github.com/r-gawronski/tagwarden/commit/34a17e50e3f349f44a67aaf378b803c5fe670a08))

#### Bug fixes

* reject leading zeros and clarify prerelease opt-in ([0e556c7](https://github.com/r-gawronski/tagwarden/commit/0e556c779bf4fc8338fe945d83afa275c4a07e72))
* strict semver tags, prerelease opt-in, explicit tags and program size cap ([4e9ba71](https://github.com/r-gawronski/tagwarden/commit/4e9ba71450a3a93aae8e4a74bea76e743194ad49))

### Registry

#### Features

* add host and dial checks to the transport ([7290bc9](https://github.com/r-gawronski/tagwarden/commit/7290bc9ba08adc4f666cdb28ccf96e8125b1762f))
* add transport with proxy, custom CA and mTLS ([a0a741a](https://github.com/r-gawronski/tagwarden/commit/a0a741a719ff4fd055eacd95199b50261e51b383))

#### Bug fixes

* retry connection errors while network policy settles ([039512c](https://github.com/r-gawronski/tagwarden/commit/039512c1a3e9f665f0fb92f7bb87f0f647898851))
* retry only during a shared startup window ([22ed7b2](https://github.com/r-gawronski/tagwarden/commit/22ed7b24406a22165e5d02065cb397cd429b4646))

### Vulnerability gate

#### Features

* report parser and verdicts for the vulnerability gate ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#53](https://github.com/r-gawronski/tagwarden/pull/53)) ([5d0a6bf](https://github.com/r-gawronski/tagwarden/commit/5d0a6bfa6e8bdc39cb82e05541018de3c77c5441))

#### Bug fixes

* fail fast and loud when the scanner sidecar does not start ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#63](https://github.com/r-gawronski/tagwarden/pull/63)) ([9a0049d](https://github.com/r-gawronski/tagwarden/commit/9a0049dd0b7e61dcab250a1bab5ff370b1641316))

### CLI

#### Features

* add sync subcommand with termination-log result and audit log ([331a04e](https://github.com/r-gawronski/tagwarden/commit/331a04e405ba9f1ec388307d930c19da92f01916))
* check every source request, redirect and connection ([8406b18](https://github.com/r-gawronski/tagwarden/commit/8406b1832032e1f57a9ea50a7caade559bab245a))
* check the source registry before any network call ([5703e1c](https://github.com/r-gawronski/tagwarden/commit/5703e1c5ed1fa2a28ce12e684ca1e9760b041226))

#### Bug fixes

* deterministic auth choice and clearer audit lines ([d9e776c](https://github.com/r-gawronski/tagwarden/commit/d9e776c2e1ba869d0eba25b7f206758e3a5abe9b))
* exit 3 on config errors and 1 on panics and transient errors ([9f0b3d9](https://github.com/r-gawronski/tagwarden/commit/9f0b3d909a616c82767c6a6050e89bc532dfeaee))
* ignore env proxy, cache lookups and document crash exit code ([0fc80a1](https://github.com/r-gawronski/tagwarden/commit/0fc80a1590129b5b8e2fc9b19a417f714dc9f0ba))
* keep the first errors when truncating the termination message ([54ad94b](https://github.com/r-gawronski/tagwarden/commit/54ad94b4ccdab68bf7dac52efab1d849a7265a13))
* retry temporary DNS errors while network policy settles ([66e556e](https://github.com/r-gawronski/tagwarden/commit/66e556e576920c27acd4b2a6f3c1fa471be657b1))

### Chart

#### Features

* add argocd.tracking and argocd.instanceLabel values ([3dc4266](https://github.com/r-gawronski/tagwarden/commit/3dc42661393c57c28f06a878f3cc10ea74af8171))
* add schema, image digests, sync image, denied CIDRs and mirrors ([5008a9b](https://github.com/r-gawronski/tagwarden/commit/5008a9bc3d28044f88f5b4f6d08a93f1c4709c45))
* add the in-chart Trivy server for the vulnerability gate ([#52](https://github.com/r-gawronski/tagwarden/pull/52)) ([de56736](https://github.com/r-gawronski/tagwarden/commit/de5673686365f85bc1b11cd408c797cffb077175))
* allow manager pod annotations and labels ([074ec04](https://github.com/r-gawronski/tagwarden/commit/074ec0497c64b4eafe40e7bf2b3bf57a07451a9c))

#### Bug fixes

* default the sync image tag to the manager image tag ([2abbc40](https://github.com/r-gawronski/tagwarden/commit/2abbc407b9efe8225027031d8cdf19d06f53f26a))
* keep chart-managed targets and mirrors on uninstall ([fdd307d](https://github.com/r-gawronski/tagwarden/commit/fdd307d4338ba95ea95b95c37b80182ae177f7f5))
* require the sync image and denied CIDR flags in manager.args ([6ee2b07](https://github.com/r-gawronski/tagwarden/commit/6ee2b0798c57afa93f2570eaaeb96aa2989a6113))

### Dependencies

#### Bug fixes

* bump google.golang.org/grpc to v1.83.2 (CVE-2026-84445) ([d5be2ea](https://github.com/r-gawronski/tagwarden/commit/d5be2ea7eca3fc6d38cad0a45aeb1ef36dbfd0c3))

### Other

#### Features

* re-scan mirrored tags of gated mirrors and untag vulnerable ones ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#65](https://github.com/r-gawronski/tagwarden/pull/65)) ([0ed4e61](https://github.com/r-gawronski/tagwarden/commit/0ed4e61442da08326177e2050b029220cc730966))
* vulnerability gate API and VulnerabilityException ([#21](https://github.com/r-gawronski/tagwarden/issues/21)) ([#54](https://github.com/r-gawronski/tagwarden/pull/54)) ([ccb5c3f](https://github.com/r-gawronski/tagwarden/commit/ccb5c3f25f2312c18b755c00e783092bfb722e31))
* wire the controllers with operator namespace, sync image and RBAC ([561c8dd](https://github.com/r-gawronski/tagwarden/commit/561c8dd5a82fde6400ef56e036d76844218b15d0))

#### Bug fixes

* limit Azure workload identity to ACR hosts, known authorities and the ACR scope ([0923260](https://github.com/r-gawronski/tagwarden/commit/09232609c63dca3d7aac4d296cebe0ff06ec3a98))
