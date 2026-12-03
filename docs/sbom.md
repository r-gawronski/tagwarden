# SBOMs for mirrored images

This guide is for the platform team that sets an SBOM policy on a
`ClusterMirrorTarget`, and for the people who read the SBOMs afterwards. The
field reference and the YAML to enable it are in
[features.md, SBOM policy](features.md#sbom-policy). Design:
[design/sbom.md](design/sbom.md).

An SBOM lists what is inside an image. It does not say the image is safe;
for that use the [vulnerability gate](features.md#vulnerability-gate).

## Choose a mode

Set `spec.sbom.mode` on the target. Tenants cannot change it: `ArtifactMirror`
has no SBOM field. The policy covers every `Image` mirror of the target.
Helm mirrors are not affected.

| Mode | Behaviour |
|------|-----------|
| `Disabled` (default) | No SBOM work. Upstream SBOM referrers are copied like any other referrer. |
| `PreferUpstream` | Use the publisher's SBOM when a platform child has a valid one of the configured format. Generate one otherwise. |
| `Generate` | Always attach an SBOM that Tagwarden generated. Upstream SBOMs are still copied but do not count. |

Pick `Generate` when you want the same tool and format for every image, and
the auditable `dev.tagwarden.sbom.generator` marker on each. Pick
`PreferUpstream` to save generation time for images whose publisher ships an
SBOM, and accept that the content is the publisher's word. An upstream SBOM
counts only if it has the configured media type, exactly one layer, no
`dev.tagwarden.*` annotation and a valid document (see
[What the document check covers](#what-the-document-check-covers)).

`format` is `CycloneDX` (default) or `SPDX`. Both are JSON. The referrer
`artifactType` is `application/vnd.cyclonedx+json` or `application/spdx+json`.

`required` decides what a failure means.

- `required: true`: a new tag whose SBOMs cannot all be made and attached is
  not published. The Job fails and retries.
- `required: false` (default): the tag is published anyway. The failure is
  reported (condition, Event, metric).

In both cases, tags that are already on the target are never untagged.
Turning `required` on does not retract them. Missing SBOMs are attached on
the next run, or reported as `Missing`.

`required: true` needs a mode other than `Disabled`.

## Set up the generator

The generator is a Trivy sidecar in the sync pod. It reads the local copy of
the image and writes the SBOM. It needs no Trivy server, no vulnerability DB,
no Secret and no network.

1. Mirror the Trivy image into your registry and pin it by digest
   ([install, Generate SBOMs](install.md#generate-sboms)).
2. Give it to the operator. Either the chart (applies to every target):

   ```yaml
   # Helm chart values.yaml
   trivy:
     image:
       repository: registry.example.internal/platform/ghcr.io/aquasecurity/trivy
       tag: "0.76.1"
       digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
   ```

   or `spec.sbom.generator.image` and `version` on one target. Set both
   together; the image must be pinned by digest.
3. Set `spec.sbom` on the target.

If the target has an SBOM mode but no generator image and version, the target
gets `SBOMReady=False` (`NotConfigured`). With `required: true` its image
mirrors are refused and nothing is copied. See
[Troubleshooting](troubleshooting.md#target-sbomready).

If the target also has a vulnerability gate with `scanner.image`, the two
images must be equal. A gated Job runs one Trivy sidecar for both.

### Java DB

Trivy needs a Java DB to read JAR files that have no `pom.properties`. Without
one it stops on such an image. `generator.javaDB` picks the way out.

| `javaDB` | Effect | When |
|----------|--------|------|
| `Disabled` (default) | JAR, WAR, EAR and PAR files are skipped. Their packages are missing from the SBOM. Each referrer carries `dev.tagwarden.sbom.java-scanned: "false"`. | Most targets. Images without Java, or where a partial SBOM is acceptable. |
| `PerJob` | Every sync Job that generates an SBOM pulls the Java DB from `generator.javaDBRepository`, a path in `spec.registry`. | You mirror Java images and need the JAR content. |

`PerJob` costs about 1 GB of download and about 2.5 GiB of ephemeral disk per
Job, and the Java DB must be mirrored first
([install, Enable the vulnerability gate](install.md#enable-the-vulnerability-gate)). A gated Job
uses the scanner's `javaDB` mode.

### Storage, timeout and big images

- `generator.storage` (default `20Gi`) is the size limit of the volume that
  holds the local copy of the image. It must hold the largest image of the
  target. A gated Job takes the larger of `scanner.storage` and
  `generator.storage`.
- `generator.timeout` (default `10m`, 1m to 1h) applies to each platform
  child.
- One SBOM document may be at most 64 MiB. Above that the tag fails with
  `TooLarge`. The cap is fixed. For scale: the Alpine-based nginx image gives
  about 125 KB of CycloneDX.
- Generated SBOMs share the `maxArtifactSize` referrer budget of their
  artifact with the copied referrers.

For pod sizing see [sizing.md](sizing.md). For the network rules (none are
needed for the sidecar) see
[network-policies.md](network-policies.md#sbom-sync-pods).

## What a mirrored image carries

An SBOM is an OCI 1.1 referrer: a small manifest whose `subject` is the image
manifest it describes. The mirrored image itself is not changed, so its digest
stays identical to upstream.

- A single-platform image gets one referrer.
- A multi-arch image gets one referrer per platform child (`subject` is the
  child digest), and one copy of each on the index (`subject` is the index
  digest) with the annotation `dev.tagwarden.sbom.platform` naming the
  platform. The copies share the SBOM blob. Tools that resolve a tag to the
  index digest find the SBOMs through them.
- Attestation manifests inside the index (buildkit) are skipped.

Annotations on a generated referrer:

| Annotation | Value |
|------------|-------|
| `dev.tagwarden.sbom.generator` | Generator and version, for example `trivy/0.76.1`. Marks the SBOM as generated. |
| `dev.tagwarden.sbom.format` | `CycloneDX` or `SPDX`. |
| `dev.tagwarden.sbom.java-scanned` | `false` when `javaDB: Disabled`. |
| `dev.tagwarden.sbom.platform` | On index copies only. |

Only Tagwarden may use the `dev.tagwarden.` prefix. Upstream referrers that
carry it are never copied, so a publisher cannot pass its own SBOM off as a
generated one. They are listed in `skippedReferrers` of the audit line.

On a registry without the referrers API, the referrers are listed in an index
tagged `sha256-<hex>`. Two Jobs that attach to the same digest at the same
time can lose an entry there. The next run attaches the SBOM again.

### What the document check covers

Before pushing, Tagwarden checks each SBOM (generated or upstream): within the
size cap, valid UTF-8, exactly one JSON object, and for CycloneDX a
`bomFormat` of `CycloneDX` with a `1.x` `specVersion`, for SPDX an
`spdxVersion` of `SPDX-2.x` with `SPDXID` `SPDXRef-DOCUMENT`. It does not
compare the content with the image. A compromised generator could describe an
image falsely; see [threat model, T40](threat-model.md).

## Check an image as a consumer

Tools: [oras](https://oras.land), [crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane)
and [Trivy](https://trivy.dev).

### Single-platform image

```sh
IMG=registry.example.internal/shared/docker.io/library/alpine
oras discover --format tree $IMG:3.20
oras discover --format json --artifact-type application/vnd.cyclonedx+json $IMG:3.20
```

Read the referrer manifest and pull the document:

```sh
crane manifest $IMG@sha256:<referrer digest>
oras pull -o sbom $IMG@sha256:<referrer digest>
trivy sbom sbom/<file>
```

`crane manifest` shows `subject`, `artifactType` and the annotations above.
`trivy sbom` reads the downloaded file and lists the packages.

### Multi-arch image

The tag points to an index. `oras discover` on the tag lists the index-level
copies, each with `dev.tagwarden.sbom.platform`:

```sh
oras discover --format tree $IMG:1.27
```

To see the SBOM of one platform child, find the child digest in the index
(`crane manifest $IMG:1.27`) and run `oras discover $IMG@sha256:<child>`.

### No referrers API

If `oras discover` shows nothing on an old registry, look for the fallback
tag of the digest:

```sh
crane ls $IMG | grep '^sha256-'
```

## Status and alerts

Target, `ClusterMirrorTarget`:

```sh
kubectl get clustermirrortarget registry \
  -o jsonpath='{.status.conditions[?(@.type=="SBOMReady")]}'
```

`SBOMReady` is `True` (`Ready`) when the generator is configured. `False` has
the reasons `NotConfigured` and `WeakerTargetOnRegistry`. The second warns
that another target on the same registry and project has a weaker policy,
which lets tags skip the SBOM.

Mirror, `ArtifactMirror`:

```sh
kubectl get artifactmirror -n team-a app \
  -o jsonpath='{.status.conditions[?(@.type=="SBOM")]}'
```

`SBOM` is `True` (`Attached`) when every selected tag on the target has an
SBOM. `False` carries `GenerationFailed`, `AttachFailed`, `Missing` or
`NotConfigured`, and a message that lists the tags, those `not published:`
first. A tag that was not published also makes `Synced` `False`.

Events: `SBOMFailed` (Warning) once per tag and digest, stating whether the
tag was published. Pods of a generated mirror get `MirrorRefused` with
`SBOMMissing` when a tag was held back.

Metrics and alerts:

- `tagwarden_sbom_failures_total{target,reason,published}`. Reasons:
  `GenerationFailed`, `TooLarge`, `AttachFailed`, `SigningFailed` (step 8, not produced yet), `Missing`.
  `published="false"` means the policy kept the tag off the target.
- `tagwarden_sbom_not_configured{target}`: 1 while a policy has no generator.
- Alerts [TagwardenSBOMFailures](alerts.md#tagwardensbomfailures) and
  [TagwardenSBOMNotConfigured](alerts.md#tagwardensbomnotconfigured).
  Full list: [metrics.md](metrics.md).

## Troubleshooting

Reasons, causes and fixes are in
[troubleshooting.md, SBOM](troubleshooting.md#sbom). The common ones:

- `GenerationFailed`: read the `sbom` container log of the Job.
- `TooLarge`: the SBOM is over 64 MiB.
- `AttachFailed`: the push failed. Check the push permission and that the
  registry supports OCI 1.1 referrers or the tag fallback.
- A Job whose generator sidecar does not start is deleted with nothing copied
  (`ScannerUnavailable`).

## Signed SBOM attestations

Planned (step 8). Today the SBOMs are unsigned referrers. They serve audits
and tools such as `oras` and `trivy sbom`, but admission controllers such as
Kyverno or the Sigstore policy-controller verify signed attestations, so they
cannot require them yet.
