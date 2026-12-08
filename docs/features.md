# Features

How to turn on each feature, who owns the setting, what the default is
and how to check that it works. Each section links to the longer guide.

This file is the feature reference. Every change that adds, removes or
changes a user-visible feature, field, flag, chart value, condition,
Event or metric updates it in the same pull request.

Owners:

- **platform**: the platform team, in a `ClusterMirrorTarget` or the
  chart values.
- **team**: a tenant team, in an `ArtifactMirror` in its namespace.
- **security**: the security team, in a `VulnerabilityException`.

Examples are full objects with `apiVersion` and `kind`, or start with
`# Helm chart values.yaml`. A `# <-` comment marks the lines of the
feature; the other lines are the minimum the object needs.

## Index

| Feature | Owner | Default | Where |
| --- | --- | --- | --- |
| [Status and listing](#status-and-listing) | none | on | `kubectl get tagwarden`, `status.observedGeneration` |
| [Image mirror](#image-mirror) | team | on | `ArtifactMirror` |
| [Helm OCI chart mirror](#helm-oci-chart-mirror) | team | off | ArtifactMirror `spec.type: HelmOCI` |
| [Helm repository mirror](#helm-repository-mirror) | team | off | ArtifactMirror `spec.type: HelmRepo` |
| [Tag selection](#tag-selection) | team | required | ArtifactMirror `spec.tags` |
| [Prune](#prune) | team | off | ArtifactMirror `spec.tags.prune` |
| [Prereleases](#prereleases) | team | off | ArtifactMirror `spec.tags.allowPrerelease` |
| [Required platforms](#required-platforms) | team | off | ArtifactMirror `spec.requiredPlatforms` |
| [Suspend](#suspend) | team | off | ArtifactMirror `spec.suspend` |
| [Sync now](#sync-now) | team | off | ArtifactMirror annotation `tagwarden.dev/sync-now` |
| [Custom target path](#custom-target-path) | platform + team | off | ClusterMirrorTarget `allowRepositoryOverride`, ArtifactMirror `target.repository` |
| [Projects and namespace access](#projects-and-namespace-access) | platform | required | ClusterMirrorTarget `spec.projects` |
| [Allowed sources](#allowed-sources) | platform | required | ClusterMirrorTarget `spec.allowedSources` |
| [Limits](#limits) | platform | on, with defaults | ClusterMirrorTarget `spec.limits` |
| [Moving tags](#moving-tags) | platform | `Fail` | ClusterMirrorTarget `spec.policy.onTagMutation`, `spec.policy.allowedOnTagMutation`; ArtifactMirror `spec.onTagMutation` |
| [Proxy](#proxy) | platform | off | ClusterMirrorTarget `spec.proxy` |
| [Target CA and mTLS](#target-ca-and-mtls) | platform | off | ClusterMirrorTarget `caBundleSecretRef`, `clientCertSecretRef` |
| [Push credentials](#push-credentials) | platform | required | ClusterMirrorTarget `credentialsSecretRef` or `auth` |
| [Private sources](#private-sources) | platform | anonymous | ClusterMirrorTarget `sourceCredentials`, `sourceCABundles` |
| [Chart provenance](#chart-provenance) | platform | off | ClusterMirrorTarget `spec.sourceVerification` |
| [Cloud workload identity](#cloud-workload-identity) | platform | off | ClusterMirrorTarget `auth`, `workloadIdentity` |
| [Harbor tag delete](#harbor-tag-delete) | platform | off | ClusterMirrorTarget `spec.registryFlavor: Harbor` |
| [Denied CIDRs](#denied-cidrs) | platform | empty | chart `deniedCIDRs` |
| [Network policies](#network-policies) | platform | off | your own NetworkPolicy, chart `networkPolicy` |
| [Auto-mirror](#auto-mirror) | platform + team | off | ClusterMirrorTarget `spec.autoMirror`, pod annotation `tagwarden.dev/auto-mirror` |
| [Vulnerability gate](#vulnerability-gate) | platform | off | ClusterMirrorTarget `spec.autoMirror.vulnerabilityGate`, chart `trivy` |
| [Re-scan and untag](#re-scan-and-untag) | platform | off | ClusterMirrorTarget `vulnerabilityGate.rescanInterval`, `onVulnerableTag` |
| [Vulnerability exceptions](#vulnerability-exceptions) | security | none | `VulnerabilityException` |
| [SBOM policy](#sbom-policy) (preview) | platform | `Disabled` | ClusterMirrorTarget `spec.sbom`, chart `trivy.image` |
| [Signature verification (cosign)](#signature-verification-cosign) | platform | off | ClusterMirrorTarget `spec.sourceVerification[].cosign`, `spec.trustedRoot` |
| [Signatures and referrers](#signatures-and-referrers) | - | always on | - |
| [Metrics](#metrics) | platform | on | chart `metrics`, `prometheus` |
| [Registry throttling](#registry-throttling) | - | always on | - |
| [Reconcile concurrency](#reconcile-concurrency) | platform | `1` | chart `manager.maxConcurrentReconciles` |
| [Sync Job concurrency limit](#sync-job-concurrency-limit) | platform | off (no cap) | chart `manager.maxRunningJobs`, ClusterMirrorTarget `spec.limits.maxRunningJobs` |
| [Audit log](#audit-log) | - | always on | sync Job stdout |
| [Argo CD integration](#argo-cd-integration) | platform | off | `argocd-cm`, chart `argocd` |
| [RBAC helper roles](#rbac-helper-roles) | platform | off | chart `rbac.helpers.enabled` |
| [Sync Job retention](#sync-job-retention) | platform | 1 day, 3 + 3 Jobs | chart `syncJob` |
| [High availability](#high-availability) | platform | off (1 replica) | chart `manager.replicas`, `manager.podDisruptionBudget` |

## Mirroring

### Image mirror

Owner: team. On for every `ArtifactMirror`; `spec.type` defaults to
`Image`.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror                # <- one per upstream repository
metadata: {name: nginx, namespace: team-web}
spec:
  targetRef: registry               # a ClusterMirrorTarget
  schedule: "0 3 * * *"             # 5-field cron or @daily, @hourly, ...
  source: {registry: docker.io, repository: library/nginx}
  target: {project: mirror}
  tags: {semverRange: ">=1.30.0", keepLatest: 3}
```

Needs: a `ClusterMirrorTarget` whose `allowedSources` lists the source
registry and whose project allows the namespace.

Check: `kubectl -n team-web get artifactmirror nginx` shows `Ready` and
`Synced`; `status.syncedTags` lists tags and digests.

Artifacts land at `<registry>/<project>/<source registry>/<source
repository>`. More: [README, Examples](../README.md#examples).

### Helm OCI chart mirror

Owner: team. Off; set `spec.type: HelmOCI`.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: kube-prometheus-stack, namespace: team-obs}
spec:
  targetRef: registry
  schedule: "@daily"
  type: HelmOCI                     # <- Helm chart in an OCI registry
  source: {registry: ghcr.io, repository: prometheus-community/charts/kube-prometheus-stack}
  target: {project: mirror}
  tags: {semverRange: ">=75.0.0", keepLatest: 5}
```

### Helm repository mirror

Owner: team. Off; set `spec.type: HelmRepo`. The chart lands in the target
registry as an OCI chart, so consumers run `helm install oci://...`.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: cert-manager, namespace: team-obs}
spec:
  targetRef: registry
  schedule: "@daily"
  type: HelmRepo                    # <- classic repository with an index.yaml
  source:
    registry: charts.example.com    # <- repository host, HTTPS is implied
    repository: stable/cert-manager # <- <repository path>/<chart name>
  target: {project: mirror}
  tags: {semverRange: ">=1.20.0", keepLatest: 3}
```

- The index is `https://<registry>/<path>/index.yaml`, the URL that
  `helm repo add` takes plus `/index.yaml`. The last segment of
  `source.repository` is the chart name. A repository at the host root has
  no path: `repository: cert-manager`. Upper case letters in the path are
  not supported.
- Tags are chart versions, selected as for images. In the target tag, `+`
  becomes `_`, as `helm push` does: version `1.2.3+build.5` is tag
  `1.2.3_build.5`, and `tags.tags` names it that way.
- The repository host must be in `allowedSources`. Chart files may come
  from any other https host (GitHub-hosted repositories need this); every
  request, redirect and connection passes the same address checks as the
  index. Credentials go only to the repository host.
- Every index entry needs its `digest`; the downloaded chart must match it,
  and its `Chart.yaml` must name the chart and version of the entry.
  `index.yaml` is capped at 16 MiB and 1,500,000 structural characters, a
  chart at the smaller of `limits.maxArtifactSize` and 32 MiB.
- A version that is already on the target with the same chart bytes is
  skipped without a download. A target tag with other content is a moving
  tag: see [Moving tags](#moving-tags).
- The result is deterministic: the same chart gives the same manifest
  digest on every cluster. It differs from a manual `helm push`, which adds a
  creation time. Compare charts by the `.tgz` digest, which the audit line
  shows as `chartDigest`. A `.prov` file next to the chart is pushed as a
  second layer, so `helm pull --verify` works on the mirror.
- Pull credentials: a `sourceCredentials` entry for the repository host
  with a `kubernetes.io/dockerconfigjson` Secret that has a username and
  password (HTTP basic auth). Token entries and cloud identities are
  refused. `sourceCABundles` applies as for registries.
- `requiredPlatforms` does not apply, and the vulnerability gate and SBOM
  policy do not cover classic charts.
- Two mirrors for one host and path collide when one is `HelmRepo` and the
  other `Image` or `HelmOCI`: see
  [TargetConflict](troubleshooting.md#targetconflict).


### Tag selection

Owner: team. Required: set at least one of `include`, `semverRange`,
`keepLatest` or `tags`.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: ingress-nginx, namespace: team-net}
spec:
  targetRef: registry
  schedule: "@daily"
  source: {registry: registry.k8s.io, repository: ingress-nginx/controller}
  target: {project: mirror}
  tags:
    include: ['^v\d+\.\d+\.\d+$']   # <- RE2, not anchored: use ^...$
    exclude: ['-debug$']            # <- drop matching tags
    semverRange: ">=1.11.0 <2.0.0"  # <- semver constraint
    keepLatest: 3                   # <- N highest semver tags after filtering
    tags: [v1.10.4]                 # <- exact tags, bypass all filters
```

`include`, `semverRange` and `keepLatest` list the whole source; a source
with more tags than `limits.maxListedTags` fails the run. Explicit `tags`
never list the source.

Check: an empty selection sets `Synced=False` with reason
`NoTagsSelected` and a message with counts per filter. A missing explicit
tag gives a `TagNotFound` Event. Alert on
`tagwarden_mirror_selected_tags == 0`. More:
[README, When nothing is selected](../README.md#when-nothing-is-selected).

### Prune

Owner: team. Off: set `spec.tags.prune: true` on an `ArtifactMirror`.
Prune deletes the tags the mirror created and no longer selects.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: ingress-nginx, namespace: team-net}
spec:
  targetRef: registry
  schedule: "@daily"
  source: {registry: registry.k8s.io, repository: ingress-nginx/controller}
  target: {project: mirror}
  tags:
    semverRange: ">=1.11.0"
    keepLatest: 3
    prune: true                     # <- delete tags this mirror created and no longer selects
```

Only tags recorded in `status.owned` are candidates: the tags a sync
copied or overwrote. Tags pushed before the mirror recorded them, or by
hand, are never pruned, also when the sync skipped them. Prune deletes the
tag, not the digest: free the disk with registry garbage collection of
untagged artifacts. A prune is skipped for the whole run when a copy
failed or was blocked, when the selection is empty, or when another mirror
of the same target repository selects tags by pattern; the Synced message
then says `prune skipped: another mirror of the same target repository
selects tags by pattern`. Tags named in `spec.tags.tags` are never pruned.

Check: `kubectl -n team-net get artifactmirror ingress-nginx -o jsonpath='{.status.owned}'`
lists the recorded tags. The Synced message includes `pruned N` after a
run that deleted N tags, and each deleted tag gets a Normal `TagPruned`
Event. More: [install, Prune](install.md#prune-tags-a-mirror-no-longer-selects),
[design](design/prune.md).

### Prereleases

Owner: team. Off: `semverRange` and `keepLatest` drop prereleases.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: ingress-nginx, namespace: team-net}
spec:
  targetRef: registry
  schedule: "@daily"
  source: {registry: registry.k8s.io, repository: ingress-nginx/controller}
  target: {project: mirror}
  tags:
    semverRange: ">=1.11.0-0"
    allowPrerelease: true           # <- keep prereleases, also when the range names one
```

### Required platforms

Owner: team. Off.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: ingress-nginx, namespace: team-net}
spec:
  targetRef: registry
  schedule: "@daily"
  source: {registry: registry.k8s.io, repository: ingress-nginx/controller}
  target: {project: mirror}
  tags: {keepLatest: 3}
  requiredPlatforms: [linux/amd64, linux/arm64]   # <- os/arch[/variant]
```

A tag that lacks a listed platform fails and is not copied. The whole
index is always copied, so digests and signatures stay valid.

### Suspend

Owner: team. Off.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: nginx, namespace: team-web}
spec:
  targetRef: registry
  schedule: "@daily"
  source: {registry: docker.io, repository: library/nginx}
  target: {project: mirror}
  tags: {keepLatest: 3}
  suspend: true                     # <- no new scheduled syncs
```

The CronJob is suspended. Sync now requests are refused while suspended.

### Sync now

Owner: team. Set the annotation to a new value; each value is one
request. Needs `patch` on the mirror.

```sh
kubectl -n team-a annotate artifactmirror ingress-nginx --overwrite \
  tagwarden.dev/sync-now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

Check: `status.lastSyncRequest.result` is `Started`, `Deferred` (a sync
runs or waits for a free slot, or `minSyncInterval` has not passed) or `Refused` (mirror not Ready
or suspended). More: [README, Sync now](../README.md#sync-now).

### Custom target path

Owner: platform opens it, team uses it. Off: mirrors use the default
path.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [registry.k8s.io]
  projects:
    - name: team-net
      namespaceSelector: {matchLabels: {example.com/team: net}}
      allowRepositoryOverride: true # <- mirrors in this project may pick a path
---
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: ingress-nginx, namespace: team-net}
spec:
  targetRef: registry
  schedule: "@daily"
  source: {registry: registry.k8s.io, repository: ingress-nginx/controller}
  target:
    project: team-net
    repository: ingress/controller  # <- path inside the project
  tags: {keepLatest: 3}
```

Enable it only for a project owned by one team. Without it, a mirror
that sets `target.repository` is refused.

## Tenancy and policy

### Projects and namespace access

Owner: platform. Required: at least one project.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:                         # <- where mirrors may push, and from which namespaces
    - name: mirror
      namespaceSelector: {}         # every namespace
    - name: team-net
      namespaceSelector: {matchLabels: {example.com/team: net}}
```

A mirror may push only to a listed project whose selector matches its
namespace. Two mirrors cannot write different sources to the same path.

### Allowed sources

Owner: platform. Required.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [registry.k8s.io, ghcr.io, quay.io, docker.io]   # <- upstreams mirrors may use
  projects:
    - {name: mirror, namespaceSelector: {}}
```

A mirror with any other source registry is refused.

### Limits

Owner: platform. On with defaults; `spec.limits` overrides them.

| Field | Default | Bounds |
| --- | --- | --- |
| `minSyncInterval` | 1h | at least 5m |
| `maxMirrorsPerNamespace` | 50 | |
| `maxKeepLatest` | 20 | up to 100 |
| `maxExplicitTags` | 50 | up to 100 |
| `maxListedTags` | 10000 | up to 100000 |
| `maxArtifactSize` | no limit | |
| `maxRunningJobs` | no cap | at least 1; see [Sync Job concurrency limit](#sync-job-concurrency-limit) |

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: mirror, namespaceSelector: {}}
  limits:                           # <- absent fields keep their defaults
    minSyncInterval: 6h
    maxArtifactSize: 5Gi
```

Check: a mirror over a limit gets `Ready=False` with reason
`ScheduleTooFrequent` or `LimitExceeded` and loses its CronJob. More:
[README, Limits](../README.md#limits), [install, Tenant limits](install.md#tenant-limits).

### Moving tags

Owner: platform. Default `Fail`: the target tag stays and the mutation
is reported.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: mirror, namespaceSelector: {}}
  policy:
    onTagMutation: Overwrite        # <- Fail (default) | Overwrite | Ignore
```

A mirror may pick its own value when the target allows it. Owners: platform
(the allow list) and the mirror's team (the choice). Default: no override.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [ghcr.io]
  projects:
    - {name: mirror, namespaceSelector: {}}
  policy:
    onTagMutation: Fail
    allowedOnTagMutation: [Overwrite]   # <- values a mirror may choose
---
apiVersion: mirror.tagwarden.dev/v1
kind: ArtifactMirror
metadata: {name: runner, namespace: default}
spec:
  targetRef: registry
  schedule: "0 3 * * *"
  source: {registry: ghcr.io, repository: example/runner}
  target: {project: mirror}
  tags: {include: ['^\d+$'], keepLatest: 3}
  onTagMutation: Overwrite              # <- this mirror only
```

Check: a value outside the allow list gives `Ready=False` with reason
`TagMutationPolicyNotAllowed`; the message names the mirror, the target and
both fields. More: [install, Moving tags per mirror](install.md#moving-tags-per-mirror).

## Network and credentials

### Proxy

Owner: platform. Off: sync Jobs connect directly.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: mirror, namespaceSelector: {}}
  proxy:                            # <- upstream traffic goes through the proxy
    httpsProxy: http://proxy.example.internal:3128   # no credentials in the URL
    noProxy: [registry.example.internal]
    credentialsSecretRef: {name: proxy-credentials}  # kubernetes.io/basic-auth
    caBundleSecretRef: {name: proxy-ca, key: ca.crt} # TLS-inspecting proxy
```

Sync pods get the label `tagwarden.dev/egress: proxy`.

### Target CA and mTLS

Owner: platform. Off: system roots, no client certificate.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: mirror, namespaceSelector: {}}
  caBundleSecretRef: {name: registry-ca, key: ca.crt}  # <- CA of the target registry
  clientCertSecretRef: {name: registry-client}         # <- mTLS, kubernetes.io/tls
```

### Push credentials

Owner: platform. Required: set `credentialsSecretRef` or `auth`.

```sh
kubectl -n tagwarden-system create secret docker-registry registry-push \
  --docker-server=registry.example.internal \
  --docker-username=<robot> --docker-password=<token>
```

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}   # <- kubernetes.io/dockerconfigjson
  allowedSources: [docker.io]
  projects:
    - {name: mirror, namespaceSelector: {}}
```

Secrets live in the operator namespace. Check: the target's `Ready`
condition reports missing or unreadable Secrets.

### Private sources

Owner: platform. Default: anonymous pull with system roots.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [ghcr.io, registry.corp.example.internal]
  projects:
    - {name: mirror, namespaceSelector: {}}
  sourceCredentials:                # <- pull credentials, kubernetes.io/dockerconfigjson
    - registry: ghcr.io
      secretRef: {name: ghcr-pull}
  sourceCABundles:                  # <- extra root CAs per source
    - registry: registry.corp.example.internal
      secretRef: {name: corp-registry-ca, key: ca.crt}
```

A sync Job gets only the entry of its own source. More:
[install, Private sources](install.md#private-sources).

### Chart provenance

Owner: platform. Off. Without it the chart is mirrored as the index host
serves it and a `.prov` file is pushed unchecked.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [charts.example.com]
  projects:
    - {name: mirror, namespaceSelector: {}}
  sourceVerification:               # <- signature policy per source
    - registry: charts.example.com
      repositoryPrefix: stable      # <- optional, whole path segments
      helmProvenance:
        keyringSecretRef: {name: charts-keyring, key: pubring.gpg}
```

- The Secret holds an OpenPGP public keyring, binary or armored. A keyring
  that does not parse sets the target `Ready=False` (`InvalidSecret`).
- With a matching entry a version is mirrored only if its `.prov` exists, is
  signed by a key of the keyring that is not expired or revoked, and names
  the sha256 of the `.tgz`. Otherwise the tag fails and nothing is pushed.
- The longest `repositoryPrefix` that matches the source repository wins, so
  an entry for one chart overrides the entry for its host. An empty prefix
  covers the whole host. At most one entry per host and prefix.
- Only the sync pod of a matching source mounts the Secret.
- A keyring added later does not re-check versions that are already mirrored.
  To re-check one, delete its tag on the target and run
  [sync now](#sync-now).

### Cloud workload identity

Owner: platform. Off. Push to or pull from Azure Container Registry,
Amazon ECR or Google Artifact Registry without a static Secret.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: 123456789012.dkr.ecr.eu-west-1.amazonaws.com
  auth:
    awsWorkloadIdentity: {}         # <- push with IRSA; or azureWorkloadIdentity, gcpWorkloadIdentity
  workloadIdentity:                 # <- the identity the sync pods use
    serviceAccountName: tagwarden-sync-aws
    aws: {roleARN: "arn:aws:iam::123456789012:role/tagwarden-sync", region: eu-west-1}
  allowedSources: [public.ecr.aws, 123456789012.dkr.ecr.eu-west-1.amazonaws.com]
  projects:
    - {name: mirror, namespaceSelector: {}}
  sourceCredentials:
    - registry: 123456789012.dkr.ecr.eu-west-1.amazonaws.com
      awsWorkloadIdentity: {}       # <- pull with the same identity
```

The cloud side (identity, federation, roles) is in the install guide:
[Azure](install.md#azure-container-registry-with-workload-identity),
[AWS](install.md#amazon-ecr-with-irsa),
[Google](install.md#google-artifact-registry-with-workload-identity-federation).

### Harbor tag delete

Owner: platform. Off: tag delete uses OCI distribution, which Harbor
refuses.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: mirror, namespaceSelector: {}}
  registryFlavor: Harbor            # <- delete tags through the Harbor API
```

Used by [re-scan and untag](#re-scan-and-untag). The push credentials
need Harbor's delete tag permission, and not the artifact delete
permission. More: [install, Harbor](install.md#7-harbor).

Registries for Untag and prune:

| Registry | Untag and prune | Setting |
|----------|-----------------|---------|
| registry:3, zot | OCI tag delete, tested in e2e | none |
| Harbor | Harbor API, digest-scoped, tested in e2e | `registryFlavor: Harbor` |
| registry:2 | not supported: it cannot delete a tag, use registry:3 | none |
| ACR, ECR, GAR, Quay | smoke tested by hand before each final release, see [the checklist](design/cloud-smoke-test.md) | none |

### Denied CIDRs

Owner: platform. Chart value, empty by default. Set it to the pod and
service CIDRs; sync Jobs refuse sources that resolve into these ranges,
on top of the built-in loopback, link-local and cloud metadata checks.

```yaml
# Helm chart values.yaml
deniedCIDRs: [10.244.0.0/16, 10.96.0.0/12]   # <- pod and service CIDRs
```

### Network policies

Owner: platform. Off. Sync pods carry `tagwarden.dev/target` and
`tagwarden.dev/egress` (`proxy` or `direct`) for your egress policies.
Chart `networkPolicy.enabled: true` adds a policy for metrics traffic
and, with Trivy, for the Trivy server. More:
[network-policies.md](network-policies.md).

## Auto-mirror and vulnerability gate

### Auto-mirror

Owner: platform enables it per target, teams annotate pods. Off.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io, ghcr.io]
  projects:
    - {name: shared, namespaceSelector: {}}
  autoMirror:
    enabled: true                   # <- turns auto-mirror on for this target
    project: shared                 # listed in projects, no allowRepositoryOverride
    schedule: "0 */6 * * *"         # default
    maxMirrorsPerNamespace: 20      # default, up to 200
---
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: team-web
  annotations:
    tagwarden.dev/auto-mirror: registry   # <- ClusterMirrorTarget name
spec:
  containers:
    - {name: web, image: "docker.io/library/nginx:1.31.7"}
```

Check: generated mirrors are labeled `tagwarden.dev/generated=true`; the
pod gets `MirrorRequested`, `MirrorRefused` or `AutoMirrorDisabled`
Events. More: [README, Auto-mirror](../README.md#auto-mirror-from-pod-annotations),
[design](design/auto-mirror.md).

### Vulnerability gate

Owner: platform. Off. Scans only generated (auto-mirror) mirrors. Needs
a Trivy server: the chart deploys one with `trivy.enabled: true`, with
its database taken from your registry.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: shared, namespaceSelector: {}}
  autoMirror:
    enabled: true
    project: shared
    vulnerabilityGate:
      enabled: true                 # <- scan generated mirrors with Trivy
      action: Report                # Report (default) | Block
      severity: Critical            # default
      onScanError: Report           # default; Report | Block
      maxDBAge: 72h                 # default
      ignoreUnfixed: false
```

With `Block` in `action` or `onScanError`, the auto-mirror project is
reserved for generated mirrors.

Check: the target's `ScannerReady` condition; `status.findings` on the
generated mirror; gauge `tagwarden_vulnerability_gate_unscanned` is 1
when the gate has no usable scanner. Full setup:
[install, Enable the vulnerability gate](install.md#enable-the-vulnerability-gate).

### Re-scan and untag

Owner: platform. Off.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: shared, namespaceSelector: {}}
  autoMirror:
    enabled: true
    project: shared
    vulnerabilityGate:
      enabled: true
      action: Block                 # Untag needs Block
      rescanInterval: 24h           # <- re-scan mirrored tags, at least 1h
      onVulnerableTag: Untag        # <- delete vulnerable tags; default Report
```

Findings go to `status.vulnerable`. Untag deletes the tag, not the
digest. On Harbor, also set [`registryFlavor: Harbor`](#harbor-tag-delete).
More: [install, Re-scan](install.md#6-re-scan).

### Vulnerability exceptions

Owner: security. Optional. Accepts chosen CVEs or digests for generated
mirrors until `expires`, at most `maxExceptionDuration` (default 90 days)
after creation.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: VulnerabilityException
metadata: {name: nginx-cve}         # cluster-scoped
spec:
  targetRef: registry
  namespaces: [team-web]
  repository: docker.io/library/nginx
  vulnerabilities: [CVE-2026-12345] # <- accepted IDs; empty accepts every finding of the digests
  expires: "2026-12-31T00:00:00Z"   # <- at most maxExceptionDuration after creation
  approvedBy: security-team
  reason: Not reachable in our configuration.
```

Chart: `vulnerabilityExceptions.approvers` binds the approver
ClusterRole; `approvedByPolicy` requires `approvedBy` to equal the
requesting user. Check: condition `Active`; `False` with reason
`Expired`, `TooLong` or `TargetNotFound`. When exceptions turn a tag's verdict from
findings to accepted, the generated mirror gets a Normal Event
`VulnerabilityExceptionApplied` (exception, IDs, tag), once per tag and
exception, and `status.gate.accepted` lists the uses. More:
[install, Exceptions](install.md#5-exceptions).

## Supply chain

### SBOM policy

Owner: platform. `Disabled`. Preview. Guide: [sbom.md](sbom.md). Design and
plan: [design/sbom.md](design/sbom.md), issue #69.

The policy covers every `Image` mirror of the target, user-defined and
generated. Helm mirrors on the same target are not affected.
`ArtifactMirror` has no SBOM field, so a tenant cannot turn it off. The
generator is a Trivy sidecar that needs no network, no vulnerability DB and
no Secret.

Each image child gets an SBOM as an OCI 1.1 referrer: `subject` is the
child digest, `artifactType` is `application/vnd.cyclonedx+json` or
`application/spdx+json`. A multi-arch index also gets one copy per child,
so tools that resolve the tag find them. The annotation
`dev.tagwarden.sbom.generator` marks a generated SBOM. With
`required: true` a new tag whose SBOMs cannot all be made and attached is
not published and the Job fails, so it retries. Tags already published are
never untagged; missing SBOMs are attached on the next run.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: shared, namespaceSelector: {}}
  sbom:
    mode: Generate                  # <- Disabled (default) | PreferUpstream | Generate
    format: CycloneDX               # <- default; CycloneDX | SPDX, always JSON
    required: true                  # <- fail closed for new tags; needs a mode other than Disabled
    generator:                      # <- optional; defaults to the chart's trivy.image
      javaDB: Disabled              # default; PerJob needs javaDBRepository in spec.registry
      timeout: 10m                  # default, per platform child, 1m to 1h
      storage: 20Gi                 # default
```

The generator image comes from `sbom.generator.image` and `version`
(pinned by digest, set together) or from the chart. The chart passes
`--trivy-image` and `--trivy-version` whenever `trivy.image.digest` is
set, also without the in-chart server:

```yaml
# Helm chart values.yaml
trivy:
  enabled: false                    # no Trivy server needed for SBOMs
  image:                            # <- default SBOM generator
    repository: registry.example.internal/platform/ghcr.io/aquasecurity/trivy
    tag: "0.76.1"
    digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

When `autoMirror.vulnerabilityGate.scanner.image` is also set,
`sbom.generator` must use the same image and version. A gated Job runs one
Trivy sidecar for both: it generates SBOMs with the scanner's image,
version and `javaDB` mode, and its work volume takes the larger of
`scanner.storage` and `generator.storage`.

The sync pod of an SBOM mirror gets a native sidecar named `sbom` (or the
gated `scanner`) and the label `tagwarden.dev/sbom: trivy`. It needs no
NetworkPolicy rule. A sidecar that does not start within
`--scanner-start-timeout` gets its Job deleted with nothing copied, a
Warning Event `ScannerUnavailable`, a count in
`tagwarden_scanner_start_failures_total` and, for the `sbom` sidecar,
`SBOM=False` with reason `GenerationFailed`.

Without a generator image (`SBOMReady` reason `NotConfigured`):

- `required: true`: image mirrors of the target get `Ready=False` with
  reason `SBOMNotConfigured`, a Warning Event and no CronJob. Nothing is
  copied.
- `required: false`: Jobs run without the generator. Upstream SBOM
  referrers are still copied.

Image mirrors also get `SBOM=False` with reason `NotConfigured`; with
`required: false` a Warning Event `NotConfigured` too.

#### Sign the SBOMs

`sbom.signing` names a private key in a Secret in the operator namespace.
Each SBOM that Tagwarden generates is then signed as an in-toto attestation
(see [sbom.md](sbom.md#signed-sbom-attestations)). Upstream SBOMs under
`PreferUpstream` are not signed. Signing is offline: no Fulcio, no
transparency log. The key is the only trust anchor, so consumers pin the
public key that the target publishes in `status.sbom`.

```sh
cosign generate-key-pair
kubectl -n tagwarden-system create secret generic sbom-signing-key \
  --from-file=cosign.key=cosign.key --from-literal=cosign.password="$COSIGN_PASSWORD"
```

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: shared, namespaceSelector: {}}
  sbom:
    mode: Generate
    required: true
    signing:                                  # <- needs a mode other than Disabled
      keySecretRef: {name: sbom-signing-key, key: cosign.key}   # <-
      passwordKey: cosign.password            # <- optional, same Secret
```

The Secret key is either the `cosign.key` that `cosign generate-key-pair`
writes (encrypted, so `passwordKey` is needed), or an unencrypted PKCS#8
ECDSA P-256 key (`PRIVATE KEY`). RSA, P-384 and Ed25519 keys are refused.

The controller reads the Secret only to check that the key parses, and
publishes the public key. The private key is mounted read-only into the
sync container of Jobs that sign, never into a sidecar, and appears in no
spec, status, Event or log. Check the key:

```sh
kubectl get clustermirrortarget registry -o jsonpath='{.status.sbom.signingPublicKey}'
kubectl get clustermirrortarget registry -o jsonpath='{.status.sbom.signingKeyFingerprint}'
```

A Secret that is missing, a key that is absent or does not parse, a wrong
password or the wrong key type gives `SBOMReady=False` with reason
`SecretNotFound` or `InvalidSecret` (the message names the Secret and the
key). With `required: true` the image mirrors of the target get
`Ready=False` (`SBOMNotConfigured`) and no CronJob, as for a missing
generator. Without `required` the Jobs attach unsigned SBOMs.

Each generated SBOM gets a signed in-toto attestation for its platform
child, and on a multi-arch image for each index-level copy, stored as a
sigstore bundle referrer (`application/vnd.dev.sigstore.bundle.v0.3+json`).
A tag already on the target gets its attestations on the next run. After a
key change the new key adds its own and the old ones stay. A signing or push
failure is `SigningFailed`: with `required: true` the tag is not published.
Layout, consumer policies (cosign, Kyverno) and what does not read them:
[sbom.md](sbom.md#signed-sbom-attestations).

Check: the target's `SBOMReady` condition.

- `True`, reason `Ready`: the generator is configured and, with
  `signing`, the key is usable. The message ends with the key fingerprint.
- `False`, reason `SecretNotFound` or `InvalidSecret`: the signing key
  cannot be used, see above.
- `False`, reason `NotConfigured`: mode is on but there is no generator
  image. Gauge `tagwarden_sbom_not_configured{target}` is 1 and a Warning
  Event is recorded.
- `False`, reason `WeakerTargetOnRegistry` (only with `required: true`):
  another `ClusterMirrorTarget` on the same registry lists one of the
  target's projects with a weaker policy (no policy, not required, another
  format, or `PreferUpstream` under `Generate`). Tags pushed through it
  skip the SBOM. A Warning Event names it. Mirrors keep working.

```sh
kubectl get clustermirrortarget registry \
  -o jsonpath='{.status.conditions[?(@.type=="SBOMReady")]}'
```

Check a mirror: its `SBOM` condition, set from each sync run.

- `True`, reason `Attached`: every selected tag on the target has an SBOM.
- `False`, reason `GenerationFailed`, `AttachFailed` or `Missing` (or
  `NotConfigured`, above). The message lists the tags and digests, those
  that were `not published:` first, then those `published without an
  SBOM:`, cut at 1024 bytes. A tag that was not published also fails the
  run, so `Synced` is `False` and the Job retries. `Ready` stays `True`.
- Absent for Helm mirrors and targets without a policy.

Each failing tag and digest gets one Warning Event `SBOMFailed` that says
whether the tag was published. The counter
`tagwarden_sbom_failures_total{target,reason,published}` counts the
failures of every run (reasons `GenerationFailed`, `TooLarge`,
`AttachFailed`, `SigningFailed`, `Missing`). Pods that use a generated
mirror get `MirrorRefused` with `SBOMMissing` when one of its tags was not
published for its SBOM.

```sh
kubectl get artifactmirror -n team-a app \
  -o jsonpath='{.status.conditions[?(@.type=="SBOM")]}'
```

Check an image on the target: list its SBOM referrers with
[oras](https://oras.land) and read one. On a registry without the
referrers API, `crane ls` shows the `sha256-<hex>` fallback tag that lists
them.

```sh
oras discover --format tree registry.example.internal/shared/docker.io/library/nginx:1.27
oras discover --format json --artifact-type application/vnd.cyclonedx+json \
  registry.example.internal/shared/docker.io/library/nginx:1.27
oras pull -o sbom registry.example.internal/shared/docker.io/library/nginx@sha256:<referrer digest>
crane ls registry.example.internal/shared/docker.io/library/nginx | grep '^sha256-'
```

## Always on

### Signature verification (cosign)

Owner: platform. Off. A sync Job copies a tag only when a cosign signature on
its digest verifies against the signers you list. Design:
[design/signature-verification.md](design/signature-verification.md).

The policy is on the target, per source: `registry`, and optionally a
`repositoryPrefix` (whole path segments, the longest match wins). A source
with no matching entry is not verified. `ArtifactMirror` has no signature
field, so a tenant can neither disable nor weaken the policy, nor add
stricter identities. A tenant who wants a narrower signer checks it at
admission in its own cluster (Kyverno or policy-controller): the signatures
are copied with the image.

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [ghcr.io, registry.example.com]
  projects:
    - {name: shared, namespaceSelector: {}}
  trustedRoot:                          # <- needed by keyless entries only
    secretRef: {name: sigstore-trusted-root, key: trusted_root.json}
    notAfter: "2027-06-01T00:00:00Z"    # set when you refresh the Secret
  sourceVerification:                   # <-
    - registry: ghcr.io
      repositoryPrefix: example-org
      action: Block                     # default; Report copies and reports
      cosign:
        keyless:
          - issuer: https://token.actions.githubusercontent.com
            subjectRegExp: '^https://github\.com/example-org/[^/]+/\.github/workflows/release\.yaml@refs/tags/v'
    - registry: registry.example.com
      cosign:
        keys:
          - publicKey: |
              -----BEGIN PUBLIC KEY-----
              MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhyQCx0E9wQWSFI9ULGwy3BuRklnt
              IqozONbbdbqz11hlRJy9c7SG+hdcFl9jE9uE/dwtuwU2MqU9T/cN0YkWww==
              -----END PUBLIC KEY-----
```

- `keyless[]`: `issuer` matched exactly, and one of `subject` (exact) or
  `subjectRegExp` (RE2, at most 512 bytes, anchor it yourself). Needs
  `spec.trustedRoot`. A signature needs a verified transparency log entry.
- `keys[]`: PEM public keys (ECDSA P-256 or P-384, Ed25519, RSA from 2048
  bits). They need no trusted root, so an air-gapped registry with its own
  keys works without one.
- A signature passes when any listed identity or key verifies it. At most
  10 of each per entry.
- The entry applies to `Image` and `HelmOCI` mirrors. An entry that covers a
  mirror but has no method for its type makes the mirror `Ready=False`
  (`VerificationUnsupported`) instead of verifying nothing.
- Both signature layouts count: the `sha256-<hex>.sig` tag and the sigstore
  bundle as an OCI referrer. A multi-arch image is verified by its index
  digest, so the publisher must sign the index.
- `Block` copies nothing of a tag that fails, never untags one that is
  already on the target, fails the run (`Synced=False`, reason `SyncFailed`,
  so the Job retries: a publisher may sign minutes after it pushes) and skips
  prune for that run. `Report` copies the tag, reports it and the run
  succeeds. Present tags are checked on every run.
- Only a cosign signature counts. An attestation (`cosign attest`: SLSA
  provenance, a scan, an SBOM) from a listed key has the same layout and the
  same subject digest, and is not accepted as a signature.
- Verification is offline. The trusted root comes from a Secret in the
  operator namespace, never from the image or the network. After
  `notAfter` keyless checks fail (`TrustedRootExpired`) and key checks keep
  working. How to create and refresh the Secret:
  [install.md](install.md#verify-signatures).

Check the target: `TrustedRootReady` (absent without keyless entries). `False`
with reason `Expired`, `SecretNotFound` or `InvalidSecret` says why. A bad
key, an expression RE2 rejects or a root that does not load makes the target
`Ready=False` (`InvalidVerificationPolicy`, `InvalidSecret`).

```sh
kubectl get clustermirrortarget registry \
  -o jsonpath='{.status.conditions[?(@.type=="TrustedRootReady")]}'
```

Check a mirror: `SignatureVerified` is `True` (`Verified`) when every
selected tag verified, `False` with reason `Unverified` (not copied) or
`Reported` (copied) and the tags and reasons otherwise. Each failing tag
gets a Warning Event `SignatureUnverified` (at most 5 per run). The
counter `tagwarden_signature_verification_failures_total{target,reason}`
and the gauge `tagwarden_trusted_root_not_after_timestamp_seconds{target}`
feed alerts. The audit line has `signature` with the result, the reason
and, for a verified tag, the signer (issuer and subject, or the key's
SHA-256 fingerprint).

```sh
kubectl get artifactmirror -n team-a app \
  -o jsonpath='{.status.conditions[?(@.type=="SignatureVerified")]}'
```

### Signatures and referrers

OCI referrers and cosign `.sig`, `.att` and `.sbom` tags are copied with
each image, also later for tags already mirrored. Nothing to enable.
Upstream referrers with annotations under `dev.tagwarden.` are never
copied: only Tagwarden may claim a referrer as its own. The audit line
lists them in `skippedReferrers`.

### Registry throttling

A registry that answers 429 or 503 (Docker Hub anonymous pull limits, for
example) is asked again after the wait its `Retry-After` header names, as
seconds or an HTTP date, at most 1 minute per wait. Without the header the
wait starts at 2 s and doubles. A request is retried up to 4 times, so a
throttled request costs 4 minutes at most. All waits of one run share a
budget of 10 minutes; a wait that no longer fits ends the retries, and
the request fails at once. Throttling alone uses at most 10 minutes of
the one hour Job deadline. The tag then fails as a transient error and the next scheduled run tries
again. The library also retries a failed blob or manifest upload as a
whole up to 3 times, each with its own waits from the same budget.
Other 5xx codes (500, 502, 504) and network errors go through the
registry library's own retry: 3 attempts, 1 s and 3 s apart.
Authentication failures (401, 403) are never retried. Retries apply to the
source and the target, and every retry passes the same host and address
checks as the first request.

### Status and listing

Owner: none. On. `kubectl get tagwarden` lists all three kinds. Every kind
has `status.observedGeneration`, and every condition carries
`observedGeneration`: a status whose value is lower than
`metadata.generation` has not seen the latest spec yet. Condition types and
reasons are fixed strings, listed in `api/v1/conditions.go`; naming
rules and which checks run at admission are in
[design/admission-checks.md](design/admission-checks.md).

```sh
kubectl get tagwarden -A   # <- all kinds
kubectl get clustermirrortarget registry -o jsonpath='{.status.observedGeneration}'
```

### Audit log

Each sync Job writes one JSON line per selected tag to stdout: source
digest, target, action, referrers and, with the gate, the scan result.
Collect it with your log pipeline.

## Operations

### Metrics

Owner: platform. On, HTTPS with authn and authz on port 8443.

```yaml
# Helm chart values.yaml
metrics: {enabled: true, port: 8443, secure: true}   # <- on by default
prometheus:
  enabled: true                     # <- Prometheus Operator ServiceMonitor
  tlsConfig: {}                     # CA of the metrics certificate
```

Every series, its labels, when it appears and its cardinality:
[metrics.md](metrics.md). After an upgrade to 1.x,
`tagwarden_storage_migration_done{kind}` is 1 when the stored objects are
rewritten in `v1` ([upgrade](upgrade.md#storage-version)). Failures show in `tagwarden_sync_runs_total{result}`
and `tagwarden_mirror_last_result{result}`. A mirror that never becomes Ready shows in
`tagwarden_mirror_ready{reason}` (0). Alert on a stalled mirror with
`time() - tagwarden_mirror_last_success_timestamp_seconds > 3 * tagwarden_mirror_schedule_max_gap_seconds`.

Alerts and dashboard: with `prometheus.rules.enabled` the chart ships a
PrometheusRule and with `prometheus.dashboard.enabled` a Grafana dashboard
ConfigMap, see [alerts.md](alerts.md). The ServiceMonitor sets
`honorLabels: true`: the metrics carry the mirror's namespace in the label
`namespace`, which Prometheus would otherwise rename to `exported_namespace`.
Annotation or pod scraping needs `honor_labels` too.

### Reconcile concurrency

Owner: platform. `1`. The manager reconciles one `ArtifactMirror` at a
time. Raise it when a cold start or a target change takes too long with
many mirrors. It applies to the `ArtifactMirror` controller only; the other
controllers always run one worker. Measurements and memory sizing:
[sizing.md](sizing.md).

```yaml
# Helm chart values.yaml
manager:
  maxConcurrentReconciles: 4        # <- ArtifactMirrors reconciled at once
```

### Sync Job concurrency limit

Owner: platform. Off: every sync Job starts when its CronJob fires, so
mirrors with the same schedule start together. A cap bounds the Jobs that
run at once, to protect the proxy, upstream rate limits and the target
registry. Two caps exist, both optional. When both are set, both apply.

- Global: chart `manager.maxRunningJobs`, rendered as `--max-running-jobs`.
  A good start is 20.
- Per registry: ClusterMirrorTarget `spec.limits.maxRunningJobs`. It counts
  the Jobs of every target on the same registry. When several targets of a
  registry set it, the smallest value applies.

```yaml
# Helm chart values.yaml
manager:
  maxRunningJobs: 20                # <- global cap, 0 means no cap
```

```yaml
apiVersion: mirror.tagwarden.dev/v1
kind: ClusterMirrorTarget
metadata: {name: registry}
spec:
  registry: registry.example.internal
  credentialsSecretRef: {name: registry-push}
  allowedSources: [docker.io]
  projects:
    - {name: mirror, namespaceSelector: {}}
  limits:
    maxRunningJobs: 5               # <- at most 5 Jobs at once on this registry
```

A Job over a cap is created suspended and waits. The manager resumes the
oldest waiting Job first as soon as a slot is free, and a registry at its
cap does not hold back Jobs of other registries. Waiting does not count
against the one hour Job deadline. The mirror shows condition
`SyncQueued=True` with reason `ConcurrencyLimit` and records a `SyncQueued`
Event; a [sync-now](#sync-now) request says that its Job is waiting.

With a cap, the manager is on the sync path: while it has no leader, waiting
Jobs do not start. Run two replicas ([High availability](#high-availability))
when you set one. Without a cap the sync Jobs do not depend on the manager.

Check:

```sh
kubectl -n tagwarden-system get jobs -l tagwarden.dev/mirror \
  -o custom-columns=NAME:.metadata.name,SUSPENDED:.spec.suspend,ADMITTED:.metadata.annotations.tagwarden\.dev/admitted
kubectl -n team-a get artifactmirror ingress-nginx -o jsonpath='{.status.conditions[?(@.type=="SyncQueued")].message}'
```

Metrics: `tagwarden_sync_jobs_running`, `tagwarden_sync_jobs_waiting` and
`tagwarden_sync_queue_wait_seconds` ([metrics.md](metrics.md)). Sizing:
[sizing.md](sizing.md). Removing a cap re-renders the CronJobs without
suspend, and Jobs that already wait are resumed. Downgrading with caps set:
[upgrade.md](upgrade.md#downgrade-with-a-job-cap).
Design: [design/sync-job-admission.md](design/sync-job-admission.md).

### Argo CD integration

Owner: platform. Off. A **Sync now** button and health checks come from
an `argocd-cm` snippet. Sync Jobs show in the app tree with:

```yaml
# Helm chart values.yaml
argocd:
  tracking: inherit                 # <- show sync Jobs in the mirror's app
```

More: [argocd.md](argocd.md).

### Sync Job retention

Owner: platform. Finished sync Jobs are kept for one day, at most 3
successful and 3 failed per mirror. Change the retention for all mirrors with:

```yaml
# Helm chart values.yaml
syncJob:
  ttlSecondsAfterFinished: 7200     # <- minimum 3600
  successfulJobsHistoryLimit: 2     # <- minimum 2
  failedJobsHistoryLimit: 5         # <- minimum 2
```

Mirror status is read from finished Jobs, so a Job removed before the
controller applied its result loses that result. That is why the chart
rejects lower values. Changes apply to Jobs created afterwards; existing Jobs keep their TTL. Check with `kubectl get cronjob -n tagwarden-system -o yaml`.
The Job `backoffLimit` (2) stays fixed: the status messages quote it.

### RBAC helper roles

Owner: platform. Off. Chart `rbac.helpers.enabled: true` installs admin, editor and viewer
ClusterRoles for the Tagwarden CRDs. They never grant the exception
approver role.

### High availability

Owner: platform. Off: one replica, leader election on. With two replicas one
pod is the leader and the other takes over when the leader stops.

```yaml
# Helm chart values.yaml
manager:
  replicas: 2                       # <- second replica waits as follower
  podDisruptionBudget:
    enabled: true                   # <- keeps one pod during node drains
```

Check: `kubectl -n tagwarden-system get lease 7cfdf066.tagwarden.dev`
names the leader. The Trivy server has no budget: it runs one replica.
More: [install.md, Run two replicas](install.md#run-two-replicas).
