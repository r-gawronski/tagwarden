# Troubleshooting

Find the symptom, read the cause, run the check, apply the fix. Sections
follow what you see: a condition reason in `kubectl get` or `describe`, an
Event, or a pod Event on a workload that uses auto-mirror.

## Where to look first

```sh
# A mirror: Ready, Synced and the gate conditions, plus Events at the end.
kubectl -n <ns> describe artifactmirror <name>
kubectl -n <ns> get artifactmirror <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'

# A target.
kubectl describe clustermirrortarget <name>

# Operator log (the leader pod does the work).
kubectl -n tagwarden-system logs deploy/tagwarden-controller-manager
```

Which condition to read:

| You see | Look at |
|---|---|
| `Ready=False` | [Ready=False on a mirror](#readyfalse-on-a-mirror). Nothing is scheduled until it is fixed. |
| `Ready=True`, `Synced=False` | [Synced=False](#syncedfalse). The CronJob exists, the last run failed. |
| `Ready=True`, no `Synced` yet | The first run has not finished. See [No Job runs](#no-job-runs). |
| `VulnerabilityGate=False`, `SBOM=False` | [Vulnerability gate](#vulnerability-gate-and-scanner), [SBOM](#sbom). |
| A pod Warning Event | [Auto-mirror pod Events](#auto-mirror-pod-events). |

Every condition message names the object and field to change. Events repeat
the message of a condition when its reason changes, so
`kubectl get events --field-selector involvedObject.name=<name>` shows the
history. Events expire after an hour by default; conditions stay.

### Find the sync Job and its log

Sync Jobs live in the operator namespace (`tagwarden-system` by default) and
are named after the mirror's namespace and name.

```sh
kubectl -n tagwarden-system get jobs --sort-by=.metadata.creationTimestamp | grep <mirror-name>
kubectl -n tagwarden-system logs job/<job> -c sync
kubectl -n tagwarden-system get pods -l job-name=<job>
```

The `sync` container writes one JSON line per tag (see
[Audit log](features.md#audit-log)). Finished Jobs are removed after the
retention in [Sync Job retention](features.md#sync-job-retention); if the Job is
gone, the condition message still holds the summary of the run. A Job that
carries the annotation `tagwarden.dev/trigger: manual` came from sync now,
`rescan` from a re-scan.

## Ready=False on a mirror

The reason names the check that refused the mirror. The operator removes the
CronJob of a refused mirror, so a mirror that turns `Ready=False` stops
syncing at once.

### TargetNotReady

The `ClusterMirrorTarget` in `spec.targetRef` does not exist or is not
`Ready`.

```sh
kubectl get clustermirrortarget
kubectl describe clustermirrortarget <targetRef>
```

Fix the name, create the target, or fix the target
([target reasons](#target-readyfalse)).

### ProjectNotAllowed

The project in `spec.target.project` is not listed in the target, or its
`namespaceSelector` does not match the mirror's namespace.

```sh
kubectl get clustermirrortarget <t> -o jsonpath='{.spec.projects}'
kubectl get namespace <ns> --show-labels
```

Use a listed project, label the namespace, or add the project to the target.
See [Projects and namespace access](features.md#projects-and-namespace-access).

### RepositoryOverrideNotAllowed

`spec.target.repository` is set but the project does not allow overrides.
Remove the field to use the default path in the message, or set
`allowRepositoryOverride` on the project.

### SourceNotAllowed

The source registry is not in `allowedSources`, or the host is an IP address
in `deniedCIDRs` (the chart sets the pod and service ranges). The message
names the registry or the address.

Add the registry to the target, or use another source. Do not remove a CIDR
from `deniedCIDRs` to make a private address work; that opens the cluster
network to sync pods. See [Allowed sources](features.md#allowed-sources).

### TagMutationPolicyNotAllowed

The mirror sets `spec.onTagMutation` to a value the target does not permit.
Remove the field from the mirror, or add the value to
`policy.allowedOnTagMutation` of the target. The message names both.

### InvalidSpec

The spec passed the CRD schema but a check the schema cannot express failed.
The message says which: an invalid `tags` filter, a cron expression that does
not parse, a target repository that is not a valid name, a `HelmRepo` source
with a cloud identity in `sourceCredentials`, or a CronJob the API server
rejects. Fix the field named in
the message.

### ScheduleTooFrequent

The schedule runs more often than `limits.minSyncInterval` of the target
(default 1 hour). The message shows the schedule, the smallest gap and the
limit.

```sh
kubectl get clustermirrortarget <t> -o jsonpath='{.spec.limits.minSyncInterval}'
```

Slow the schedule down, or ask the platform owner to lower the limit. The
check uses the shortest gap of the schedule, so `0,5 * * * *` counts as 5
minutes even though it also has a long gap.

### LimitExceeded

One of the target's limits is used up. The message names it:

| Message starts with | Limit on the target | Default |
|---|---|---|
| `tags.keepLatest N exceeds maxKeepLatest` | `limits.maxKeepLatest` | 20 |
| `tags.tags has N entries, more than maxExplicitTags` | `limits.maxExplicitTags` | 50 |
| `maxMirrorsPerNamespace N ... is used up by older ArtifactMirrors` | `limits.maxMirrorsPerNamespace` | 50 |

The last one is by age: the oldest mirrors of the namespace that use the
target keep working, newer ones are refused. Delete a mirror you do not need
or raise the limit. See [Limits](features.md#limits).

### TargetConflict

Another mirror already owns the target repository with a different source.
The oldest authorized mirror of a repository wins. Mirrors with the same
source may share it. The message names the owner as `namespace/name`. A
`HelmRepo` source is a different source from an `Image` or `HelmOCI` source
with the same host and path; `Image` and `HelmOCI` of one source share.

```sh
kubectl get artifactmirror -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,SRC:.spec.source.repository,PROJECT:.spec.target.project,REPO:.spec.target.repository
```

Set `spec.target.repository` on one of the two (see
[Custom target path](features.md#custom-target-path)), or delete the
unwanted mirror. The operator rechecks the refused mirror every few minutes,
so it recovers when the owner goes away.

### ProjectReservedForAutoMirror

The project is reserved for generated mirrors because the target's
vulnerability gate can block. A user mirror there could skip the gate. Use
another project for your own mirrors.

### OwnershipConflict

A CronJob or ConfigMap in the operator namespace has the name this mirror
needs but belongs to another mirror (its annotations
`tagwarden.dev/mirror-namespace` and `tagwarden.dev/mirror-name` say which).
This happens after a hand-made object, or a hash collision, which is very
unlikely. The operator will not overwrite it.

```sh
kubectl -n tagwarden-system get cronjob,configmap -l tagwarden.dev/mirror -o wide
kubectl -n tagwarden-system get cronjob <name> -o jsonpath='{.metadata.annotations}'
```

Delete the stray object if it is yours, or rename the mirror.

### ScannerUnavailable (on Ready)

The target has the vulnerability gate on and cannot supply a scanner, so a
gated image mirror cannot be rendered. See
[Vulnerability gate and scanner](#vulnerability-gate-and-scanner).

### SBOMNotConfigured (on Ready)

The target has `sbom.required: true` and no generator image. The mirror is
refused, since publishing without an SBOM would break the policy. See
[SBOM](#sbom).

### Ready=True but nothing is mirrored

#### No Job runs

```sh
kubectl -n tagwarden-system get cronjob -l tagwarden.dev/mirror
kubectl -n tagwarden-system describe cronjob <name>
```

Check `spec.suspend` on the mirror (a suspended mirror has no schedule and no
mirror metrics), the CronJob's `LAST SCHEDULE`, and whether a previous Job
still runs (`concurrencyPolicy: Forbid`). Start a run by hand with
[sync now](#sync-now).

### Job stays suspended (SyncQueued)

A mirror with condition `SyncQueued=True`, reason `ConcurrencyLimit`, has a
Job that waits for a free slot under a cap
([Sync Job concurrency limit](features.md#sync-job-concurrency-limit)). The
message names the Job and the caps. The Job is suspended until the manager
resumes it, oldest first.

```sh
kubectl -n tagwarden-system get jobs -l tagwarden.dev/mirror \
  -o custom-columns=NAME:.metadata.name,SUSPENDED:.spec.suspend,ADMITTED:.metadata.annotations.tagwarden\.dev/admitted
```

| Seen | Meaning | What to do |
|---|---|---|
| Suspended, no `admitted` annotation, `tagwarden_sync_jobs_waiting` above 0 | Waiting for a slot. | Nothing. Raise the cap if the wait is too long (`tagwarden_sync_queue_wait_seconds`). |
| Suspended and nothing runs | The manager has no leader (down, or between leader terms), so no Job is resumed. | Restore the manager. Run two replicas. |
| Suspended, has `admitted` | Somebody suspended the Job after admission. The manager does not resume it. | Resume it by hand or delete it. |
| Job deleted, new one appears at the next tick | The mirror was suspended or the operator image changed while the Job waited. | Nothing. |

## Sync now

Set `tagwarden.dev/sync-now` to a new value to start one run
([Sync now](features.md#sync-now)). The result is in
`status.lastSyncRequest`:

```sh
kubectl -n <ns> get artifactmirror <name> -o jsonpath='{.status.lastSyncRequest}'
```

| Result and Event | Meaning | What to do |
|---|---|---|
| `Started`, Event `SyncRequested` (Normal) | A Job was created. The message names it. | Follow its log. |
| `Deferred`, Event `SyncDeferred` (Normal) | A Job of the mirror runs or [waits for a free slot](#job-stays-suspended-syncqueued), or `limits.minSyncInterval` of the target has not passed since the last start. The message gives the time. | Nothing. The request is retried when the Job ends or the interval is over. |
| `Refused`, Event `SyncRefused` (Warning), `ArtifactMirror is suspended` | The mirror is suspended. | Resume it and set a new value. |
| `Refused`, `ArtifactMirror is not Ready: <reason>` | Ready is False. | Fix the reason above, then set a new value. |
| `Refused`, `value already used by Job ...` | The same value was used before. One value is one request. | Set a new value, for example a timestamp. |

Setting the same value again does nothing. Needs `patch` on the mirror.

## Synced=False

The reason is the result of the last finished Job. The message holds counts
(`copied`, `skipped`, `mutated`, `failed`) and the first errors.
`tagwarden_mirror_last_result` exports the reason
([metrics](metrics.md)), and the
[TagwardenSyncFailing](alerts.md#tagwardensyncfailing) alert fires on the
failures.

### Synced and Truncated (Synced=True)

`Synced` is healthy. `Truncated` is healthy too, but the list of synced tags
in the status was cut at its cap; the copy itself finished. Nothing to fix.

### NoTagsSelected

The run finished without error and the filters selected zero tags, so there
is nothing on the target for this mirror. The condition is `False` and the
message counts what each filter removed.

```sh
kubectl -n <ns> get artifactmirror <name> -o jsonpath='{.status.conditions[?(@.type=="Synced")].message}'
```

Example: `no tags selected from 120 listed: 118 removed by tags.include/tags.exclude, 2 prerelease skipped`.
Compare the `include` and `exclude` regular expressions with the real tag
names (`crane ls <registry>/<repo>`), check `semverRange`, and set
`allowPrerelease: true` if the tags are prereleases. `no tags selected: the
source repository lists no tags` means the repository name is wrong or empty.
With explicit `tags.tags` that do not exist upstream you get `TagNotFound`
Events as well.

### TagNotFound (Event only)

Warning Event: `explicit tags not found upstream: ...`. Those entries of
`tags.tags` are not in the source repository. The other tags still sync.
Fix the spelling or remove the entry.

### SyncFailed

At least one tag failed (network, auth, rate limit, digest mismatch, push
denied). Exit code 1 of the sync container. The Job is retried up to 2 times
before it counts as failed.

```sh
kubectl -n tagwarden-system logs job/<job> -c sync | grep -i error
```

Typical causes:

- Target push credential wrong or expired: `401` or `403` on push. See
  [Push credentials](features.md#push-credentials).
- Source needs credentials or a CA: see [Private sources](install.md#private-sources).
- Proxy unreachable or blocking: see [Proxy](features.md#proxy).
- A registry that throttles (429, 503): the run waits and retries within a
  budget, then fails the tag; the next run tries again. See
  [Registry throttling](features.md#registry-throttling).
- Tag mutation refused by the policy `onTagMutation: Fail`: the log names the
  tag and both digests. See [Moving tags](features.md#moving-tags).
- Required platforms missing: see [Required platforms](features.md#required-platforms).

Messages never contain Secret values. The next scheduled run, or a
[sync now](#sync-now), tries again.

### HelmRepo tag failures (SyncFailed)

For a `HelmRepo` mirror the message of a failed tag says why:

- `index entry <chart> <version> has no digest`: the repository's
  `index.yaml` was not made by `helm repo index`. The chart cannot be
  pinned, so it is not mirrored.
- `chart digest mismatch`: the file at the chart URL is not the one the index
  describes. Nothing is pushed.
- `the chart says it is ... the index entry is ...`: `Chart.yaml` inside the
  archive names another chart or version.
- `index.yaml of <url> is larger than 16 MiB` or `is too complex`: the run
  fails. The repository index is too large for the fixed caps.
- `not an https URL`, `credentials in the URL`: the index or a redirect
  names an `http` URL or one with userinfo. Fix the repository.
- `ProvenanceMissing`, `ProvenanceInvalid`, `ProvenanceDigestMismatch`: the
  target has a `sourceVerification` entry for the source and the `.prov`
  does not pass. See [Chart provenance](features.md#chart-provenance). The
  message never contains key material.
- A refused connection or `not allowed` on a chart host: the proxy blocks
  it. See [Classic Helm repositories](install.md#classic-helm-repositories).

### ConfigRejected

The Job refused its configuration before copying (exit code 3). The sync
pod re-checks the spec, the mounted files and every source address; it
refuses what the controller would have refused, and what changed after the
controller looked, for example a source that now resolves into `deniedCIDRs`.
Not retried. The message and the first lines of the log name the check.

### Crashed

The Job ended without a readable result: exit code 2, an unparsable report,
or no terminated `sync` container (the pod was evicted, OOM-killed, the node
went away, or the Job passed its 60 minute deadline). The message gives the
Job reason:

- `DeadlineExceeded`: the run was longer than 60 minutes. Select fewer tags
  (`tags.keepLatest`), or split the mirror.
- `BackoffLimitExceeded`: the pod failed 3 times without writing a result.

```sh
kubectl -n tagwarden-system describe pod -l job-name=<job>
kubectl -n tagwarden-system get events --field-selector involvedObject.name=<pod>
```

Look for `OOMKilled` (the sync container has a fixed 512Mi limit, so select fewer
tags per mirror), `Evicted`, image pull errors for `--sync-image`, and admission webhooks that
reject the pod (Pod Security, Kyverno, resource-quota rules). A pod that is
never created appears as a Job with no pods: `kubectl describe job`.

### Event `Created`

Normal Event: the CronJob of a new mirror was created. Not a problem.

### ArgoCDTrackingMismatch (Event only)

Warning, once per value: the annotation `argocd.argoproj.io/tracking-id` on
the mirror names another object, so Tagwarden does not copy it to the CronJob
(`argocd.tracking: inherit`). See [Argo CD](argocd.md). Remove the stray
annotation or fix the application's tracking method.

### TagPruned (Event only)

Normal Event for each tag a sync deleted from the target with
`tags.prune: true`. The digest stays in the registry. See [Prune](features.md#prune).

### Rescanned and RescanFailed

Condition `Rescanned` (not `Synced`) holds the result of the last periodic
re-scan. `RescanFailed` means the re-scan Job failed; the mirrored tags are
unchanged and `Synced` is not touched. Read the Job log like a sync (Jobs with
the annotation `tagwarden.dev/trigger: rescan`). Event `RescanStarted` is
Normal.

### Pod stays Pending

A sync pod that sits in `Pending` is a cluster matter: quota, no node, a
PVC, or a NetworkPolicy. `kubectl describe pod` says which. If the
scanner sidecar cannot start, see below.

## Vulnerability gate and scanner

Applies to targets with `autoMirror.vulnerabilityGate.enabled` (see
[Vulnerability gate](features.md#vulnerability-gate)).

### Target: ScannerReady and VulnerabilityDBReady

```sh
kubectl get clustermirrortarget <t> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

| Reason | Meaning | Fix |
|---|---|---|
| `NotConfigured` | The gate is on and has no scanner URL, no client image or no version. Metric `tagwarden_vulnerability_gate_unscanned` is 1. | Set `autoMirror.vulnerabilityGate.scanner`, or enable the chart's `trivy` server. |
| `ScannerUnavailable` | The probe failed. The message says why: `unreachable: DNS lookup failed`, `connection refused`, `timeout`, an HTTP status, `address refused` (the URL resolves into `deniedCIDRs`), `redirect refused`, or a TLS error. | Check the URL, the Service and the NetworkPolicy ([network policies](network-policies.md)). The manager must reach the scanner. |
| `VersionMismatch` | The server's Trivy major.minor differs from the client image's. | Align `trivy.image.tag` and the scanner version. |
| `DBStale` (VulnerabilityDBReady) | The server's DB is older than `maxDBAge`, in the future, or missing. | Let the server update its DB, check its egress to the DB repository. |

Probes repeat every minute. The Events `ScannerUnavailable`, `VersionMismatch`
and `DBStale` (Warning) are recorded when the state changes; `ScannerReady`
and `VulnerabilityDBReady` (Normal) when it recovers.

### Mirror: VulnerabilityGate=False

The condition lists tags that were not judged and why (`tags not judged: ...`).
The reason is one of `NotConfigured`, `ScannerUnavailable`, `ScanFailed`,
`DBStale`, `VersionMismatch`. With `onScanError: Block` those tags are not
copied; with `Report` they are copied unscanned. `DBStale` and `VersionMismatch`
end the run as `Synced=False` with that reason (exit 3, not retried): the
platform owner has to act, not the mirror's owner.

`NoPlatforms` as a per-tag scan error means no platform of the tag could be scanned.

### ScannerUnavailable: sidecar did not start

Warning Event on the mirror and its target:
`scanner sidecar did not start (ImagePullBackOff); sync Job deleted, nothing copied`.
After `trivy.scannerStartTimeout` (default 5 minutes) in `Pending` the operator deletes the Job (nothing was copied)
and the CronJob tries again on its next run. The reason in brackets is the
waiting reason of the sidecar:

```sh
kubectl -n tagwarden-system get pods -l tagwarden.dev/mirror -o wide
kubectl -n tagwarden-system describe pod <pod>      # init container "scanner"
```

Fix the image reference (`trivy.image`) and pull secrets, or the config that
gives `CreateContainerConfigError`. The counter
`tagwarden_scanner_start_failures_total` and the alert
[TagwardenScannerStartFailures](alerts.md#tagwardenscannerstartfailures) count these.

### VulnerabilitiesFound, VulnerabilityScanFailed (Events)

Warning, per new tag and digest, at most a few per run. `VulnerabilitiesFound`
says how many findings and whether the tag was `copied` or `blocked`.
`VulnerabilityScanFailed` says the tag could not be scanned. Details are in
`status.findings`. The conditions `VulnerabilitiesFound` (reason `Reported`
or `Blocked`) and `VulnerabilityGate` hold the summary.

```sh
kubectl -n <ns> get artifactmirror <name> -o jsonpath='{.status.findings}' | jq .
```

To accept a finding, create a [VulnerabilityException](features.md#vulnerability-exceptions).
Event `VulnerabilityExceptionApplied` (Normal) shows when one took effect.

### VulnerableTagFound, TagUntagged (re-scan Events)

A periodic re-scan found findings in a tag already on the target.
`TagUntagged` says the tag was deleted from the target (the digest stays);
`VulnerableTagFound` says it stayed. `status.vulnerable` lists them. See
[Re-scan and untag](features.md#re-scan-and-untag).

### Untag on Harbor reports UntagFailed (HTTP 401, 403, 412)

The tag is still on the target. Check `registryFlavor: Harbor` on the
`ClusterMirrorTarget` first. Then read the HTTP code in the message: 401
is a rejected robot secret, 403 means the robot lacks Tag delete on the
named project, 412 means a tag immutability rule matches the tag. The
permission list is in [install, Harbor](install.md#7-harbor).

### VulnerabilityException: Active=False

Reason on the exception, and the Warning Event beside it:

| Reason (Event) | Cause | Fix |
|---|---|---|
| `Expired` (`ExceptionExpired`) | `spec.expires` is in the past. | Create a new exception with a new date, after a review. |
| `TooLong` (`ExceptionTooLong`) | `expires` is further than `maxExceptionDuration` after creation (default 90 days). | Shorten it. |
| `TargetNotFound` (`TargetNotFound`) | `spec.targetRef` names no target. | Fix the name. |

## SBOM

Applies to targets with `spec.sbom` (see [SBOM policy](features.md#sbom-policy)
and the [SBOM guide](sbom.md)).

### Target: SBOMReady

| Reason | Meaning | Fix |
|---|---|---|
| `NotConfigured` | Mode is `PreferUpstream` or `Generate` but there is no generator image and version. Metric `tagwarden_sbom_not_configured` is 1. With `required: true`, image mirrors are refused (`Ready=False`, `SBOMNotConfigured`); otherwise Jobs run without the generator. | Set `spec.sbom.generator`, or enable the chart's `trivy`. |
| `SecretNotFound`, `InvalidSecret` | `sbom.signing` names a Secret that is missing, a key that is not in it, a password key that is not in it, a wrong password, or a key that is not PKCS#8 ECDSA P-256. With `required: true`, image mirrors are refused (`Ready=False`, `SBOMNotConfigured`); otherwise Jobs attach unsigned SBOMs. `status.sbom` is empty. | Fix the Secret in `tagwarden-system`. The message names the Secret and the key, never the content. |
| `WeakerTargetOnRegistry` | Another target on the same registry and project has a weaker SBOM policy, so images could skip the policy through it. | Align the policies or separate the projects. The message names the target. |

### Mirror: SBOM=False

The condition `SBOM` lists tags with `(reason)`. Reasons: `GenerationFailed`,
`TooLarge`, `AttachFailed`, `SigningFailed`, `Missing`. The message says
`not published: ...` for tags the policy kept off the target
(`required: true`), and `published without an SBOM: ...` for tags that were
copied anyway. Event `SBOMFailed` (Warning) is recorded once per tag and
digest; a run with an unpublished tag also ends `Synced=False`. The metric
`tagwarden_sbom_failures_total{reason,published}` counts them and the alert
[TagwardenSBOMFailures](alerts.md#tagwardensbomfailures) fires.

- `GenerationFailed`: Trivy could not read the image. See the `sbom`
  container log of the Job.
- `TooLarge`: the SBOM document is over the fixed size limit, usually a very large image.
- `AttachFailed`, `SigningFailed`: push of the referrer failed. Check the
  target's push permission and that the registry supports OCI 1.1 referrers.
- `Missing`: no SBOM was found or produced for the tag.
- `NotConfigured`: see the target table above.

Like the scanner, an `sbom` sidecar that does not start gives the reason
`GenerationFailed` with `SBOM generator sidecar did not start (...)` and
the Event `ScannerUnavailable`; see [above](#scannerunavailable-sidecar-did-not-start).

## Signature verification

Cosign policy is set on the target (`sourceVerification[].cosign`, see
[features](features.md#signature-verification-cosign)). A mirror whose source
a policy covers gets the condition `SignatureVerified`.

| Where | Reason | Cause | Fix |
|---|---|---|---|
| Mirror `SignatureVerified=False` | `Unverified` | Under `Block`: the tags in the message were not copied and the run failed (`Synced=False`, `SyncFailed`, the Job retries). A tag already on the target stays and is never untagged. | Read the reason in parentheses below. |
| Mirror `SignatureVerified=False` | `Reported` | Under `Report`: the tags failed and were not blocked. | Same reasons. Switch to `Block` when the list is empty. |
| Message, Event, audit line | `NoSignature` | The source has no cosign signature on the digest. Multi-arch images need a signature on the index, not only on the children. The publisher may sign a few minutes after pushing, the next run retries. | Ask the publisher to sign the index digest, or narrow `repositoryPrefix`. |
| Message, Event, audit line | `IdentityMismatch` | A signature is valid but its signer is not listed: another issuer or subject, a key that is not listed, or a certificate signature where the policy lists only keys (or the reverse). | `cosign verify` the digest with `--certificate-identity` and `--certificate-oidc-issuer` to see the real identity, then add it to the policy only if you trust it. |
| Message, Event, audit line | `InvalidSignature` | The signature does not verify, signs another digest, or is malformed. Treat as hostile. | Compare with the publisher. |
| Message, Event, audit line | `NoTimestamp` | A keyless signature has no transparency log entry or signed timestamp the trusted root can verify. | Check that the trusted root matches the Sigstore instance that signed. |
| Message, Event, audit line | `TrustedRootExpired` | A keyless signature needs the trusted root and `spec.trustedRoot.notAfter` has passed. | Refresh the root ([Verify signatures](install.md#verify-signatures)). |
| Mirror `Ready=False` | `VerificationUnsupported` | A policy covers the source but has no method for the mirror's type: `cosign` for Image and HelmOCI, `helmProvenance` for HelmRepo. | Add the method or narrow `repositoryPrefix`. |
| Target `TrustedRootReady=False` | `Expired`, `SecretNotFound`, `InvalidSecret` | The Secret is missing or not a Sigstore trusted root, or `notAfter` passed. The target stays Ready for key-only checks when only `notAfter` passed. | Refresh the Secret and `notAfter` together. |

The audit line of each tag has `signature` with `result` (`verified`,
`unverified`, `reported`), the `reason` and, when verified, the `signer`.
`tagwarden_trusted_root_not_after_timestamp_seconds` lets you alert before
the root expires.

## Target: Ready=False

Reasons on a `ClusterMirrorTarget`. A target that is not Ready makes every
mirror of it `TargetNotReady`.

| Reason | Cause | Fix |
|---|---|---|
| `SecretNotFound` | A referenced Secret is missing from the operator namespace. | Create it in `tagwarden-system` (not the tenant namespace). |
| `InvalidSecret` | Wrong type (`kubernetes.io/dockerconfigjson` for credentials, `kubernetes.io/tls` for mTLS), no `auths` entry for the registry, a CA key without PEM, or a missing key. | The message names the Secret and the key. |
| `InvalidSpec` | Two entries for the same registry (under any Docker Hub name), or a workload identity flag without its settings. | Fix the field in the message. |
| `AmbiguousAllowedSources` | Two `allowedSources` entries map to the same target path. | Make the path segments unique. |
| `InvalidVerificationPolicy` | A `sourceVerification` cosign key is not a public key of an accepted type (ECDSA P-256 or P-384, Ed25519, RSA of 2048 bits or more), or a `subjectRegExp` does not compile or is over the program cap. | The message names the entry. See [Signature verification](#signature-verification). |

Warning Events with the same reasons are recorded when the reason changes.
See [Push credentials](features.md#push-credentials) and
[Private sources](install.md#private-sources).

## Auto-mirror pod Events

Pods annotated with `tagwarden.dev/auto-mirror: <target>` get Events on the
pod that explain what happened to each image. Read them with
`kubectl describe pod <pod>`. A state is recorded once and again only when
it changes.

| Reason | Type | Meaning and fix |
|---|---|---|
| `MirrorRequested` | Normal | A generated mirror (`auto-<hash>`) was created or extended. |
| `AlreadyMirrored` | Normal | A user mirror of the same source and path exists. It is used. |
| `AutoMirrorDisabled` | Warning | The target does not enable `autoMirror`. Ask the platform owner. |
| `MirrorRefused` | Warning | Refused. The message starts with the cause: `TargetNotReady`; `ProjectNotAllowed` (the auto-mirror project does not select this namespace); `QuotaExceeded` (`autoMirror.maxMirrorsPerNamespace`, delete unused generated mirrors); `NameConflict` (a mirror with the generated name is not generated); `ClusterMirrorTarget ... not found`; or a relayed `Ready=False`, SBOM or `Unverified` signature reason from the generated mirror. |
| `TooManyTags` | Warning | The pod uses more tags of one repository than the mirror takes (at most `limits.maxExplicitTags` of the target). The rest are not mirrored. |
| `InvalidImage` | Warning | The image reference does not parse. |
| `DigestOnlyNotSupported` | Warning | `image@sha256:...` with no tag. Add the tag. |
| `ImplicitLatestNotSupported` | Warning | No tag, so `latest` is implied. Name the tag. |
| `SyncFailed` | Warning | The generated mirror's `Synced` is False. The message starts with its reason ([Synced=False](#syncedfalse)). |
| `RescanFailed` | Warning | The last re-scan of the generated mirror failed. |
| `VulnerabilityScanFailed` | Warning | The scanner is not usable or the tag could not be scanned, and the image is mirrored without scan (`onScanError: Report`). |
| `VulnerabilitiesFound` | Warning | The image has findings and was mirrored anyway (`action: Report`). |
| `MirroredImageVulnerable` | Warning | A re-scan found the already mirrored image vulnerable. |

The annotation goes on the pod, not the Deployment: put it in the pod
template.

## Event reference

Every Event reason the operator records, with the section that explains it.
Events use the `events.k8s.io/v1` API; a note is cut at 1024 bytes.

| Object | Reason | Type | See |
|---|---|---|---|
| ArtifactMirror | any `Ready=False` reason, once per change | Warning | [Ready=False](#readyfalse-on-a-mirror) |
| ArtifactMirror | `Created` | Normal | [Created](#event-created) |
| ArtifactMirror | `SyncRequested`, `SyncDeferred`, `SyncRefused` | Normal, Normal, Warning | [Sync now](#sync-now) |
| ArtifactMirror | `SyncQueued` | Normal | [Job stays suspended](#job-stays-suspended-syncqueued) |
| ArtifactMirror | `Synced`, `Truncated`, `Rescanned` | Normal | [Synced](#synced-and-truncated-syncedtrue) |
| ArtifactMirror | `NoTagsSelected`, `SyncFailed`, `ConfigRejected`, `Crashed`, `DBStale`, `VersionMismatch`, `RescanFailed` | Warning | [Synced=False](#syncedfalse) |
| ArtifactMirror | `TagNotFound` | Warning | [TagNotFound](#tagnotfound-event-only) |
| ArtifactMirror | `TagPruned` | Normal | [TagPruned](#tagpruned-event-only) |
| ArtifactMirror | `ArgoCDTrackingMismatch` | Warning | [ArgoCDTrackingMismatch](#argocdtrackingmismatch-event-only) |
| ArtifactMirror | `RescanStarted` | Normal | [Rescanned](#rescanned-and-rescanfailed) |
| ArtifactMirror | `NotConfigured` (gate or SBOM) | Warning | [Gate](#vulnerability-gate-and-scanner), [SBOM](#sbom) |
| ArtifactMirror, ClusterMirrorTarget | `ScannerUnavailable` (sidecar start) | Warning | [sidecar did not start](#scannerunavailable-sidecar-did-not-start) |
| ArtifactMirror | `VulnerabilitiesFound`, `VulnerabilityScanFailed`, `VulnerableTagFound`, `TagUntagged` | Warning | [Gate Events](#vulnerabilitiesfound-vulnerabilityscanfailed-events) |
| ArtifactMirror | `VulnerabilityExceptionApplied` | Normal | [Gate Events](#vulnerabilitiesfound-vulnerabilityscanfailed-events) |
| ArtifactMirror | `SBOMFailed` | Warning | [SBOM](#mirror-sbomfalse) |
| ClusterMirrorTarget | `SecretNotFound`, `InvalidSecret`, `InvalidSpec`, `AmbiguousAllowedSources`, `InvalidVerificationPolicy` | Warning | [Target](#target-readyfalse) |
| ClusterMirrorTarget | `TrustedRootReady` (recovery), `Expired` | Normal, Warning | [Signature verification](#signature-verification) |
| ArtifactMirror | `VerificationUnsupported` (Ready) | Warning | [Signature verification](#signature-verification) |
| ArtifactMirror | `SignatureUnverified` | Warning | [Signature verification](#signature-verification) |
| ClusterMirrorTarget | `ScannerUnavailable`, `VersionMismatch`, `DBStale`, `NotConfigured` | Warning | [Target gate](#target-scannerready-and-vulnerabilitydbready) |
| ClusterMirrorTarget | `ScannerReady`, `VulnerabilityDBReady`, `SBOMReady` | Normal | recovery of the above |
| ClusterMirrorTarget | `NotConfigured`, `WeakerTargetOnRegistry` | Warning | [SBOM target](#target-sbomready) |
| VulnerabilityException | `ExceptionExpired`, `ExceptionTooLong`, `TargetNotFound` | Warning | [Exception](#vulnerabilityexception-activefalse) |
| Pod | see the table | both | [Auto-mirror pod Events](#auto-mirror-pod-events) |

Not listed: the Events Kubernetes itself records on the CronJob and Job. One
is worth knowing: `UnexpectedJob` on a CronJob while a sync-now Job runs is
expected, because the CronJob controller does not track those Jobs.

## Storage migration

### storedVersions still lists v1alpha1

`status.storedVersions` of a Tagwarden CRD lists `v1alpha1` after an upgrade
to 1.x, and `tagwarden_storage_migration_done` is 0. The manager rewrites the
stored objects shortly after the upgrade and retries every 10 minutes
([upgrade](upgrade.md#storage-version)).

```sh
kubectl get crd artifactmirrors.mirror.tagwarden.dev clustermirrortargets.mirror.tagwarden.dev vulnerabilityexceptions.mirror.tagwarden.dev \
  -o custom-columns=NAME:.metadata.name,STORED:.status.storedVersions
kubectl -n tagwarden-system logs deploy/tagwarden-controller-manager | grep -i 'storage'
```

| Log line | Cause | Fix |
|---|---|---|
| `Waiting for the CRD to store v1` | The CRD still has `v1alpha1` as its storage version: the CRDs of this release are not applied yet, for example an Argo CD sync that skipped them. | Apply the CRDs of this release ([install](install.md)). |
| `Storage migration failed` with `forbidden` | The ClusterRole lacks `get` on the three CRDs or `get` and `patch` on their `status`. | Use the chart's ClusterRole of this release. |
| `Storage migration failed` with an object name | Updating that object failed, for example an admission webhook of yours rejects the status update. | Fix the cause. The error text is in the log line. |
| No line at all | This replica is not the leader. | Read the log of the leader pod. |

Do not remove `v1alpha1` from the CRDs while `storedVersions` lists it.

## Still stuck

Collect these before opening an issue. They hold no Secret values.

```sh
kubectl -n <ns> get artifactmirror <name> -o yaml
kubectl get clustermirrortarget <t> -o yaml
kubectl -n tagwarden-system logs deploy/tagwarden-controller-manager --tail=200
kubectl -n tagwarden-system logs job/<job> -c sync
helm -n tagwarden-system list
```

For the operator itself: [metrics](metrics.md), [alerts](alerts.md),
[upgrade](upgrade.md), [sizing](sizing.md).
