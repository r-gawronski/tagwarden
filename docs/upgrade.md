# Upgrade

Tagwarden is below 1.0. Read the changelog before every
upgrade, and upgrade one release at a time when you can. What stays stable
between releases, and for how long, is in
[Compatibility and support policy](compatibility.md).

## Before you upgrade

1. Read the sections of [CHANGELOG.md](../CHANGELOG.md) between your version
   and the target. Each release section opens with **Breaking changes** when
   there are any. Every breaking entry says what to do. Then read **API**
   (CRD fields added, removed or tightened) and **Chart** (values added,
   renamed or required).
2. Compare your values with the new defaults:

   ```sh
   helm -n tagwarden-system get values tagwarden -o yaml > values.yaml
   helm show values oci://ghcr.io/r-gawronski/charts/tagwarden --version <new> > new-defaults.yaml
   helm diff upgrade tagwarden oci://ghcr.io/r-gawronski/charts/tagwarden \
     --version <new> -n tagwarden-system -f values.yaml   # needs the helm-diff plugin
   ```

   `values.schema.json` rejects unknown keys, so a removed or renamed value
   fails the upgrade at once instead of being ignored.
3. Make sure every mirror is healthy, so you can tell new problems from old
   ones (see [After the upgrade](#after-the-upgrade)):

   ```sh
   kubectl get artifactmirror -A
   kubectl get clustermirrortarget
   ```

4. Optional: verify the chart signature
   ([Verify a release](design/release.md#signatures-and-sbom)).

## Upgrade the chart

```sh
helm upgrade tagwarden oci://ghcr.io/r-gawronski/charts/tagwarden \
  --version <new> --namespace tagwarden-system -f values.yaml
```

Reuse your values file. Avoid `--reuse-values`: it replaces the new chart's
defaults with the old release's values, so keys the new chart adds are
missing. `--reset-then-reuse-values` (Helm 3.14 and later) is the safe
alternative.

### CRDs are chart templates

The CRDs ship as templates, not in the `crds/` directory, so `helm upgrade`
updates them with the chart. Helm applies them before the manager Deployment
is rolled. They carry `helm.sh/resource-policy: keep` while `crd.keep` is
`true` (the default), so `helm uninstall` leaves them, and every mirror and
target, in the cluster.

- Set `crd.enabled: false` only when you manage the CRDs yourself. Then apply
  the new CRDs before the chart, from the same version (for example
  `kubectl apply --server-side -f config/crd/bases` in the source tree at
  that tag). With old CRDs the API server drops the new fields.
- A new schema can tighten validation. Existing objects that no longer pass
  stay in the cluster; the next update of such an object is rejected until
  you fix it. The changelog names these cases under Breaking changes.

### Mirrors and targets from chart values

If you create `targets` and `mirrors` from chart values, the chart renders
them only when the cluster already serves the API
`mirror.tagwarden.dev/v1`. On the first install the CRDs are not served
yet, so they are skipped. Run `helm upgrade` a second time to create them
([Install](install.md#helm-recommended)). A normal upgrade does not need
this. GitOps tools that render with the cluster's API versions converge on
the next sync. `helm template` without a cluster needs
`--api-versions mirror.tagwarden.dev/v1`.

With Helm 4 and `--wait`, the upgrade also waits for targets and mirrors to be
Ready. A target with a missing Secret times the upgrade out. See also
[Helm 4 panics with `--wait`](install.md#helm-4-panics-with---wait).

### What changes on the cluster

- The manager Deployment is replaced with a rolling update. With one replica
  there is a short gap with no reconcile, with two replicas the other pod
  takes the lease ([Run two replicas](install.md#run-two-replicas)). Running
  sync Jobs are not touched. They finish with the image they started with.
- The manager renders the sync CronJobs. A new release can change the
  rendered CronJob (image, arguments, environment, security context). The
  operator updates a CronJob on its first reconcile when the render changed; new Jobs use the
  new `--sync-image`, so the sync image and the manager stay on the same
  version. Do not set `manager.args` `--sync-image` to another version.
- A mirror's status is read from finished Jobs. If you shorten the Job
  retention in the same upgrade, results can be lost
  ([Sync Job retention](features.md#sync-job-retention)).
- The Trivy server, when enabled, restarts if its image tag, token or
  configuration changed. Its token Secret is kept across upgrades.
  GitOps installs must set `trivy.token.existingSecret`.

### Kustomize installs

`make deploy IMG=<registry>/tagwarden:<tag>` applies the CRDs and the manager
again. Run `make install` first for new CRDs. There is no kept policy: the
CRDs stay until you run `make uninstall`.

## After the upgrade

```sh
kubectl -n tagwarden-system rollout status deploy/tagwarden-controller-manager
kubectl -n tagwarden-system logs deploy/tagwarden-controller-manager --tail=50
kubectl get artifactmirror -A
kubectl get clustermirrortarget
```

Check in this order:

1. **Manager.** The rollout finishes, the pod is `Ready`, the log has no
   repeating errors. With two replicas, one pod holds the lease:
   `kubectl -n tagwarden-system get lease 7cfdf066.tagwarden.dev -o jsonpath='{.spec.holderIdentity}'`.
2. **Targets.** Every `ClusterMirrorTarget` is `Ready=True`. With the gate on,
   `ScannerReady` and `VulnerabilityDBReady` are `True` within a minute.
   A new Trivy client with an old server gives `VersionMismatch`
   ([Troubleshooting](troubleshooting.md#target-scannerready-and-vulnerabilitydbready)).
3. **Mirrors.** `Ready=True` everywhere. A mirror that turned `Ready=False`
   after the upgrade usually names a rule that became stricter; the reason
   and message say which ([Troubleshooting](troubleshooting.md#readyfalse-on-a-mirror)).
4. **One real run.** Start a sync now on one mirror and watch it end
   `Synced` ([Sync now](troubleshooting.md#sync-now)). The sync Job runs the
   new image, so this proves the new manager, Job and registry path together.
5. **Metrics.** The manager exports its series again after the restart.
   Counters restart from zero, which `increase()` and `rate()` handle. Check
   `up`, `leader_election_master_status` and
   `tagwarden_mirror_last_result` ([Metrics](metrics.md)). The per-mirror
   series are created when the mirror is reconciled, so they are complete a
   few minutes after the start on large installs.
6. **Alerts.** None of the Tagwarden alerts fires after the first schedule
   of each mirror has passed ([Alerts](alerts.md)).
   `TagwardenNoRecentSuccess` waits `noSuccessRuns` schedule gaps, so it is
   quiet for a while after a restart.

If a new chart adds alert rules or dashboards, they are off until you set
`prometheus.rules.enabled` or `prometheus.dashboard.enabled`.

## Versions and the API

- The API group is `mirror.tagwarden.dev`, the version `v1`; `v1alpha1` is served and deprecated, with the same schema. Before
  1.0 a minor release (`0.x`) may change the API in ways that need an edit
  of your manifests. Such a change is a breaking change in the changelog and
  carries a `BREAKING CHANGE:` note that says what to do. Patch releases aim to
  avoid it.
- Release candidates (`-rc.N`) are published as pre-releases for early
  testing. The final release has the same code as its last candidate.
  Do not run a release candidate on a cluster you cannot roll back.
- Kubernetes: the minimum version is in [Install](install.md). A release
  can raise it; the changelog says so
  ([policy](compatibility.md#kubernetes-versions)).
- The sync image and the manager image have the same version. The chart sets
  both from `appVersion`.

## Storage version

From 1.0.0 the CRDs serve `v1alpha1` and `v1`, and `v1` is the stored
version. Shortly after the upgrade the manager rewrites every mirror, target
and exception in `v1`, then records it in the CRD's `status.storedVersions`.
Only the leader does this, at 20 writes per second, and it needs no action.
It changes the `resourceVersion` of every object once and nothing else. Check
it with:

```sh
kubectl get crd artifactmirrors.mirror.tagwarden.dev \
  -o jsonpath='{.status.storedVersions}'
```

`["v1alpha1","v1"]` becomes `["v1"]` once all three CRDs are done. The metric
`tagwarden_storage_migration_done{kind}` is 1 per kind when it is. If it stays
at 0, the manager log says why (`Storage migration failed` with the object
name, or `Waiting for the CRD to store v1` when the CRDs were not applied yet),
and the manager tries again every 10 minutes. See
[troubleshooting](troubleshooting.md#storedversions-still-lists-v1alpha1).

Right after the upgrade, kubectl may still pick `v1alpha1` from its discovery
cache and print the deprecation warning on a plain `kubectl get artifactmirror`.
The objects are the same either way. The cache refreshes on its own within
hours; to refresh it now, run `kubectl api-resources` or remove
`~/.kube/cache/discovery`. Change the `apiVersion` of your manifests and GitOps
sources to `mirror.tagwarden.dev/v1`.

Rollback inside 1.x works. Downgrade from 1.x to 0.x is not supported: once an
object is stored as `v1`, the API server refuses the 0.x CRD, which has no
`v1`. Before the upgrade to 1.0.0, save your objects:

```sh
kubectl get artifactmirror -A -o yaml > mirrors-backup.yaml
kubectl get clustermirrortarget,vulnerabilityexception -o yaml > targets-backup.yaml
```

You can skip minor versions within 1.x. The upgrade test covers the previous
release to the new one only.

## Roll back

Rollback is cheap when nothing in the new release changed the API.

```sh
helm -n tagwarden-system history tagwarden
helm -n tagwarden-system rollback tagwarden <revision>
```

What to know:

- `helm rollback` re-applies the old CRD templates, and the API server prunes
  on every decode, including reads from etcd. Spec and status fields the old
  schema does not know vanish from `kubectl get` at once. etcd keeps them
  until the object's next write (a finalizer update, a status update by the
  old manager, an Argo CD sync), which makes the loss permanent. Keep a copy
  of every manifest that uses a new field and re-apply it after you roll
  forward again.
- Known fields and new condition reasons stay, because reasons are free
  strings. Status fields the old schema does not know are lost like spec
  fields.
- A new enum value, or a value outside a tightened bound, in a field the old
  schema knows is not pruned, it is rejected: every write of that object
  fails validation. The old manager's status updates and finalizer removal
  then fail in a loop until you edit the object. The changelog's Breaking
  changes name such fields; change them before you roll back. The value can also sit in
  status; fix it there with `kubectl edit --subresource=status`.
- Helm sends the CRDs first, so for a few seconds the old schema is served
  while the new manager pod still runs. Errors in its log during that time
  are expected.
- Jobs that the new manager created keep running with their image. CronJobs
  are rendered again by the old manager.
- Tags the new release copied or pruned stay as they are on the target. A
  rollback does not undo registry changes. Prune never deletes digests, only
  tags, so the content is still there.

If the upgrade failed halfway (`helm status` says `failed`), run
`helm rollback` to the last good revision, then read the failed release's
notes and try again after fixing the cause.

### Jobs that wait during an upgrade

With a Job cap, a scheduled Job that waits during an upgrade is replaced
by the next tick. A sync-now or re-scan Job is kept and runs the old sync
image, so it may fail once as `ConfigRejected`. Request it again.

### Downgrade with a Job cap

A release without the Job cap has no admitter. Jobs that wait under a cap
stay suspended, and the CronJob policy `Forbid` then blocks the mirror's
next runs. Before you roll back to such a release:

1. Remove the caps: `manager.maxRunningJobs: 0` and `limits.maxRunningJobs`
   on every target.
2. Wait until no Job waits: `tagwarden_sync_jobs_waiting` is 0, or
   `kubectl -n tagwarden-system get jobs -l tagwarden.dev/mirror -o jsonpath='{range .items[?(@.spec.suspend==true)]}{.metadata.name}{"\n"}{end}'`
   prints nothing.
3. Roll back.

If Jobs are still suspended after the rollback, delete them. The next
schedule tick creates new ones:

```sh
kubectl -n tagwarden-system get jobs -l tagwarden.dev/mirror -o json \
  | jq -r '.items[] | select(.spec.suspend==true) | .metadata.name' \
  | xargs -r kubectl -n tagwarden-system delete job
```

## Uninstall and reinstall

`helm uninstall` keeps the CRDs, targets and mirrors
([Uninstall](install.md#uninstall)). A reinstall under the same release name
and namespace adopts them. Delete mirrors while the operator runs, so their
finalizer can remove the CronJobs.
