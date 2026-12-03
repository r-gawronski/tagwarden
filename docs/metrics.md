# Metrics

The manager serves Prometheus metrics on port 8443 over HTTPS with
authentication and authorization (`metrics.enabled`, `metrics.secure`). The
chart can add a ServiceMonitor, alert rules and a dashboard
([Alerts and dashboard](alerts.md)). How to switch it on:
[features.md](features.md#metrics).

This page is the reference for every series. The sync Jobs export nothing;
the manager derives the series from Job results and object status.

## Scrape requirements

- Mirror metrics carry the mirror's namespace in the label `namespace`.
  Scrape with `honorLabels: true` (the chart's ServiceMonitor does), or
  Prometheus renames the label to `exported_namespace` and the alerts match
  nothing.
- Only the leader serves the Tagwarden series. With two replicas
  ([Run two replicas](install.md#run-two-replicas)) the standby exports the
  controller-runtime series only. After a leader change the new leader
  starts its counters at zero. Use `increase()` and `rate()`, and aggregate
  with `max by` or `sum by` when you query across replicas.
- After a restart, `sync_runs_total`, `last_success`, `last_result` and
  `max_gap` are set again when each mirror is reconciled, within a few
  minutes, in a large install later ([Sizing](sizing.md)).
  `selected_tags`, `tags_copied_total` and `last_duration` are absent until
  each mirror's next sync.

## Per mirror

Labels are `namespace` and `mirror` (the ArtifactMirror name) unless noted.
Series are removed when the ArtifactMirror is deleted.

| Metric | Type | Extra labels | Meaning |
|---|---|---|---|
| `tagwarden_sync_runs_total` | counter | `result` | Finished sync Jobs by result: `Synced`, `Truncated`, `NoTagsSelected`, `SyncFailed`, `ConfigRejected`, `Crashed`, `DBStale`, `VersionMismatch`. The five from `SyncFailed` on are failures. Re-scans are not counted. A Job is counted once, after its result is saved to the status. |
| `tagwarden_sync_last_duration_seconds` | gauge | | Seconds the last sync Job took, start to finish. |
| `tagwarden_sync_tags_copied_total` | counter | | Tags a sync Job copied to the target, from its report. Tags already current are not counted. There is no bytes metric, the report carries no byte count. |
| `tagwarden_mirror_selected_tags` | gauge | | Tags the last sync selected. 0 means the filters matched nothing (`NoTagsSelected`). |
| `tagwarden_mirror_last_success_timestamp_seconds` | gauge | | `status.lastSuccessfulSyncTime` as Unix time. |
| `tagwarden_mirror_last_result` | gauge | `result` | 1 on the one series whose `result` is the reason of the `Synced` condition of the last sync. A new result replaces the old series. Alerts match on this state instead of counter changes. |
| `tagwarden_mirror_ready` | gauge | `reason` | 1 while the `Ready` condition is True, 0 otherwise. `reason` is the reason of that condition. One series per mirror: a new reason replaces the old series. Unlike the sync series it exists for a mirror that never syncs, so an alert can cover `LimitExceeded` or `TargetConflict`. |
| `tagwarden_mirror_schedule_max_gap_seconds` | gauge | | Longest gap between two runs of the cron schedule in the next 400 days. Use it to scale a "no success for N runs" alert. |

When each series appears and goes away:

| Metric | Appears | Absent when |
|---|---|---|
| `tagwarden_sync_runs_total` | all 8 results at 0 when the mirror is first reconciled, so `increase()` sees the first failure | mirror deleted |
| `tagwarden_sync_last_duration_seconds`, `tagwarden_sync_tags_copied_total` | after the first finished sync, and again after the next sync following a restart | mirror deleted |
| `tagwarden_mirror_selected_tags` | after the first finished sync that reported a selection, and again only after the next sync following a restart | mirror deleted |
| `tagwarden_mirror_last_success_timestamp_seconds` | after the first success | mirror suspended, deleted |
| `tagwarden_mirror_last_result` | after the first finished sync, and on every reconcile after a restart | mirror suspended, deleted, or the last reason is not one of the results above |
| `tagwarden_mirror_ready` | after the first reconcile that sets the `Ready` condition | mirror deleted. Kept while suspended |
| `tagwarden_mirror_schedule_max_gap_seconds` | after the first reconcile | mirror suspended, deleted, an invalid schedule, or a schedule that runs once in 400 days |

A suspended mirror loses `last_success`, `last_result` and `max_gap` on
purpose, so no alert fires for a mirror that is meant to be quiet. Its
counters and `last_duration` stay.

## Per target

Label `target` is the ClusterMirrorTarget name.

| Metric | Type | Extra labels | Meaning |
|---|---|---|---|
| `tagwarden_sync_duration_seconds` | histogram | | Start to finish of sync Jobs that started, per target. Buckets: 10, 30, 60, 120, 300, 600, 1200, 1800, 2700, 3600 s. 3600 s is the Job deadline. There is no mirror label, to keep the series count down. |
| `tagwarden_vulnerability_gate_unscanned` | gauge | | 1 while the target has the vulnerability gate on and no usable scanner configuration: its generated mirrors are copied unscanned (`onScanError: Report`) or not at all (`Block`). |
| `tagwarden_sbom_not_configured` | gauge | | 1 while the target has an SBOM policy (`PreferUpstream` or `Generate`) and no generator image and version. |
| `tagwarden_scanner_start_failures_total` | counter | `reason` | Gated sync Jobs deleted because the scanner sidecar did not start. `reason` is the waiting reason of the sidecar: `ErrImagePull`, `ImagePullBackOff`, `InvalidImageName`, `CreateContainerConfigError`, `CrashLoopBackOff`. Nothing is copied by such a run. |
| `tagwarden_sbom_failures_total` | counter | `reason`, `published` | Tags whose SBOM could not be generated, attached or found. `reason`: `GenerationFailed`, `TooLarge`, `AttachFailed`, `SigningFailed`, `Missing`. `published` is `false` when the policy kept the tag off the target. |
| `tagwarden_signature_verification_failures_total` | counter | `reason` | Tags whose cosign signature did not verify, as reported by sync Jobs. `reason`: `NoSignature`, `IdentityMismatch`, `InvalidSignature`, `NoTimestamp`, `TrustedRootExpired`. Counted on every run that reports the tag. |
| `tagwarden_trusted_root_not_after_timestamp_seconds` | gauge | | Unix time of `spec.trustedRoot.notAfter` for a target with keyless policies. Alert before it passes: keyless verification then fails. |

The two gauges exist only while they are 1, and go away when the problem is
fixed or the target is deleted. The histogram is removed with the target.
The two counters appear with their first increment and stay until the manager
restarts.

## Sync Job admission

Set by the admitter on the leader, per pass. Label `registry` is the target
registry host, or `unknown` for a Job whose target is gone. They report
without a cap too: `running` then counts every Job that runs.

| Metric | Type | Meaning |
|---|---|---|
| `tagwarden_sync_jobs_running` | gauge | Sync Jobs that hold a slot: not finished, not suspended. |
| `tagwarden_sync_jobs_waiting` | gauge | Sync Jobs that wait for a free slot under a concurrency cap ([features](features.md#sync-job-concurrency-limit)). |
| `tagwarden_sync_queue_wait_seconds` | histogram | Creation of a Job to its admission, by the leader that admitted it. Buckets: 1, 10, 30, 60, 300, 900, 1800, 3600, 7200, 21600 s. Start to finish is `tagwarden_sync_duration_seconds`: waiting is not part of it. |

The gauges exist only on the leader. Aggregate them with `max`, not `sum`,
so a leader change does not double count.

## Storage migration

Set by the leader while it rewrites stored objects in API version `v1`
([upgrade](upgrade.md#storage-version)). Label `kind` is `ArtifactMirror`,
`ClusterMirrorTarget` or `VulnerabilityException`.

| Metric | Type | Meaning |
|---|---|---|
| `tagwarden_storage_migration_done` | gauge | 1 when every stored object of the kind was rewritten and the CRD's `status.storedVersions` is `["v1"]`, 0 until then. Aggregate with `max`. |

## Cardinality

- Per mirror: 14 series. That is 8 `sync_runs_total` results, plus
  `last_result`, `tags_copied`, `last_success`, `last_duration`,
  `max_gap` and `selected_tags`. `last_result` holds one series at a time.
- Per target: 13 histogram series (10 buckets, `+Inf`, sum and count), plus
  the failure counters for the reasons that occurred.
- Per registry: 2 gauge series and 13 histogram series.
- 1,000 mirrors give about 14,000 series. No label comes from user input
  other than the namespace, the mirror name and the target name. Source
  registries, tags and digests are never labels.

## Controller-runtime metrics

The manager also exports the standard controller-runtime and client-go
series. These are the ones worth watching:

| Metric | What it tells you |
|---|---|
| `leader_election_master_status{name}` | 1 on the pod that holds the lease, 0 on a standby. Exactly one pod should report 1. The alert `TagwardenOperatorDown` fires when none does ([Alerts](alerts.md#tagwardenoperatordown)). |
| `workqueue_depth{name}` | Objects waiting to be reconciled, per controller. It should return to 0 after a burst. A queue that stays high means reconciles are slower than changes: see `manager.maxConcurrentReconciles` in [Sizing](sizing.md). |
| `workqueue_queue_duration_seconds{name}` | How long an object waits before a worker takes it. |
| `workqueue_work_duration_seconds{name}` | How long a reconcile takes. |
| `workqueue_retries_total{name}` | Retries after an error. A steady rise points to a failing reconcile; check the manager log. |
| `controller_runtime_reconcile_total{controller,result}` | Reconciles by result: `success`, `error`, `requeue`, `requeue_after`. |
| `controller_runtime_reconcile_errors_total{controller}` | Reconcile errors. Status update conflicts are retried and not counted; other API conflicts are. |
| `controller_runtime_reconcile_time_seconds{controller}` | Reconcile duration histogram. |
| `controller_runtime_active_workers{controller}` | Workers busy right now. At the value of `controller_runtime_max_concurrent_reconciles` for long periods, add workers. |
| `rest_client_requests_total{code,method}` | Calls to the Kubernetes API, by status code. |
| `process_resident_memory_bytes`, `go_goroutines` | Memory and goroutines of the manager. |

The controller names are `artifactmirror`, `clustermirrortarget`,
`vulnerabilityexception` and `automirror`.

## Useful queries

```promql
# Mirrors whose last sync failed.
max by (namespace, mirror) (tagwarden_mirror_last_result{result=~"SyncFailed|Crashed|ConfigRejected|DBStale|VersionMismatch"}) == 1

# Mirrors that missed three schedule gaps.
time() - tagwarden_mirror_last_success_timestamp_seconds > 3 * tagwarden_mirror_schedule_max_gap_seconds

# Failed runs in the last day.
sum by (namespace, mirror) (increase(tagwarden_sync_runs_total{result=~"SyncFailed|Crashed|ConfigRejected|DBStale|VersionMismatch"}[1d]))

# 95th percentile sync duration per target.
histogram_quantile(0.95, sum by (le, target) (rate(tagwarden_sync_duration_seconds_bucket[1d])))

# Is a pod the leader?
max(leader_election_master_status) == 1
```

Alerts built on these series: [alerts.md](alerts.md). What a result or reason
means and how to fix it: [troubleshooting.md](troubleshooting.md).
