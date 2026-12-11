# Alerts and dashboard

The chart can ship a PrometheusRule and a Grafana dashboard. Both are off by
default and independent of the ServiceMonitor.

```yaml
# Helm chart values.yaml
prometheus:
  enabled: true                     # ServiceMonitor
  rules: {enabled: true, labels: {release: prometheus}}
  dashboard: {enabled: true}        # label grafana_dashboard: "1"
```

Values: [helm-values.md](helm-values.md). Metrics: [features.md](features.md#metrics).

## Scrape requirements

- The metrics label the mirror's namespace as `namespace`. The ServiceMonitor
  sets `honorLabels: true`. If you scrape by annotation or pod discovery, set
  `honor_labels: true` as well. Without it the label becomes
  `exported_namespace` and the rules and dashboard match nothing.
- Only the leader pod serves the mirror metrics, and counters restart on a
  leader change. The rules aggregate with `max by` and `sum by` so two
  replicas and restarts fold together.

## Dashboard

The ConfigMap holds one dashboard, `Tagwarden`. The Grafana sidecar loads it
by the label in `prometheus.dashboard.labels`. Use `annotations` for a folder.
The data source is a variable. Panels: sync results over time, failing
mirrors, time since last success (seconds and in schedule gaps), duration per
target (heatmap and p95), last duration per mirror, tags copied, selected
tags, the gate and SBOM counters, mirror state (not Ready, last result), the
sync Job queue (running, waiting, p95 wait), signature verification failures
and trusted root expiry, and storage migration.

## Alerts

All alerts carry `severity: warning` and a `runbook_url` that points here.

### TagwardenSyncFailing

The last sync of a mirror ended in a failure (`SyncFailed`, `Crashed`,
`ConfigRejected`, `DBStale` or `VersionMismatch`, from
`tagwarden_mirror_last_result`). The alert reads state, not counter changes:
it groups by mirror, so a changing failure reason does not restart the wait. The result is the reason of the mirror's `Synced` condition. It fires for a mirror that never succeeded, survives restarts and leader
changes, and clears with the next run that does not fail. Suspended mirrors
are not reported.

Look at `kubectl describe artifactmirror <name>` (condition `Synced`, its
reason names the failure) and the logs of the last sync Job. `ConfigRejected`
means the Job refused its configuration, `DBStale` and `VersionMismatch` mean
the scanner database or version check failed.

### TagwardenNoRecentSuccess

The time since the last success is more than `noSuccessRuns` times the longest
gap of the mirror's cron schedule (`tagwarden_mirror_schedule_max_gap_seconds`).
Using the longest gap keeps irregular schedules such as weekdays only from
firing early. Suspended mirrors are not reported. Check whether Jobs run at
all (`kubectl get cronjob,job`), whether the CronJob is blocked by a running
Job, and the Events of the mirror.

### TagwardenNoTagsSelected

The last sync selected zero tags (`tagwarden_mirror_last_result` is `NoTagsSelected`). Compare the include, exclude and semver
filters of the mirror with the tags in the source repository.

### TagwardenVulnerabilityGateUnscanned

A target has the vulnerability gate on but no usable scanner configuration.
Mirrors are copied unscanned (`onScanError: Report`) or not at all (`Block`).
Configure the scanner on the target or enable the chart's Trivy server.

### TagwardenScannerStartFailures

Gated sync Jobs were deleted because the scanner sidecar did not start. The
`reason` label is the waiting reason of the sidecar, for example
`ImagePullBackOff` or `CrashLoopBackOff`. Nothing is copied by those runs.

### TagwardenSBOMFailures

Tags whose SBOM could not be generated, attached or found. The `reason` label
names the failure. With `published="false"` the tag was not published because
the policy requires an SBOM.

### TagwardenSBOMNotConfigured

A target has an SBOM policy (`PreferUpstream` or `Generate`) but no generator
image. Set `spec.sbom.generator` on the target or enable `trivy` in the chart.

### TagwardenMirrorNotReady

The `Ready` condition of a mirror has been False for 30 minutes
(`tagwarden_mirror_ready` is 0). The `reason` label is the reason of that
condition. Such a mirror creates no sync Job, so it has no sync series and the
other alerts do not see it. Suspended mirrors are reported too, by their
condition.

Run `kubectl describe artifactmirror <name>`: the message of `Ready` says what
to change. Common reasons: `LimitExceeded` (the spec is over a limit of the
target), `TargetConflict` (another mirror writes the same repository),
`TargetNotReady` (see the target's conditions), `SecretNotFound`,
`InvalidSpec`, `ProjectNotAllowed`, `SourceNotAllowed`. The alert clears when
the mirror is Ready again or is deleted. A change of reason starts the 30
minutes again, because `reason` is a label of the alert.

### TagwardenSyncJobsQueued

At least one sync Job of a target registry has been queued for a free slot
without a break for an hour (`tagwarden_sync_jobs_waiting` above 0 the whole
time). It does not mean every Job waited an hour: Jobs may come and go, as
long as the queue never empties. Either the concurrency cap
(`--max-running-jobs`, `limits.maxRunningJobs`) is too low for the schedules,
or the admitter is stuck. Compare `tagwarden_sync_jobs_running` with the cap.
If the running Jobs sit at the cap, raise it or spread the schedules. If
fewer Jobs run than the cap allows, check the leader's logs and that exactly
one pod holds the Lease. See [sync-job-admission](design/sync-job-admission.md)
and the `SyncQueued` condition of the waiting mirrors.

### TagwardenSignatureVerificationFailures

`tagwarden_signature_verification_failures_total` grew in the last hour for a
target and reason. Tags whose cosign signature did not verify are not copied.
The `reason` label is one of `NoSignature`, `IdentityMismatch`,
`InvalidSignature`, `NoTimestamp` and `TrustedRootExpired`. Compare it with
`spec.sourceVerification` of the target and the Job logs. Like the scanner and
SBOM alerts it also fires for a series that did not exist an hour ago.

### TagwardenTrustedRootExpiring

The trusted root of a target (`spec.trustedRoot.notAfter`) passes in less than
`prometheus.rules.trustedRootExpiryDays` days (14 by default). After that
keyless verification fails with `TrustedRootExpired`. Replace the trusted root
before the date. The alert keeps firing after the date has passed.

### TagwardenOperatorDown

No Tagwarden pod is scraped, or none holds the leader lease
(`leader_election_master_status`), for 10 minutes. Every other alert needs
series the operator exports, so this one covers the operator being gone.
It is rendered only when the ServiceMonitor is on (`prometheus.enabled`),
because other scrapers label the namespace differently. Check the Deployment,
its pods and the Lease `7cfdf066.tagwarden.dev` in the release namespace.

## Series that appear on first use

After an operator restart `last_success`, `last_result`, `max_gap` and the
target gauges return with the startup reconcile. `selected_tags` and the
counters wait for the next sync, so alerts built on them stay quiet until
then.

`tagwarden_scanner_start_failures_total` and `tagwarden_sbom_failures_total`
get a series only on the first failure, and a restart starts it again. Their
alerts therefore also fire for a series that did not exist an hour ago.

## Tests

`make chart-check` downloads a pinned promtool, verifies its checksum and runs
`test/chart/rules_test.yaml` against the rendered rule.
