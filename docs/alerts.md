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
tags, and the gate and SBOM counters.

## Alerts

All alerts carry `severity: warning` and a `runbook_url` that points here.

### TagwardenSyncFailing

A mirror had a failed sync (`SyncFailed`, `Crashed`, `ConfigRejected`,
`DBStale` or `VersionMismatch`) and no other result within
`prometheus.rules.failureWindow`. It also covers a mirror that never
succeeded, which has no last-success series.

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

The last sync selected zero tags. Compare the include, exclude and semver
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

## Tests

`make chart-check` downloads a pinned promtool, verifies its checksum and runs
`test/chart/rules_test.yaml` against the rendered rule.
