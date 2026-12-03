# Concurrency limit for sync Jobs

Phase 5 of threat model T10. Line references are to a853174.

## Goal

Cap the sync Jobs that run at once, globally and per target registry.
Jobs over a cap wait instead of failing, and the mirror says why. The
default keeps today's behaviour.

## Configuration

| Cap | Where | Default |
|-----|-------|---------|
| Global | Manager flag `--max-running-jobs`, chart `manager.maxRunningJobs` | `0`, no cap |
| Per registry | `ClusterMirrorTarget.spec.limits.maxRunningJobs` (`*int32`, Minimum 1, optional, no default) | none |

The per-registry cap counts every Job of every target whose registry has
the same `registryKey` (artifactmirror_controller.go:461). Targets on one
registry share it. When several of them set the field, the smallest value
wins, like `WeakerTargetOnRegistry` for SBOMs. The new field is optional
with no default, so it is additive in v1alpha1 and existing objects do not
change.

Decision: the default is off. A cap puts the manager on the
sync path: while it is down or has no leader, waiting Jobs do not start.
A default cap would also re-render every CronJob on upgrade. The docs
recommend a value (for example 20) next to the proxy sizing in
`docs/sizing.md`.

## Mechanism

A cap is a counter across mirrors. The ArtifactMirror controller runs N
workers (TW-11), so two workers could both see `cap - 1` and both start a
Job. Admission therefore lives in a separate controller with 1 worker.

1. Rendering. `renderCronJob` (render.go:340) sets
   `jobTemplate.spec.suspend: true` when a cap applies to the mirror: the
   global flag is set or any target on its registry sets
   `maxRunningJobs`. With no cap the template is byte for byte as today
   (golden tests). `jobFrom` (syncnow.go:163) copies the template, so
   sync-now (syncnow.go:148) and re-scan Jobs (rescan.go:119) inherit
   `suspend`. The existing target watch (artifactmirror_controller.go:645)
   already re-renders every mirror on the registry when one target
   changes. Add `jobTemplate.spec.suspend` to the drift check next to
   `securityDrift` (render.go:636), since the checksum guard alone does
   not revert hand edits.
2. Admitter. New file `internal/controller/admission.go`, a controller
   named `jobadmission`, `MaxConcurrentReconciles: 1`, leader-only (the
   controller-runtime default). It watches Jobs and CronJobs in the
   operator namespace (label `tagwarden.dev/mirror`) and
   ClusterMirrorTargets, and maps every event to one fixed queue key, so
   one pass decides for all registries. A pass:
   - Lists Jobs through `APIReader`, like syncnow.go:105 and rescan.go:96,
     so it sees Jobs it admitted a moment ago and Jobs the CronJob
     controller just created. One LIST per pass; the single key coalesces
     bursts.
   - Running: not finished (`finished`, status.go:338), not deleting,
     `spec.suspend` false. This includes Jobs created before the cap.
   - Waiting: not finished, not deleting, `spec.suspend` true and no
     `tagwarden.dev/admitted` annotation. A Job someone suspends by hand
     after admission is neither, so the admitter never resumes it.
   - Orders waiting Jobs oldest first by creation time, then name. A
     waiting Job whose registry is at its cap is skipped; younger Jobs of
     other registries still go.
   - Admits with one merge patch: `spec.suspend: false` plus
     `tagwarden.dev/admitted: <RFC3339 time>`.
   - Deletes a waiting Job (UID precondition, background propagation)
     whose owning CronJob is gone or suspended, or, for a scheduled Job,
     whose sync container image differs from the CronJob template (an
     operator upgrade while it waited). The next tick creates a fresh
     one. A sync-now or re-scan Job is not replaced for an image change,
     since nothing would create it again.
   - Requeues after 1 minute while Jobs wait, as a safety net. Job
     completion events do the real work.
3. Each mirror has at most one waiting Job: `Forbid` (render.go:476)
   skips ticks while a Job is active, and sync-now and re-scans already
   wait while a Job of the mirror runs (syncnow.go:127, rescan.go:107).
   Oldest first is therefore a round robin over mirrors: no mirror waits
   more than one round. Per-namespace fairness is not needed beyond
   `maxMirrorsPerNamespace`.

## Kubernetes Job semantics

Checked in k8s.io/api v0.37.2 batch/v1 types.go:444-450 and 574-580:

- A Job created suspended gets no `status.startTime` until it is resumed.
  `activeDeadlineSeconds` (render.go:484) counts from `startTime`, so
  waiting does not use up the one-hour deadline.
- CronJob `Forbid` counts a suspended Job as active. A waiting Job skips
  the next ticks, which is the backpressure we want. The CronJob
  controller logs `JobAlreadyActive` as it does today for a long run.
- `startingDeadlineSeconds: 300` (render.go:477) bounds when the CronJob
  controller may create a Job, not when the Job starts. After a wait, a
  tick missed in the last 5 minutes runs once, as today.
- Unfinished Jobs have no TTL and do not count against history limits.

Existing timers already count from the right place:

- TW-8 duration (status.go:145) uses `status.startTime`, so queue time is
  not in `tagwarden_sync_duration_seconds`.
- The scanner start timeout uses the pod creation time
  (scannerstart.go:72); pods exist only after admission.
- Gate `judgedAt` (status.go:203) uses `startTime`.
- `minSyncInterval` for sync-now uses `startTime` when set.

## Status, Events, metrics

- Mirror condition `SyncQueued`, set by the ArtifactMirror reconcile from
  its own Jobs (safe under N workers): `True`, reason `ConcurrencyLimit`,
  message "Job <ns>/<name> waits for a free slot (global limit N,
  registry <r> limit M)". The reconcile removes the condition when no Job
  of the mirror waits, so status stays small in the common case.
- Normal Event `SyncQueued` on the mirror when the condition turns True.
- A deferred sync-now says "Job <ns>/<name> is waiting for a free slot"
  instead of "is running" (syncnow.go:127).
- Gauges `tagwarden_sync_jobs_running{registry}` and
  `tagwarden_sync_jobs_waiting{registry}`, set by each admitter pass
  (`registry` = `registryKey`, or `unknown` for a Job whose target is
  gone). Histogram `tagwarden_sync_queue_wait_seconds{registry}` from
  creation to admission. The gauges exist only on the leader (TW-9
  aggregates with `max`).
- TW-9 follow-up: alert `TagwardenSyncJobsQueued` when
  `tagwarden_sync_jobs_waiting > 0` for 1h.

## Upgrade, downgrade, failover

- Upgrade with defaults: nothing changes. Setting a cap re-renders the
  CronJobs it covers; running Jobs count as running.
- Removing a cap re-renders the templates unsuspended. Jobs already
  waiting are admitted on the next pass, since the admitter always runs.
- Downgrade to a version without the admitter leaves waiting Jobs
  suspended, and `Forbid` then blocks their CronJobs. `docs/upgrade.md`
  says: remove the caps, wait until no Job waits, then downgrade, or
  delete suspended Jobs with the documented `kubectl` command.
- Failover: the admitter keeps no state outside the API server. The new
  leader rebuilds the counts on its first pass. With
  `LeaderElectionReleaseOnCancel` (TW-10) the old leader stops first.

## Tests

- Unit table test for the pure decision `admit(jobs, targets, global)`:
  global cap, per-registry min across targets, two targets on one
  registry, oldest first and name tie-break, a capped registry not
  blocking others, legacy unsuspended Jobs counted, hand-suspended
  admitted Jobs ignored, unknown target counted globally only.
- Golden: no cap renders as today; a cap adds only `suspend: true`.
- envtest (no Job or CronJob controller there): create suspended Jobs
  directly, set caps, assert that exactly the N oldest are admitted; set
  one Job `Complete` through the status subresource, assert the next one
  is admitted. A suspended CronJob gets its waiting Job deleted. The
  mirror shows `SyncQueued` and loses it on admission.
- e2e (kind): a target with `maxRunningJobs: 1` and two mirrors. Request
  sync-now on both. Expect a `SyncQueued` Event on one mirror, both
  `Synced`, and the second Job's `admitted` time not before the first
  Job's completion time.

## Threat model

T10 mitigation adds: "Running sync Jobs are capped globally (manager flag
`--max-running-jobs`) and per target registry
(`spec.limits.maxRunningJobs`, smallest value of the targets on the
registry). Over a cap, Jobs are created suspended and wait; a
single-worker admitter resumes the oldest first. Waiting does not count
against `activeDeadlineSeconds`. The mirror reports `SyncQueued`. With a
cap the manager is on the sync path: Jobs wait while it has no leader."
Phase column: "5: concurrency limits, done".

## Docs

`docs/features.md` (flag, field, condition, Event, metrics),
`docs/metrics.md`, `docs/helm-values.md`, `docs/sizing.md`,
`docs/upgrade.md` (downgrade note), `docs/troubleshooting.md`
("my Job is suspended").
