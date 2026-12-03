# Sizing

How much the manager costs when it looks after many `ArtifactMirror`
objects, and which chart values to change for it. The numbers come from
`make test-scale`; run it yourself to check them on your hardware.

Sync Jobs are separate pods with their own requests and limits. This page
covers the manager Deployment only.

## What scales with the number of mirrors

Every mirror owns one CronJob and one ConfigMap in the operator
namespace. The manager caches mirrors, CronJobs and ConfigMaps, so memory
grows with the mirror count. The cost of a restart or a target change
grows with it too, because every mirror is reconciled again.

A manager that has nothing to change writes nothing: after a restart with
2000 unchanged mirrors the test counted zero create, update, patch and
delete requests. The caches fill through 9 to 10 watch streams and the
manager sends two get requests.

Cold start and target changes are bound by API writes. Each new mirror
costs four requests: create ConfigMap, create CronJob, add the finalizer,
update the status.

## Measurements

Test setup: envtest (kube-apiserver and etcd on the same machine, no
CronJob controller), 50 namespaces, 5 targets on 2 registries, every tenth
mirror sharing the target path of the one before it. `make test-scale`
runs 1000 and 2000 mirrors with 1, 4 and 8 workers, one process per run.
Figures are from one Apple M-series laptop that was also doing other work,
so expect a spread of about 2x between runs. The manager runs without
client-side rate limit, like the production binary.

| Mirrors | Workers | Cold start to all Ready | CPU time, cold start (upper bound) | Target change, half the mirrors re-queued |
| --- | --- | --- | --- | --- |
| 1000 | 1 | 5.6 s | 2.7 s | 0.5 s |
| 1000 | 4 | 3.0 s | 2.7 s | 0.3 s |
| 1000 | 8 | 1.9 s | 2.7 s | 0.3 s |
| 2000 | 1 | 9.0 s | 5.7 s | 1.0 s |
| 2000 | 4 | 4.4 s | 6.3 s | 0.5 s |
| 2000 | 8 | 4.1 s | 6.6 s | 0.3 s |

- A single reconcile takes about 2.5 to 5 ms at the median and up to
  25 ms at the 99th percentile. The envtest API server has no network
  latency, so this is close to the CPU cost alone.
- On a real cluster each write waits for the API server. The cold start
  takes about `4 x mirrors x write latency / workers`. At 20 ms per write,
  2000 mirrors take about 160 s with one worker and 40 s with four.
- One cold start needs about 3 ms of CPU per mirror. The default CPU limit
  of 500m is enough; the request of 10m covers the idle manager.
- One change to a target re-queues every mirror on the same registry. The
  manager writes only the CronJobs and ConfigMaps whose content changed:
  about 100 for 1000 mirrors and 200 for 2000, the mirrors of that target.
- The queue duration histogram stops at 10 s, so its 99th percentile in
  the test output is capped there. Use the cold start time instead.

### Memory

In the envtest run the live heap after the cold start was 29 MiB at 1000
mirrors and 52 MiB at 2000, about 6 MiB plus 24 KiB per mirror.

### Memory in a cluster

Measured in a kind cluster (one node, Kubernetes v1.37.0, Docker Desktop with 10 CPUs, Apple
silicon), the chart installed from source with default resources, mirrors
created `suspend: true` so no Jobs run. Working set is what the kubelet
reports for the manager container (`crictl stats`, sampled every second).
Cold start means the manager starts with all mirrors already present.

| Mirrors | Workers | Cold start to all Ready | Peak, cold start | Steady state | Peak, target change |
| --- | --- | --- | --- | --- | --- |
| 1000 | 1 | 24 s | 59 MiB | 64 MiB | 64 MiB |
| 1000 | 4 | 25 s | 72 MiB | 80 MiB | 81 MiB |
| 2000 | 1 | 35 s | 100 MiB | 102 MiB | 104 MiB |
| 2000 | 4 | 33 s | 100 MiB | 99 MiB | 119 MiB |

- Steady state is the first minute after every mirror was Ready. The target
  change was one `allowedSources` entry on a target that half the mirrors
  use.
- The working set is about 28 MiB plus 36 KiB per mirror. It is larger than
  the live heap of the envtest run because it also holds heap the garbage
  collector has not returned yet.
- Four workers did not make the cold start faster here: the API server
  and the manager share one machine, so the run is limited by the API
  server's CPU. More workers used up to 16 MiB more memory at 1000 mirrors.
- No container was OOM killed or restarted. At 2000 mirrors the highest
  value, 119 MiB, was 93 percent of the 128Mi limit.

A second replica (see `manager.replicas`) holds the same caches, so it
needs the same memory. The Pod cache of Auto-mirror depends on the pods in
the cluster, not on the mirror count.

## Recommendations

| Mirrors | `manager.resources.limits.memory` | `manager.maxConcurrentReconciles` |
| --- | --- | --- |
| up to 1000 | `128Mi` (default, peak 81 MiB measured) | `1` (default) |
| 1000 to 2000 | `192Mi` | `1`, or `4` when the API server is slow |
| more than 2000 | 1.5 times (28 MiB + 36 KiB per mirror) | measure first |

- The default memory limit of 128Mi stays. It holds up to 1000 mirrors
  with at least 37 percent headroom. At 2000 mirrors the peak reached 93
  percent, so raise the limit there. Most installs have tens of mirrors.
- Set the memory request near the steady state value.

```yaml
# Helm chart values.yaml
manager:
  maxConcurrentReconciles: 4        # <- ArtifactMirrors reconciled at once
  resources:
    limits:
      memory: 192Mi
    requests:
      memory: 128Mi
```

- More workers help only while the API server has spare capacity. In the
  envtest run, eight workers gained little over four at 2000 mirrors. The manager sets no client-side
  rate limit, so each worker can have one request in flight and the API
  server's priority and fairness settings are the only brake.
- `manager.maxConcurrentReconciles` applies to the `ArtifactMirror`
  controller only. Mirrors only read each other through the cache (path
  owner, `maxMirrorsPerNamespace`, prune holds), so any number of workers
  converges to the same result. The Auto-mirror controller counts mirrors before
  it creates one and always runs one worker.
- Mirrors with the same `schedule` start their Jobs at the same minute.
  Spread the schedules, or cap the Jobs that run at once. A starting value
  is `manager.maxRunningJobs: 20`; set `spec.limits.maxRunningJobs` on a
  target to protect a slower registry. Jobs over the cap wait, so a cap
  trades latency for load. It puts the manager on the sync path: with no
  leader, waiting Jobs do not start, so run two replicas. See
  [Sync Job concurrency limit](features.md#sync-job-concurrency-limit).

## Run the test

```sh
make test-scale                                        # 1000 and 2000 mirrors, 1, 4 and 8 workers
make test-scale SCALE_MIRRORS="500" SCALE_WORKERS="4"  # one run
```

The test needs envtest binaries (`make setup-envtest` downloads them) and
takes a few minutes. It is not part of `make test`. Each run prints, in
order:

1. Cold start: time until every mirror is Ready, reconcile latency, API
   requests by verb, live heap, peak resident set, CPU time.
2. Target change: time until the re-queued mirrors are reconciled, and the
   writes it caused.
3. Restart without changes: the writes must be zero, or the test fails.

It does not run sync Jobs, the vulnerability gate or the Auto-mirror
controller. `SCALE_SUSPEND=true` creates the mirrors suspended.
