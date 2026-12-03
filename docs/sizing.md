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
so expect a spread of about 2x between runs.

| Mirrors | Workers | Cold start to all Ready | CPU time, cold start (upper bound) | Target change, half the mirrors re-queued |
| --- | --- | --- | --- | --- |
| 1000 | 1 | 5.6 s | 2.7 s | 0.5 s |
| 1000 | 4 | 2.9 s | 3.0 s | 0.8 s |
| 1000 | 8 | 3.0 s | 3.0 s | 0.3 s |
| 2000 | 1 | 9.0 s | 5.7 s | 1.0 s |
| 2000 | 4 | 5.1 s | 7.2 s | 0.5 s |
| 2000 | 8 | 4.1 s | 6.9 s | 0.3 s |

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

| Mirrors | Live heap after cold start | Peak resident set in the test |
| --- | --- | --- |
| 1000 | 29 MiB | 105 to 136 MiB |
| 2000 | 52 MiB | 153 to 190 MiB |

The live heap is about 6 MiB plus 24 KiB per mirror. The peak resident
set is an upper bound: it includes the test process that creates the
mirrors, and the Go garbage collector lets the heap grow to twice the live
size before it collects. On a k3s cluster with 82 mirrors the manager
showed a 13 MiB heap and a 42 MiB working set.

A second replica (see `manager.replicas`) holds the same caches, so it
needs the same memory. The Pod cache of Auto-mirror depends on the pods in
the cluster, not on the mirror count.

## Recommendations

| Mirrors | `manager.maxConcurrentReconciles` | `manager.resources.limits.memory` |
| --- | --- | --- |
| up to 500 | `1` (default) | `128Mi` (default) |
| 500 to 1000 | `4` | `192Mi` |
| 1000 to 2000 | `4` | `320Mi` |
| more than 2000 | `4` to `8`, measure first | five times the live heap |

- The memory limit is about five times the live heap, so the garbage
  collector has room. Set the request to the live heap.
- The default limit of 128Mi stays: it covers a few hundred mirrors with
  room to spare, and most installs have tens.
- To make the collector work before the container is killed, set
  `GOMEMLIMIT` to about 80 percent of the limit:

```yaml
# Helm chart values.yaml
manager:
  maxConcurrentReconciles: 4        # <- ArtifactMirrors reconciled at once
  env:
    - name: POD_NAMESPACE
      valueFrom:
        fieldRef:
          fieldPath: metadata.namespace
    - name: GOMEMLIMIT              # <- 80 percent of the memory limit
      value: 150MiB
  resources:
    limits:
      memory: 192Mi
    requests:
      memory: 64Mi
```

- More workers help until the API server is the limit. Eight workers were
  not faster than four in the cold start. The manager sets no client-side
  rate limit, so each worker can have one request in flight and the API
  server's priority and fairness settings are the only brake.
- `manager.maxConcurrentReconciles` applies to the `ArtifactMirror`
  controller only. Mirrors only read each other through the cache (path
  owner, `maxMirrorsPerNamespace`, prune holds), so any number of workers
  gives the same result. The Auto-mirror controller counts mirrors before
  it creates one and always runs one worker.
- Mirrors with the same `schedule` start their Jobs at the same minute.
  Spread the schedules when many mirrors share a registry.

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
