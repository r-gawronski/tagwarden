# Supported Kubernetes versions

Tagwarden supports Kubernetes **1.33 to 1.37**. The chart enforces the
floor with `kubeVersion: ">=1.33.0-0"`. The `-0` suffix lets distro
versions such as `v1.34.4+k3s1` or `v1.33.0-eks-abc` match; Helm refuses
a plain `>=1.33.0` for them.

| Version | Tested in CI |
| --- | --- |
| 1.33 (oldest) | upgrade e2e on every pull request; full e2e on pull requests with the `e2e` label, on pushes to main and weekly |
| 1.34 to 1.36 | not tested, expected to work |
| 1.37 (newest) | full e2e on pull requests with the `e2e` label, on pushes to main and weekly; envtest on every pull request |

Versions newer than the newest tested one are not blocked by the chart.
They are supported once the matrix moves up.

## Why 1.33

The CRDs rely on CRD validation ratcheting, which is generally available in
1.33: an object that breaks a newly added CEL rule or length bound can still
be updated in unrelated fields. Without it, such an object fails validation
on every update, including the metadata-only update that removes the
controller's finalizer, so deletes can hang on 1.30 to 1.32. This is the rule in the
[compatibility policy](compatibility.md#kubernetes-versions). Everything
else the chart and operator need is older:

| Feature | Used for | GA or default since |
| --- | --- | --- |
| CRD validation rules (CEL), `quantity()` library | `x-kubernetes-validations` in all CRDs | 1.29 (1.28 for `quantity()`) |
| `ValidatingAdmissionPolicy` v1 | optional `approvedBy` policy of `VulnerabilityException` | 1.30 |
| Native sidecar (`restartPolicy: Always` on an init container) | Trivy scanner next to the sync container | GA 1.33 |
| Job `podFailurePolicy` | sync Jobs fail at once on a permanent error | 1.31 |
| `PodDisruptionBudget`, `NetworkPolicy`, CronJob `suspend`, Job TTL | HA, isolation, mirror suspend, history | long GA |

The upper end follows the newest version the repository builds against:
`k8s.io/*` and controller-runtime in `go.mod`, the envtest binaries
(`make test` derives them from `k8s.io/api`) and the newest kind node image.

Raising the floor is a minor release with a release note, never a patch.

## How the matrix is maintained

Whenever the pinned kind version in `go.mod` changes, or a new Kubernetes
minor ships:

1. Take the node image of the newest minor from the release notes of the
   kind version in `go.mod`. Use the form
   `kindest/node:vX.Y.Z@sha256:<digest>`. For the oldest minor, take the
   newest kind release whose notes list it; older minors drop out of newer
   kind releases.
2. Update `KIND_NODE_IMAGE_OLDEST` in the `Makefile` (the only copy of the
   oldest digest; the upgrade e2e and the oldest matrix leg both use it), and
   the newest `node-image` and the `k8s` labels in the matrix of
   `.github/workflows/test-e2e.yaml`.
3. Update the range above, `kubeVersion` in `dist/chart/Chart.yaml` and the
   requirement in [install](install.md#requirements) if the floor moved.
4. Check that `go.mod` (`k8s.io/api`) moved with the newest minor so that
   envtest runs the same version.

`make test-e2e` uses the oldest image by default and keeps its kubeconfig
under `bin/`, so it never changes your current context. Run the newest version
with:

```sh
KIND_NODE_IMAGE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5 make test-e2e
```

Envtest runs one version, the newest. The e2e legs run the same API server
code on the oldest version, including CRD validation and the admission
policy, so a second envtest version would repeat that coverage.
