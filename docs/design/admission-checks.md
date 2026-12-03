# Admission versus controller checks

Tagwarden has no validating webhook. A check runs at admission only when
CEL in the CRD schema can express it within the cost budget. Every other
check stays in the controller (or the sync Job), which reports it as a
condition reason and an Event, and `TagwardenMirrorNotReady` fires on it.
The controller re-checks everything that CEL checks, so admission is a
faster error message, not the only guard.

Why no webhook: it needs serving certificates, a CA bundle patched into
the CRDs (Argo CD sees that as drift), and a running manager for every
read and write of the CRs.

## Decision table

| Check | Where | Decision | Why |
|-------|-------|----------|-----|
| Project listed, namespace selector, repository override, allowedSources, onTagMutation allow list, reserved project, maxMirrorsPerNamespace, keepLatest and explicit tag limits, minSyncInterval vs schedule, path conflict | controller | controller | Needs the ClusterMirrorTarget or other objects. A ValidatingAdmissionPolicy cannot pick its param from a field of the object. |
| HelmRepo source with a cloud identity in `sourceCredentials` | controller | controller | Cross-object. |
| `VerificationUnsupported` (entry without a method for the type) | controller | controller | Cross-object. |
| Tag regex compile and RE2 program cap, semver constraint parse | controller | controller | CEL has no regex compile or program size; the RE2 cap is Go. |
| Cron schedule parse (beyond the CEL shape check) | controller | controller | Needs the cron parser. |
| Target path is a valid repository | controller | controller | Go parser; the CEL patterns already reject most bad input. |
| cosign PEM keys (type, size), `subjectRegExp` compile and cap | target controller | controller | Go crypto and RE2. |
| Duplicate entries after folding (case, Docker Hub names) in `sourceCredentials`, `sourceCABundles`, `sourceVerification`; `AmbiguousAllowedSources` | target controller | controller | O(n^2) folding exceeds a sane CEL cost at 50 to 100 items. The list-map keys already reject exact duplicates. |
| Secrets exist and parse (dockerconfigjson, PEM CA, keyring, trusted root) | target controller | controller | Other objects. |
| `maxExceptionDuration` of a VulnerabilityException | exception controller | controller | Cross-object. |
| `approvedBy` equals the requester | chart VAP (opt-in) | VAP, unchanged | Needs `request.userInfo`. |
| ECR registry region equals `workloadIdentity.aws.region` (target `registry` with `auth.awsWorkloadIdentity`, and each `sourceCredentials` entry with `awsWorkloadIdentity`) | sync Job only | CEL (new) | Single object. Runs only when `workloadIdentity.aws` is set; a missing identity stays a controller condition. |
| `requiredPlatforms` with HelmRepo; Report on helmProvenance entries; keyless needs trustedRoot | CEL | CEL | Already done. |

## Rules for new CEL rules

- Kubernetes 1.33 or later: CRD validation ratcheting is GA. A new or
  tightened rule does not block updates of other fields on objects that
  violated it before. Ratcheting is per schema node: a rule on `spec`
  runs again as soon as any field under `spec` changes, so only updates
  outside that node (metadata, finalizers, status) are exempt. Put a rule
  on the smallest node that holds all the fields it reads. Every new rule
  has an envtest case for this.
- No `oldSelf` transition rules unless the rule is about transitions.
- The message names the field and the fix.
- Every list and string under a rule has `MaxItems` or `MaxLength`. The
  API server rejects a CRD over the cost budget, so applying the CRDs to
  an envtest API server is the budget check.

## Condition and reason naming

The constants live in `api/v1alpha1/conditions.go`. Values never change:
alerts, dashboards and scripts match on them.

- UpperCamelCase, no spaces, at most 64 characters.
- One string has one meaning across all condition types.
- A True condition carries the positive state (`Ready`, `Verified`,
  `Attached`); a False one carries the cause (`SourceNotAllowed`), not the
  effect.
- Event reasons may differ from condition reasons (`ExceptionExpired` for
  the condition reason `Expired`). Both are stable.
- Clients must ignore reasons they do not know.

Every condition carries `observedGeneration`. `status.observedGeneration`
exists on all three kinds.
