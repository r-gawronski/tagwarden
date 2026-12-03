# Compatibility and support policy

This page says what Tagwarden promises to keep stable, for how long, and what
it does when it has to break something. The policy applies from release 1.0.0,
which is the first release that serves the `v1` API. Today (below 1.0) only
`v1alpha1` exists. See [Before 1.0](#before-10) for what applies now.

- [What is covered](#what-is-covered)
- [API levels](#api-levels)
- [Rules within v1](#rules-within-v1)
- [Deprecation](#deprecation)
- [Versioning of the chart, the CRDs and the app](#versioning-of-the-chart-the-crds-and-the-app)
- [Kubernetes versions](#kubernetes-versions)
- [Upgrades and downgrades](#upgrades-and-downgrades)
- [Breaking changes and v2](#breaking-changes-and-v2)
- [Before 1.0](#before-10)

## What is covered

Covered by the rules below:

- The `mirror.tagwarden.dev/v1` API: fields, defaults, validation, condition
  types, condition reasons and Event reasons. This includes the defaults the
  code applies when a field is unset, such as the values of `limits`. They are
  not written into the CRD, so a changed default would reach existing objects
  silently. They count as defaults and follow the same rule.
- The Helm chart values.
- Metric names and labels ([Metrics](metrics.md)).
- The `tagwarden.dev/*` annotations and labels you set, such as
  `tagwarden.dev/sync-now` and `tagwarden.dev/auto-mirror`.
- The command-line flags of the manager.

Not covered, and free to change in any release:

- The sync spec ConfigMap and the termination report. Both are internal
  between the manager and the sync Job.
- Go packages under `internal/`.
- Log text, Event messages and condition messages. Match on condition types
  and reasons, never on messages.

## API levels

| Level | What it promises |
|-------|------------------|
| `v1alpha1` | Served until the deprecation window below ends. Its schema is frozen: it changes only to stay identical to `v1`. Deprecated from 1.0.0, so the API server prints a warning on every use. |
| `v1` | Stable. The rules in [Rules within v1](#rules-within-v1) apply. |

There is no beta level. `v1` has exactly the schema `v1alpha1` has at the
1.0.0 freeze, so the move needs no field changes in your manifests: change
`apiVersion` and nothing else.

Both versions are served by every 1.x CRD, and `v1` is the stored version. The
CRDs use `conversion.strategy: None`: the API server only rewrites
`apiVersion`, so reading an object through either version returns the same
fields. There is no conversion webhook, and `kubectl get` does not depend on
the manager running. While `v1alpha1` is served, every new field is added to
both versions, so a client that still writes through `v1alpha1` loses nothing.

How long `v1alpha1` stays served is set by the [deprecation](#deprecation)
rule. Removing it is a minor release, and the release notes name the version
ahead of time.

## Rules within v1

Within `v1` a release does not:

- remove or rename a field,
- change a default, including a default the code applies,
- remove an enum value,
- tighten validation.

The one exception is a security fix. A security fix may tighten validation. The
release notes name it, and CRD validation ratcheting keeps existing objects
working: an object that broke a new rule can still be updated in unrelated
fields. Ratcheting is why the Kubernetes floor is 1.33 (see
[Kubernetes versions](#kubernetes-versions)).

A release may add:

- optional fields,
- enum values,
- condition types,
- condition reasons and Event reasons.

Write clients so they ignore reasons and enum values they do not know.

Condition type and reason names follow fixed rules: UpperCamelCase, no spaces,
at most 64 characters, one meaning per string across all condition types.
Existing values are not renamed. Event reasons may differ from condition
reasons for the same situation; both are stable.

## Deprecation

A deprecated API version, field or flag is still present in the next two minor
releases after the one that deprecates it, and for at least six months. During that time:

- the release notes name it and say what replaces it,
- you get a warning where you use it: the API server deprecation warning for
  an API version, an Event or a log line otherwise.

`v1alpha1` is deprecated in 1.0.0. The earliest removal is the later of 1.3.0 and
six months after 1.0.0.

The controller will not start against a CRD whose `status.storedVersions` still
lists `v1alpha1` once it is removed, and the message points to the upgrade
guide. See [Storage version](upgrade.md#storage-version).

## Versioning of the chart, the CRDs and the app

- The chart version equals the app version and follows
  [SemVer](https://semver.org). The manager and the sync Job run the same image
  version, set from `appVersion`.
- A minor release may add chart values. Renaming or removing a value is a
  major release. The chart's `values.schema.json` rejects unknown keys, so a
  removed value fails the upgrade at once instead of being ignored.
- The CRDs ship inside the chart as templates (`crd.enabled`, `crd.keep`), so
  upgrading the chart upgrades the CRDs. They are versioned by the release, not
  separately. If you set `crd.enabled: false`, you apply the CRDs of the same
  release yourself, before the chart ([Upgrade](upgrade.md#crds-are-chart-templates)).
- The API version (`v1alpha1`, `v1`) and the release version are independent.
  A new release can add fields to `v1` without a new API version.

## Kubernetes versions

From 1.0.0, supported Kubernetes versions run from 1.33 up to the newest minor
the project tests. Before 1.0.0 the floor is the one in the
[install guide](install.md), which also gives the tested range once 1.0.0 is
out. From 1.0.0 the chart declares the floor in `kubeVersion`, so Helm refuses to
install on an older cluster.

1.33 is the floor because CRD validation ratcheting is generally available
there, and because the CEL features the CRDs use exist in it.

Raising the floor is a minor release with a release note, never a patch. A
cluster below the floor can stay on a 0.x release, which has no support after
1.0.0 (see [SECURITY.md](../SECURITY.md#supported-versions)).

## Upgrades and downgrades

- Upgrade within 1.x is supported from any earlier 1.x release, skipping minor
  versions included. The upgrade test covers the previous release to the new
  one, so a longer jump is supported but tested less.
- Upgrading to 1.0.0 is supported from the latest 0.x release. Upgrade an
  older 0.x release to that one first. On the first start the manager
  rewrites every stored object in the `v1` version and then records that in the
  CRD status ([Storage version](upgrade.md#storage-version)).
- Rollback within 1.x works, because every 1.x CRD carries both versions.
- Downgrade from 1.x to 0.x is not supported. After the first object is stored
  as `v1`, the 0.x CRD, which has no `v1`, is refused by the API server. Back up
  your objects with `kubectl get -o yaml` before the upgrade to 1.0.0
  ([Roll back](upgrade.md#roll-back)).

## Breaking changes and v2

A change that the rules above forbid is a breaking change. It ships only in a
new API version, `v2`, which would be served next to `v1`. `v1` then follows
the [deprecation](#deprecation) rule: the next two minor releases and six months, with a
warning. A `v2` with a different schema also needs a conversion webhook, which
the `None` strategy cannot replace. That is added when the case arises, not in
advance.

A chart value change that needs a rename is a new major chart version. Both
kinds of break come with a `BREAKING CHANGE:` note in the changelog that says
what to do.

## Before 1.0

`v1` ships in the CRDs, but the project is not at 1.0.0 yet. Until then:

- The CRDs serve `v1` (stored) and `v1alpha1` (deprecated, same schema, conversion None). Write new manifests as `v1`.
- A `0.x` minor release may change the API, and the changelog lists such
  changes under Breaking changes ([Upgrade](upgrade.md#versions-and-the-api)).
- Only the latest minor release gets security fixes
  ([SECURITY.md](../SECURITY.md#supported-versions)).
