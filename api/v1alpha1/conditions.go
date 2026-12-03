package v1alpha1

// Condition types, condition reasons and Event reasons reported on the
// status of the Tagwarden kinds. The values are part of the API contract:
// alerts, dashboards and scripts match on them, so they never change.
//
// Naming rules for reasons (see docs/compatibility.md):
//   - UpperCamelCase, no spaces, at most 64 characters.
//   - One string has one meaning across all condition types.
//   - A True condition carries the positive state (Ready, Verified,
//     Attached); a False one carries the cause, not the effect.
//   - Event reasons may differ from condition reasons.
//
// Clients must ignore reasons they do not know: new ones may appear.
const (
	// ConditionReady reports whether the resource is usable.
	ConditionReady = "Ready"
	// ConditionSynced reports the result of the last finished sync.
	ConditionSynced = "Synced"
	// ConditionRescanned reports the result of the last finished re-scan.
	ConditionRescanned = "Rescanned"
	// ConditionVulnerabilitiesFound is True on a generated mirror when a
	// selected tag has findings.
	ConditionVulnerabilitiesFound = "VulnerabilitiesFound"
	// ConditionVulnerabilityGate is False on a generated mirror when tags
	// could not be judged.
	ConditionVulnerabilityGate = "VulnerabilityGate"
	// ConditionScannerReady reports on a gated target whether the Trivy
	// server is reachable and runs the client's major.minor version.
	ConditionScannerReady = "ScannerReady"
	// ConditionVulnerabilityDBReady reports on a gated target whether the
	// server DB is younger than maxDBAge.
	ConditionVulnerabilityDBReady = "VulnerabilityDBReady"
	// ConditionSyncQueued is True on a mirror while one of its sync Jobs
	// waits for a free slot under a concurrency cap.
	ConditionSyncQueued = "SyncQueued"
	// ConditionActive reports whether a VulnerabilityException applies.
	ConditionActive = "Active"
	// ConditionTrustedRootReady reports on a target with keyless
	// verification whether its trusted root can be used.
	ConditionTrustedRootReady = "TrustedRootReady"
	// ConditionSignatureVerified reports on a mirror with a matching
	// cosign policy whether the tags of its last run verified.
	ConditionSignatureVerified = "SignatureVerified"
	// ConditionSBOMReady reports on a target with an SBOM policy whether the
	// policy can run and is not undercut by another target.
	ConditionSBOMReady = "SBOMReady"
	// ConditionSBOM reports on an image mirror of a target with an SBOM policy
	// whether every selected tag on the target has an SBOM.
	ConditionSBOM = "SBOM"
)

// Condition reasons.
const (
	ReasonReady                        = "Ready"
	ReasonSecretNotFound               = "SecretNotFound"
	ReasonInvalidSecret                = "InvalidSecret"
	ReasonTargetNotReady               = "TargetNotReady"
	ReasonProjectNotAllowed            = "ProjectNotAllowed"
	ReasonSourceNotAllowed             = "SourceNotAllowed"
	ReasonInvalidSpec                  = "InvalidSpec"
	ReasonTargetConflict               = "TargetConflict"
	ReasonSynced                       = "Synced"
	ReasonRescanned                    = "Rescanned"
	ReasonRescanFailed                 = "RescanFailed"
	ReasonTruncated                    = "Truncated"
	ReasonNoTagsSelected               = "NoTagsSelected"
	ReasonTagNotFound                  = "TagNotFound"
	ReasonSyncFailed                   = "SyncFailed"
	ReasonConfigRejected               = "ConfigRejected"
	ReasonCrashed                      = "Crashed"
	ReasonOwnershipConflict            = "OwnershipConflict"
	ReasonRepositoryOverrideNotAllowed = "RepositoryOverrideNotAllowed"
	ReasonAmbiguousAllowedSources      = "AmbiguousAllowedSources"
	ReasonScheduleTooFrequent          = "ScheduleTooFrequent"
	ReasonLimitExceeded                = "LimitExceeded"
	ReasonProjectReservedForAutoMirror = "ProjectReservedForAutoMirror"
	ReasonTagMutationPolicyNotAllowed  = "TagMutationPolicyNotAllowed"
	// ReasonConcurrencyLimit is the reason of the SyncQueued condition;
	// ReasonSyncQueued is the Event reason.
	ReasonConcurrencyLimit = "ConcurrencyLimit"
	ReasonSyncQueued       = "SyncQueued"
	// Vulnerability gate.
	ReasonReported           = "Reported"
	ReasonBlocked            = "Blocked"
	ReasonClear              = "Clear"
	ReasonDBStale            = "DBStale"
	ReasonScannerUnavailable = "ScannerUnavailable"
	// ReasonNotConfigured: the gate is enabled but has no scanner URL, or
	// no client image and version.
	ReasonNotConfigured   = "NotConfigured"
	ReasonVersionMismatch = "VersionMismatch"
	ReasonScanFailed      = "ScanFailed"
	// VulnerabilityException.
	ReasonActive                    = "Active"
	ReasonExpired                   = "Expired"
	ReasonTooLong                   = "TooLong"
	ReasonTargetNotFound            = "TargetNotFound"
	ReasonInvalidVerificationPolicy = "InvalidVerificationPolicy"
	ReasonVerificationUnsupported   = "VerificationUnsupported"
	ReasonVerified                  = "Verified"
	ReasonUnverified                = "Unverified"
	// ReasonReportedUnverified is the SignatureVerified reason of tags
	// that failed under action Report and were copied.
	ReasonReportedUnverified = "Reported"
	// ReasonWeakerTargetOnRegistry: another target on the same registry lists
	// a project of a target with required: true under a weaker SBOM policy.
	ReasonWeakerTargetOnRegistry = "WeakerTargetOnRegistry"
	// ReasonSBOMNotConfigured: the target requires SBOMs but has no generator
	// image, so its image mirrors get no CronJob.
	ReasonSBOMNotConfigured    = "SBOMNotConfigured"
	ReasonSBOMAttached         = "Attached"
	ReasonSBOMGenerationFailed = "GenerationFailed"
	ReasonSBOMAttachFailed     = "AttachFailed"
	ReasonSBOMMissing          = "Missing"
)

// Event reasons. They are stable like condition reasons but may differ
// from them: the Event of the condition reason Expired is ExceptionExpired.
// Events that repeat a condition type or reason use those constants.
const (
	EventReasonAlreadyMirrored               = "AlreadyMirrored"
	EventReasonArgoCDTrackingMismatch        = "ArgoCDTrackingMismatch"
	EventReasonAutoMirrorDisabled            = "AutoMirrorDisabled"
	EventReasonCreated                       = "Created"
	EventReasonDigestOnlyNotSupported        = "DigestOnlyNotSupported"
	EventReasonExceptionExpired              = "ExceptionExpired"
	EventReasonExceptionTooLong              = "ExceptionTooLong"
	EventReasonImplicitLatestNotSupported    = "ImplicitLatestNotSupported"
	EventReasonInvalidImage                  = "InvalidImage"
	EventReasonMirrorRefused                 = "MirrorRefused"
	EventReasonMirrorRequested               = "MirrorRequested"
	EventReasonMirroredImageVulnerable       = "MirroredImageVulnerable"
	EventReasonNameConflict                  = "NameConflict"
	EventReasonQuotaExceeded                 = "QuotaExceeded"
	EventReasonRescanStarted                 = "RescanStarted"
	EventReasonSBOMFailed                    = "SBOMFailed"
	EventReasonSBOMMissing                   = "SBOMMissing"
	EventReasonSignatureUnverified           = "SignatureUnverified"
	EventReasonSyncDeferred                  = "SyncDeferred"
	EventReasonSyncFailed                    = "SyncFailed"
	EventReasonSyncRefused                   = "SyncRefused"
	EventReasonSyncRequested                 = "SyncRequested"
	EventReasonTagPruned                     = "TagPruned"
	EventReasonTagUntagged                   = "TagUntagged"
	EventReasonTooManyTags                   = "TooManyTags"
	EventReasonVulnerabilitiesFound          = "VulnerabilitiesFound"
	EventReasonVulnerabilityBlocked          = "VulnerabilityBlocked"
	EventReasonVulnerabilityExceptionApplied = "VulnerabilityExceptionApplied"
	EventReasonVulnerabilityScanFailed       = "VulnerabilityScanFailed"
	EventReasonVulnerableTagFound            = "VulnerableTagFound"
)
