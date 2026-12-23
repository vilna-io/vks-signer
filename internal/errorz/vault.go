package errorz

var (
	// VaultSortInvalid: the requested sort is not one this surface supports.
	VaultSortInvalid = New(
		"vault.sort_invalid",
		InvalidArgument,
		"the requested sort is not one this surface supports",
	)

	// VaultNotFound: no vault carries the addressed identifier or hash.
	VaultNotFound = New("vault.not_found", NotFound, "no such vault")

	// VaultStateInvalid: the operation does not exist for the state the
	// vault is in.
	VaultStateInvalid = New(
		"vault.state_invalid",
		InvalidArgument,
		"the vault's state does not allow this operation",
	)

	// VaultManifestInvalid: the announced manifest failed vks-core's own
	// structural validation — the version, roster, rule coverage or window
	// shape. The hub is untrusted, so this door refuses rather than stores
	// (the code is this service's own formulation).
	VaultManifestInvalid = New(
		"vault.manifest_invalid",
		InvalidArgument,
		"the vault manifest is malformed",
	)

	// VaultNotParticipant: the roster of the announced vault does not name
	// this signer. A vault this signer is not in is somebody else's business,
	// and storing it would put this signer's row in a workflow it can never
	// execute (the code is this service's own formulation).
	VaultNotParticipant = New(
		"vault.not_participant",
		InvalidArgument,
		"the vault's roster does not include this signer",
	)

	// VaultAccessRuleInvalid means a parsed manifest cannot produce a supported
	// signature: len(required) + K must be at least two.
	VaultAccessRuleInvalid = New(
		"vault.access_rule_invalid",
		InvalidArgument,
		"the vault's access rule cannot sign: a quorum needs at least two parties",
	)

	// VaultDecisionInvalid: the decision payload is neither an acceptance
	// nor a rejection.
	VaultDecisionInvalid = New(
		"vault.decision_invalid",
		InvalidArgument,
		"the decision is neither an acceptance nor a rejection",
	)

	// VaultDecisionConflict: the vault was already decided; the recorded
	// decision stands.
	VaultDecisionConflict = New(
		"vault.decision_conflict",
		Conflict,
		"the vault has already been decided",
	)

	// VaultExpired: the manifest's window closed before the decision
	// arrived. 422 rather than 410: the API never offered a retrieval
	// surface for an expired vault, so there is nothing Gone could point
	// the client at.
	VaultExpired = New("vault.expired", Precondition, "the vault invitation window has closed")

	// VaultNotInvited: the vault is in a state that no longer takes a
	// decision.
	VaultNotInvited = New("vault.not_invited", Conflict, "the vault is not waiting for a decision")

	// VaultAccountInProgress: this vault already has an account whose key
	// generation has not finished. The signer runs one key generation per
	// vault at a time; a second manifest waits rather than opening a
	// second ceremony over the same roster.
	VaultAccountInProgress = New(
		"vault.account_in_progress",
		Conflict,
		"this vault already has an account whose key generation has not finished",
	)

	// VaultImmutableMismatch: the decision targeted a manifest the vault no
	// longer matches — decided against stale data.
	VaultImmutableMismatch = New(
		"vault.immutable_mismatch",
		Conflict,
		"the vault changed since it was read",
	)

	// VaultRestoredFromBackup: this signer was restored from its own backup
	// and does not remember all its earlier decisions in the vault, so it
	// takes no new decision on a later version while the mark is set.
	VaultRestoredFromBackup = New(
		"vault.restored_from_backup",
		Conflict,
		"this signer was restored from a backup and takes no decision on a later version of this vault",
	)

	// VaultRemovalNotAllowed: the version named cannot be recorded as the one
	// this signer leaves the vault with.
	VaultRemovalNotAllowed = New(
		"vault.removal_not_allowed",
		Precondition,
		"the removal cannot be recorded for this version",
	)
)
