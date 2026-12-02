package errorz

var (
	// AccountSortInvalid: the requested sort is not one this surface
	// supports.
	AccountSortInvalid = New(
		"account.sort_invalid",
		InvalidArgument,
		"the requested sort is not one this surface supports",
	)

	// AccountNotFound: no account carries the addressed identifier.
	AccountNotFound = New("account.not_found", NotFound, "no such account")

	// AccountStateInvalid: the operation does not exist for the state the
	// account is in.
	AccountStateInvalid = New(
		"account.state_invalid",
		InvalidArgument,
		"the account's state does not allow this operation",
	)

	// AccountSuiteUnsupported: the manifest names a suite this build cannot
	// run ceremonies for. InvalidArgument rather than Unavailable: the
	// suite is the vault's own choice, so the refusal names the input, not
	// this signer's health.
	AccountSuiteUnsupported = New(
		"account.suite_unsupported",
		InvalidArgument,
		"this signer does not implement the account's cryptographic suite",
	)

	// AccountAddressFormatUnsupported: the manifest names an address format
	// this build derives no address for.
	AccountAddressFormatUnsupported = New(
		"account.address_format_unsupported",
		InvalidArgument,
		"this signer does not derive addresses in the account's format",
	)

	// AccountAttemptConflict: an attempt is already running for this
	// account epoch; a new one is not minted over it.
	AccountAttemptConflict = New(
		"account.attempt_conflict",
		Conflict,
		"an attempt is already running for this account",
	)

	// AccountAttemptNotRemintable: the attempt id is spent — its result was
	// recorded, and reminting is not offered for it.
	AccountAttemptNotRemintable = New("account.attempt_not_remintable", Conflict, "this attempt cannot be retried")

	// AccountAttemptNotFound: the named attempt does not exist for this
	// account. InvalidArgument rather than NotFound: the attempt is a name
	// inside the account's own namespace, addressed by an id the caller
	// minted, not a resource the surface retrieves.
	AccountAttemptNotFound = New("account.attempt_not_found", InvalidArgument, "no such attempt for this account")

	// AccountCertificateConflict: a certificate already exists for this
	// account epoch and is not replaced.
	AccountCertificateConflict = New(
		"account.certificate_conflict",
		Conflict,
		"a certificate already exists for this account epoch",
	)

	// AccountMaterialConflict: the stored material disagrees with what this
	// call asserts about it.
	AccountMaterialConflict = New(
		"account.material_conflict",
		Conflict,
		"the stored material disagrees with the request",
	)

	// AccountMaterialUnusable: the material this signer holds cannot
	// produce the asked-for result. Internal, not Conflict: no competing
	// state exists to disagree with — the signer's own copy is wrong.
	AccountMaterialUnusable = New("account.material_unusable", Internal, "the stored material cannot be used")

	// AccountMaterialKeyMismatch: the material belongs to a different
	// identity key than the one that presented it.
	AccountMaterialKeyMismatch = New(
		"account.material_key_mismatch",
		Conflict,
		"the stored material belongs to a different identity key",
	)

	// AccountImmutableMismatch: the stored account disagrees with what this
	// call asserts about its immutable axes.
	AccountImmutableMismatch = New(
		"account.immutable_mismatch",
		Conflict,
		"the account changed since it was read",
	)

	// AccountManifestInvalid: the announced account manifest failed
	// vks-core's own structural validation — the version, vault hash, address
	// format or window shape. The hub is untrusted, so this door refuses
	// rather than stores.
	AccountManifestInvalid = New(
		"account.manifest_invalid",
		InvalidArgument,
		"the account manifest is malformed",
	)
)
