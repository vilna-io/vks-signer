package errorz

var (
	// SignerNameRequired: the pairing flow refuses to start until the
	// manager has named this signer (PUT /v1/settings first).
	SignerNameRequired = New("signer.name_required", Precondition, "name this signer before pairing it with a Hub")

	// SignerNameInvalid: the name breaks a naming rule — control,
	// format or invisible characters, or the length bounds.
	SignerNameInvalid = New("signer.name_invalid", InvalidArgument, "the signer name does not satisfy the naming rules")

	// SignerNotFound is reserved vocabulary: the API's typed 404s answer
	// request.not_found today, and nothing raises this yet.
	SignerNotFound = New("signer.not_found", NotFound, "no such signer")

	// SignerMaxAccountsReached is reserved vocabulary: the account limit
	// arrives with the vault and account work that follows.
	SignerMaxAccountsReached = New(
		"signer.max_accounts_reached",
		Conflict,
		"this signer already holds the maximum number of accounts",
	)

	// SignerSettingsInvalid: a settings change the storage CHECK would
	// refuse anyway, answered 400 with a reason rather than 500 from the
	// constraint (the MaxAccounts bounds).
	SignerSettingsInvalid = New(
		"signer.settings_invalid",
		InvalidArgument,
		"the settings value is outside its accepted range",
	)
)
