package errorz

var (
	// TransactionNotFound is part of the task-16 vocabulary: the API's
	// typed 404s answer request.not_found today, and nothing raises
	// this yet.
	TransactionNotFound = New("transaction.not_found", NotFound, "no such transaction")

	TransactionSortInvalid = New(
		"transaction.sort_invalid",
		InvalidArgument,
		"the requested sort is not one this surface supports",
	)

	// TransactionDecisionInvalid: the decision payload is neither an
	// approval nor a rejection.
	TransactionDecisionInvalid = New(
		"transaction.decision_invalid",
		InvalidArgument,
		"the decision is neither an approval nor a rejection",
	)

	// TransactionDecisionConflict: the transaction was already decided;
	// the recorded decision stands.
	TransactionDecisionConflict = New(
		"transaction.decision_conflict",
		Conflict,
		"the transaction has already been decided",
	)

	// TransactionExpired: the intent's window closed before the decision
	// arrived, with the same 422-not-410 reasoning as invitation.expired.
	TransactionExpired = New("transaction.expired", Precondition, "the transaction window has closed")

	// TransactionNotPending: the transaction is in a state that no
	// longer takes decisions.
	TransactionNotPending = New("transaction.not_pending", Conflict, "the transaction is not waiting for a decision")

	// TransactionStateInvalid: the transaction is in a state that admits no
	// such action at all. It is the umbrella the two specific refusals above
	// fall under -- TransactionNotPending names a row that no longer takes a
	// decision, TransactionDecisionConflict names one that already has one --
	// and it answers everything else: an action asked of a state for which no
	// narrower reason has been written down.
	TransactionStateInvalid = New(
		"transaction.state_invalid",
		Conflict,
		"the transaction's state does not allow this operation",
	)

	// TransactionImmutableMismatch: the decision targeted a transaction
	// that changed under it.
	TransactionImmutableMismatch = New(
		"transaction.immutable_mismatch",
		Conflict,
		"the transaction changed since it was read",
	)

	// TransactionNotApproved: an operation that requires an approval was
	// attempted on a transaction that has none.
	TransactionNotApproved = New(
		"transaction.not_approved",
		InvalidArgument,
		"the transaction has no approval to act on",
	)

	// TransactionResultSuperseded: a terminal result for this
	// transaction already exists and is not overwritten.
	TransactionResultSuperseded = New(
		"transaction.result_superseded",
		Conflict,
		"a result already exists for this transaction",
	)

	// TransactionIntentRefused: the intent cannot be viewed for the account
	// it names — an unknown chain id, a family this build links no adapter
	// for, an account this signer never admitted, an action the family does
	// not implement, or a payload the family itself rejects. InvalidArgument
	// rather than Internal: every one of these names the input rather than
	// this signer's health, and the announcement is refused rather than
	// stored with no view for the manager to read.
	TransactionIntentRefused = New(
		"transaction.intent_refused",
		InvalidArgument,
		"the intent cannot be viewed for the account it names",
	)

	// TransactionChainGIDUnsupported identifies a chain the account cannot use:
	// an unavailable family or a network outside its address format's allowed set.
	// Keep it distinct from malformed payloads so operators can identify the
	// unsupported chain without treating every intent refusal as the same cause.
	TransactionChainGIDUnsupported = New(
		"transaction.chain_gid_unsupported",
		InvalidArgument,
		"the intent's chain is not one this account may be used on",
	)
)
