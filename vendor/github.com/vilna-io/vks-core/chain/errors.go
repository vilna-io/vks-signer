package chain

import "errors"

// Families wrap shared sentinels so callers can classify failures with errors.Is
// without depending on family-specific error text. Family-specific conditions,
// such as transaction expiration, remain with their implementation.
var (
	// ErrFamilyAbsent means the set carries no family for a declared
	// address format -- the process is running without a member it was
	// expected to have. Distinct from ErrUnsupportedAddressFormat because
	// the fix differs: deploy the family, or correct the format.
	ErrFamilyAbsent = errors.New("chain family is absent from this set")

	// ErrParamsForeign means NewIntent was handed a Params implementation
	// belonging to another family. Go has no cross-package sealed types, so
	// this refusal is the family's own type-assert, not the compiler's.
	ErrParamsForeign = errors.New("intent params belong to another family")

	// ErrIntentInvalid means an intent payload does not decode, or decodes
	// to a transaction no node of the family would accept: the payload-level
	// refusal every family shares.
	ErrIntentInvalid = errors.New("intent payload is invalid")

	// ErrPublicKeyMalformed means an account's public key is not a
	// well-formed key of the account's own suite: the wrong encoding, or a
	// point that is not on the curve. The profile's own sentinel stays
	// reachable through errors.Is.
	ErrPublicKeyMalformed = errors.New("account public key is malformed")

	// ErrAssemblyFailed means the family's assembly machinery refused to
	// produce broadcastable bytes: a signature that failed verification, an
	// encoding that came apart, a backend library that said no.
	ErrAssemblyFailed = errors.New("assembling the transaction failed")

	// ErrPlanMismatch means the intent given to Assemble is not the one
	// Prepare built the plan for -- the signature may verify perfectly, but
	// not over this plan's messages for this account.
	ErrPlanMismatch = errors.New("signing plan does not match the intent")

	// ErrInputForeign means a transaction input is not owned by the account
	// assembling it: the general form of a UTXO family's "this output pays
	// to someone else" refusal.
	ErrInputForeign = errors.New("input is not owned by the account")

	// ErrRecipientInvalid means an intent's recipient does not decode, or
	// decodes under parameters the account's network refuses -- a mainnet
	// address against a testnet chain id is the mistake it exists to stop.
	ErrRecipientInvalid = errors.New("recipient is invalid")
)
