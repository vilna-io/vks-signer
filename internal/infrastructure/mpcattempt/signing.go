package mpcattempt

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/transaction"
)

// RunSigning produces one transaction signature with one minimal quorum.
//
// The messages are computed HERE, from the structured intent, and are never
// accepted from anywhere: no surface in this product signs bytes it was handed
// (the global constraint), and this is the one place that would have been able
// to break it.
// The second return value is opened.Release (RunDKG's own doc has the split
// from opened.Quiesce, which stays under this method's own defer below),
// handed back rather than run under a defer here, for the same reason
// RunDKG's own doc gives: the registry slot must stay reserved until the
// caller commits this attempt's terminal row, not until this native call
// returns. Nil until Open has succeeded, non-nil on every return after.
func (e *Execution) RunSigning(ctx context.Context, request mpc.SigningRequest) (mpc.SigningResult, func(), error) {
	var none mpc.SigningResult

	self, err := e.identity.Metadata(ctx)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading this signer's identity")
	}

	// The signer set is admitted before this signer's share is opened: a
	// session this signer refuses never has its share in memory.
	committed, session, err := e.quorumUnder(ctx, request.Attempt, request.Quorum)
	if err != nil {
		return none, nil, err
	}

	_, err = e.runnable(committed.account.Protocol)
	if err != nil {
		return none, nil, err
	}

	material, share, err := e.share(ctx, request.Attempt, account.AttemptKindSigning)
	if err != nil {
		return none, nil, err
	}

	defer share.Zero()

	signing, err := e.planFor(request, committed, material)
	if err != nil {
		return none, nil, err
	}

	opened, err := e.attempt(ctx, request.Attempt, committed, session,
		account.AttemptKindSigning)
	if err != nil {
		return none, nil, err
	}

	// Quiesce runs the instant this method returns (RunDKG's own doc).
	defer opened.Quiesce()

	release := opened.Release

	// opened.Context, not ctx: the native call must outlive the
	// announcement's own context (Open's doc).
	signatures, err := e.backend.SignDigests(opened.Context,
		signRequest(self.SignerID, request.Quorum, committed, material.Suite, signing.plan.Requests),
		share, opened.Transport)
	if err != nil {
		return none, release, werr.Wrapf(err, "running the transaction signature")
	}

	if len(signatures) == 0 {
		// This signer took part and is not the designated result party. That
		// is a success with nothing to publish: only quorum element zero
		// receives the finished signature.
		//nolint:exhaustruct_v5 // a participation carries no result by construction.
		return mpc.SigningResult{Completed: false}, release, nil
	}

	result, err := assembleResult(request, committed, signing, signatures)

	return result, release, err
}

// planFor turns the approved intent into the messages this ceremony will sign.
//
// The account it prepares against carries the key THIS signer's own ceremony
// produced, so the sender a chain family derives is this account's rather than
// anything a Hub asserted.
func (e *Execution) planFor(
	request mpc.SigningRequest, committed commitment, material *account.Material,
) (signingPlan, error) {
	var none signingPlan

	intent := request.Intent
	if intent == nil {
		return none, werr.Wrapf(transaction.ErrIntentInvalid, "this signing attempt carries no intent")
	}

	// The intent is checked against the account this attempt actually holds
	// material for, before a single message exists. The result artifact is
	// stamped with the ATTEMPT's account and epoch, so an intent about another
	// account would otherwise be signed and then reported under this one.
	if intent.AccountManifestHash != committed.accountManifestHash ||
		intent.AccountID != request.Attempt.AccountID.UUID() ||
		intent.KeyEpoch != uint64(request.Attempt.KeyEpoch) {
		return none, werr.Wrapf(
			mpc.ErrManifestMismatch,
			"this intent does not name account %s at epoch %d",
			request.Attempt.AccountID,
			request.Attempt.KeyEpoch,
		)
	}

	// The account is one format and one key; the set resolves the family off
	// the format and the network off the set that format admits.
	chainAccount, err := chain.NewAccount(committed.account.AddressFormat, material.PublicKey)
	if err != nil {
		return none, werr.Wrapf(
			errors.Join(transaction.ErrIntentInvalid, err),
			"building the account this attempt runs under",
		)
	}

	family, err := e.chains.Resolve(chainAccount, intent.ChainGID)
	if err != nil {
		if errors.Is(err, chain.ErrChainGIDUnsupported) {
			return none, werr.Wrapf(
				errors.Join(transaction.ErrIntentInvalid, err),
				"chain %q is not one an %s account may be used on",
				intent.ChainGID,
				committed.account.AddressFormat,
			)
		}

		return none, werr.Wrapf(
			errors.Join(transaction.ErrUnsupportedProtocol, err),
			"chain %q resolves to no family this process serves",
			intent.ChainGID,
		)
	}

	prepared := intent.ChainIntent()

	// The family's Prepare is the last door: whatever the payload turns into,
	// its inputs must be outputs of THIS account. An input another account
	// owns (chain.ErrInputForeign) and every other refusal the family makes
	// travel inside the product's invalid-intent classification, which is
	// what the attempt's terminal vocabulary reads. The family's own cause
	// travels withheld (WithheldCauseError, as the announce path's View half
	// wraps it): its message quotes the payload it refused, and this chain is
	// logged verbatim on the refusal path -- the class inside
	// the wrapper is what a renderer may show.
	plan, err := family.Prepare(chainAccount, prepared)
	if err != nil {
		return none, werr.Wrapf(
			errors.Join(transaction.ErrIntentInvalid, &transaction.WithheldCauseError{Cause: err}),
			"preparing the transaction for signing",
		)
	}

	return signingPlan{family: family, intent: prepared, plan: plan}, nil
}

// signingPlan is what one intent becomes before a single message is sent: the
// family that will assemble it, the prepared intent, and the messages to sign.
// The three travel together because assembly checks the signatures against the
// very plan they answer.
type signingPlan struct {
	family chain.Family
	intent chain.Intent
	plan   chain.SigningPlan
}

// assembleResult is the designated result party's half: the signatures become
// a broadcastable transaction, and that transaction becomes the immutable
// result payload the Hub and the manager both read.
//
// Every check the assembly makes is the chain family's own — coverage against
// the plan, the low-S rule, and the parity recovery that also proves the
// signature belongs to this key and this message — so nothing here
// re-implements them.
func assembleResult(
	request mpc.SigningRequest,
	committed commitment,
	signing signingPlan,
	signatures []chain.Signature,
) (mpc.SigningResult, error) {
	var none mpc.SigningResult

	assembled, err := signing.family.Assemble(signing.intent, signing.plan, signatures)
	if err != nil {
		return none, werr.Wrapf(err, "assembling the signed transaction")
	}

	result := artifacts.TransactionResult{
		Version:             artifacts.TransactionResultVersion,
		AccountID:           request.Attempt.AccountID.UUID(),
		IntentID:            request.Intent.IntentID,
		IntentHash:          request.Intent.Hash(),
		AttemptID:           request.Attempt.AttemptID.UUID(),
		AccountManifestHash: committed.accountManifestHash,
		KeyEpoch:            uint64(request.Attempt.KeyEpoch),
		RawTransaction:      assembled.Raw,
		TransactionHash:     assembled.TxID,
	}

	err = result.Validate()
	if err != nil {
		return none, werr.Wrapf(err, "validating the transaction result this attempt produced")
	}

	return mpc.SigningResult{
		Completed:       true,
		Result:          result.Canonical(),
		RawTransaction:  assembled.Raw,
		TransactionHash: assembled.TxID,
		// The family's own statement about what it just built, carried out
		// whole rather than re-derived from the intent: a sponsored action and
		// a self-paid one of the same kind assemble to different forms, and
		// the family is the only party that knows which this was.
		Form: assembled.Form,
	}, nil
}
