package transactionservice

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// AnnouncementAccounts is the account row as the announcements read it. The
// view step reads the row behind the account the intent names: the address
// format, suite and public key on it are the account as the chain family sees
// it — never key material, only what the ceremony published (chain.Account).
// The unit that ends a signing attempt locks the row FOR SHARE (GetShareLock)
// before its transaction row, for the key epoch the account stands on.
type AnnouncementAccounts interface {
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	GetShareLock(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
}

// viewIntent resolves the local account and chain family, then computes the
// approval view, signing digests, and result form before inserting the intent.
// Only the signer process owns chain.Set; the API reads the stored contract
// projection without linking chain implementations.
//
// Typed validation failures must precede the insert so storage errors do not
// hide their cause. Invalid-intent refusals are recorded by recordRefusal;
// other failures roll back admission. The account lookup checks existence,
// not a second lifecycle gate: ingress already binds the active account and
// epoch, and chain.NewAccount rejects a missing public key.
func (a *Announcements) viewIntent(
	ctx context.Context,
	candidate *transactiondomain.Transaction,
	intent *artifacts.TransactionIntent,
) error {
	owner, found, err := a.accounts.GetByAccountID(ctx, candidate.AccountID)
	if err != nil {
		return werr.Wrapf(err, "reading the account the intent names")
	}

	if !found {
		return werr.Wrapf(
			errorz.TransactionIntentRefused,
			"the intent names account %s this signer never admitted",
			candidate.AccountID,
		)
	}

	family, chainAccount, err := usableChain(a.chains, owner, intent.ChainGID)
	if err != nil {
		return err
	}

	viewed, err := family.View(chainAccount, intent.ChainIntent())
	if err != nil {
		// The family's own sentinel travels inside: the refusal is typed here,
		// and the seam's cause stays reachable with errors.Is for whichever
		// caller needs to tell an unknown chain from a hostile payload apart.
		// The cause itself travels withheld (WithheldCauseError): its message
		// quotes the payload it refused, and an unclassified path would render
		// those Hub-chosen bytes wherever this chain is logged --
		// the class inside the wrapper is what a renderer may show.
		return werr.Wrapf(
			errors.Join(errorz.TransactionIntentRefused, &transactiondomain.WithheldCauseError{Cause: err}),
			"the %s family refused to view the intent",
			family.ID(),
		)
	}

	candidate.View = transactiondomain.StoredView{
		Kind:    viewed.Kind,
		Form:    viewed.Form,
		Digests: viewed.Digests,
		Body:    viewed.Body,
	}

	return nil
}

// reconcile decodes the canonical intent and requires the announcement's row
// to say the same things about it.
//
// It runs on every announcement, including a redelivery answered from the
// record: it is the one check over an untrusted frame that costs neither a
// query nor a family call, and dropping it for redeliveries would leave a Hub
// free to resend stored bytes under lying columns and never be told.
//
// EVERY duplicated axis is compared, not just the account. The hub composes
// the row's columns and the canonical bytes separately, and both travel in one
// frame it is free to make disagree: a row whose chain id, kind, epoch or
// window differs from the signed intent is a row the manager reads, decides on
// and is answered by, while the signature the decision produces stands over
// something else entirely. Announced under a Sepolia label with a mainnet
// payload is the shape that costs money; announced with a distant expiry over
// an intent that has already lapsed is the shape that gets an expired intent
// approved.
//
// The row's own values are kept rather than overwritten from the intent, and
// deliberately: a signer that silently corrected the announcement would store
// something no frame ever said, and the disagreement is the fact worth
// refusing over.
//
// Validate runs first, because a comparison against a malformed intent
// compares two arbitrary values.
func reconcile(candidate *transactiondomain.Transaction) (*artifacts.TransactionIntent, error) {
	intent, err := artifacts.DecodeTransactionIntent(candidate.IntentBytes)
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionIntentRefused, err),
			"decoding the intent bytes the announcement carries",
		)
	}

	err = intent.Validate()
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionIntentRefused, err),
			"the announced transaction intent is malformed",
		)
	}

	// Refused HERE rather than by the family or the column: a kind the
	// transactions.kind column cannot hold is one whose REFUSAL cannot be
	// written either, and a refusal that writes nothing leaves the control due
	// for the hub to redeliver forever. Both halves of unstorable are the same
	// loop -- too long for the column's bound, or carrying bytes PostgreSQL
	// text has no representation for at all -- so both are one rule, stated
	// beside the bound (transactiondomain.CheckKind). Answered on the wire
	// instead, like every other refusal of the announced wrapper: no query, no
	// family call, and the same answer on every redelivery.
	err = transactiondomain.CheckKind(intent.Kind)
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionIntentRefused, err),
			"the announced intent kind is not one this signer stores",
		)
	}

	if intent.Hash() != candidate.IntentHash {
		return nil, werr.Wrapf(
			errors.Join(errorz.TransactionIntentRefused, transactiondomain.ErrImmutableMismatch),
			"the announced intent hash does not cover the intent bytes it came with",
		)
	}

	// Every axis the row duplicates, named so a refusal says WHICH one
	// drifted; the values themselves are not echoed for the chain id and the
	// instants, which are unbounded input from an untrusted hub.
	//
	// AccountManifestHash is absent because the row has no column for it: it
	// lives inside the canonical bytes alone, and the hash comparison above --
	// which stands over the whole intent, manifest hash included -- is what
	// covers it. The attempt execution then checks it against the manifest
	// this signer committed (mpcattempt.planFor).
	mismatches := map[string]bool{
		"intent id": ids.IntentID(intent.IntentID) != candidate.IntentID,
		"account":   ids.AccountID(intent.AccountID) != candidate.AccountID,
		"key epoch": intent.KeyEpoch != uint64(candidate.KeyEpoch),
		"kind":      intent.Kind != candidate.Kind,
		"chain id":  intent.ChainGID != candidate.ChainGID,
		"expiry":    intent.ExpiresAtUnixMs != candidate.ExpiresAt.UnixMilli(),
	}

	for axis, drifted := range mismatches {
		if drifted {
			return nil, werr.Wrapf(
				errors.Join(errorz.TransactionIntentRefused, transactiondomain.ErrImmutableMismatch),
				"the announcement's %s is not the one the signed intent carries",
				axis,
			)
		}
	}

	return intent, nil
}

// usableChain resolves, through this process's own chain.Set, the family that
// serves the ACCOUNT's address format on the intent's chain id, and returns
// the account as the family receives it.
//
// The account is built first — one account is one format and one key — so the
// seam's one resolver answers both halves at once: the family off the
// account's format, and the network off the set that format admits.
//
// The two refusals are typed apart because they name different inputs. The
// resolve refusal is transaction.chain_gid_unsupported: it names the ONE
// input an operator can act on, the chain id the hub announced against the
// format of the account it was announced for. Building the account is the
// general intent refusal instead, because what failed there is the stored
// account itself — its format or its public key — and no chain id would have
// changed the answer.
func usableChain(
	chains chain.Set, owner *account.Account, chainGID string,
) (chain.Family, chain.Account, error) {
	chainAccount, err := chain.NewAccount(owner.AddressFormat, owner.PublicKey)
	if err != nil {
		return nil, chain.Account{}, werr.Wrapf(
			errors.Join(errorz.TransactionIntentRefused, err),
			"building the account the intent names: %s at format %s",
			owner.AccountID,
			owner.AddressFormat,
		)
	}

	family, err := chains.Resolve(chainAccount, chainGID)
	if err != nil {
		return nil, chain.Account{}, werr.Wrapf(
			errors.Join(errorz.TransactionChainGIDUnsupported, err),
			"chain %s is not one the %s account may be used on",
			chainGID,
			owner.AddressFormat,
		)
	}

	return family, chainAccount, nil
}
