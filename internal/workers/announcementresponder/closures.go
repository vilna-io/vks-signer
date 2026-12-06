package announcementresponder

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// accountClosed reacts to the Hub's terminal statement about one account.
//
// The service under the port owns what the statement means locally: it takes
// the account row's lock, refuses a closure that names another manifest hash
// or an active account, and retires the account, abandons its pending share
// and closes its key epoch when the statement holds. What is left to THIS
// layer is only what the wire hears about it, and the answer set is
// deliberately tiny.
//
// Silence is the answer in three of the four outcomes, and each silence is
// its own fact:
//
//   - retired: the statement is applied, and applying it needs no
//     acknowledgment. The Hub re-announces closures on its own
//     reconciliation ticks, so anything sent back would be answered again on
//     every one of them.
//   - already terminal: this signer's row said the same thing first, and the
//     row's own reason stands.
//   - unknown: the Hub may close an account whose manifest never reached
//     this signer. Agreement by absence, not an error to retry.
//
// Every silence is logged at debug and nothing above it: a normal tick of the
// Hub's reconciliation is not an event an operator must see.
//
// The one answer is the refusal. A closure naming a manifest hash the row
// does not hold -- or naming an ACTIVE account closed -- is the Hub
// describing an account this signer does not have, and the description has to
// travel back rather than read as consent. ACCOUNT_STATE_INVALID is the code
// whose action is "this closure does not apply", and the refusal names the
// account and nothing else: the frame's own manifest hash is the Hub's claim,
// and echoing it would label the answer with a value this signer did not
// verify, which the ProtocolError field's own rule already forbids.
//
// The announcement is answered exactly once -- a frame or an error, never
// both -- so a refused closure is not redelivered, while a storage failure
// returns the error and leaves the control due for the Hub's own retry.
func (w *Worker) accountClosed(ctx context.Context, about announcement) (*pairing.SignerFrame, error) {
	closure, err := w.closer.Close(ctx, about.AccountID, about.AccountManifestHash, about.Reason)
	if err != nil {
		if errors.Is(err, errorz.AccountStateInvalid) {
			return refuse(
				pairing.ErrorAccountStateInvalid,
				"this account cannot be closed in its current state",
				about,
			), nil
		}

		return nil, werr.Wrapf(err, "closing the announced account")
	}

	switch closure.Outcome {
	case accountservice.ClosureRetired:
		log.Debug().Str("account_id", about.AccountID.String()).
			Msg("the announced account is retired here")
	case accountservice.ClosureAlreadyTerminal:
		log.Debug().Str("account_id", about.AccountID.String()).
			Msg("the announced account was already terminal here")
	case accountservice.ClosureUnknown:
		log.Debug().Str("account_id", about.AccountID.String()).
			Msg("the announced account is not one this signer holds")
	default:
		// The service returned without an error, so the statement stands
		// whatever it named; only the log line is outcome-specific, and an
		// outcome this build predates is still silence on the wire.
		log.Debug().Str("account_id", about.AccountID.String()).
			Msg("the announced account closed under an outcome this worker does not name")
	}

	//nolint:nilnil // silence is the answer to a statement, not a failure.
	return nil, nil
}
