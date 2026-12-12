//nolint:testpackage // exercises the unexported vaultDecisionRefusal and transactionDecisionRefusal mappings, which the router cannot tell apart from their fallback.
package handlers

import (
	"errors"
	"net/http"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The refusal mappings are exercised here rather than only through the router
// because the router cannot tell them apart from their fallback.
//
// Routing the conflict sentinels through the default branch produces a
// byte-identical 409 today: every Conflict-kind sentinel resolves to 409
// through NewError, and ogen's encodeErrorResponse writes the same
// application/problem+json that *oas.ConflictProblem does. That equality is a
// coincidence of one shared, per-kind table, and these operations classify per
// operation. What this test pins is the classification itself: the mapping
// returns the contract's TYPED conflict response and no error at all, so a
// conflict that started travelling as a handler error would fail here even
// while the response body stayed the same.
func TestEveryDecisionConflictIsTypedRatherThanAHandlerError(t *testing.T) {
	t.Parallel()

	// The vault service raises errorz only — single-sentinel refusals with no
	// domain twin — so the vault arm of the ladder matches by identity against
	// errorz alone.
	t.Run("invitation", func(t *testing.T) {
		t.Parallel()

		for name, err := range map[string]error{
			"a different decision":   werr.Wrapf(errorz.VaultDecisionConflict, "already decided"),
			"no longer invited":      werr.Wrapf(errorz.VaultNotInvited, "not invited"),
			"an account in progress": werr.Wrapf(errorz.VaultAccountInProgress, "account in progress"),
			"the axes moved":         werr.Wrapf(errorz.VaultImmutableMismatch, "axes moved"),
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				answer, handlerErr := vaultDecisionRefusal(err)
				require.NoError(t, handlerErr,
					"a decision conflict travelled as a handler error instead of a typed response")

				problem, ok := answer.(*oas.ConflictProblem)
				require.True(t, ok, "unexpected response %T", answer)
				require.Equal(t, http.StatusConflict, problem.Status)
				require.NotEmpty(t, problem.Code)
			})
		}
	})

	t.Run("transaction", func(t *testing.T) {
		t.Parallel()

		for name, err := range map[string]error{
			"a different decision": werr.Wrapf(
				errors.Join(errorz.TransactionDecisionConflict, transactiondomain.ErrDecisionConflict),
				"already decided",
			),
			"no longer pending": werr.Wrapf(
				errors.Join(errorz.TransactionNotPending, transactiondomain.ErrNotPending),
				"not pending",
			),
			"the axes moved": werr.Wrapf(
				errors.Join(errorz.TransactionImmutableMismatch, transactiondomain.ErrImmutableMismatch),
				"axes moved",
			),
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				answer, handlerErr := transactionDecisionRefusal(err)
				require.NoError(t, handlerErr,
					"a decision conflict travelled as a handler error instead of a typed response")

				problem, ok := answer.(*oas.ConflictProblem)
				require.True(t, ok, "unexpected response %T", answer)
				require.Equal(t, http.StatusConflict, problem.Status)
			})
		}
	})
}

// The complement: an unclassified failure must NOT be typed. It travels as a
// handler error so the default problem renders it as a 500, and a refusal
// added later surfaces as a server fault rather than as a misfiled 409.
func TestAnUnclassifiedDecisionFailureTravelsAsAHandlerError(t *testing.T) {
	t.Parallel()

	invitationAnswer, err := vaultDecisionRefusal(
		werr.Wrapf(errorz.StorageFailure, "the database is unreachable"))
	require.Error(t, err)
	require.Nil(t, invitationAnswer)

	transactionAnswer, err := transactionDecisionRefusal(
		werr.Wrapf(errorz.StorageFailure, "the database is unreachable"))
	require.Error(t, err)
	require.Nil(t, transactionAnswer)
}
