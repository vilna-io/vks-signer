//nolint:testpackage // exercises the unexported refusal mappings of the decision routes, which the router cannot tell apart from their fallback.
package handlers

import (
	"errors"
	"net/http"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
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

// Every refusal of a decision on a later version is the contract's typed
// response, with the status the contract gives its code and the code itself.
func TestEveryLaterVersionRefusalIsTypedWithItsCode(t *testing.T) {
	t.Parallel()

	for code, status := range map[*errorz.Error]int{
		errorz.InvitationNotFound:            http.StatusNotFound,
		errorz.InvitationNotPending:          http.StatusConflict,
		errorz.InvitationWithdrawn:           http.StatusConflict,
		errorz.InvitationSiblingLive:         http.StatusConflict,
		errorz.VaultRestoredFromBackup:       http.StatusConflict,
		errorz.InvitationExpired:             http.StatusUnprocessableEntity,
		errorz.InvitationMarksMissing:        http.StatusUnprocessableEntity,
		errorz.InvitationAccountsUnconfirmed: http.StatusUnprocessableEntity,
	} {
		answer, err := vaultDecisionRefusal(werr.Wrapf(code, "refused"))
		require.NoError(t, err, "%s travelled as a handler error", code.Code())

		var gotStatus int

		var gotCode string

		switch problem := answer.(type) {
		case *oas.NotFoundProblem:
			gotStatus, gotCode = problem.Status, problem.Code
		case *oas.ConflictProblem:
			gotStatus, gotCode = problem.Status, problem.Code
		case *oas.PreconditionProblem:
			gotStatus, gotCode = problem.Status, problem.Code
		default:
			t.Fatalf("%s: unexpected response %T", code.Code(), answer)
		}

		require.Equal(t, status, gotStatus, code.Code())
		require.Equal(t, code.Code(), gotCode)
	}
}

// Every refusal of a revocation is the contract's typed response, with the
// status the contract gives its code, and a refusal for a reason carries
// exactly that reason as its detail.
func TestEveryRevocationRefusalIsTypedWithItsCodeAndReason(t *testing.T) {
	t.Parallel()

	for code, status := range map[*errorz.Error]int{
		errorz.InvitationNotFound:      http.StatusNotFound,
		errorz.VaultRestoredFromBackup: http.StatusConflict,
		errorz.InvitationMarksMissing:  http.StatusUnprocessableEntity,
	} {
		got := problemOf(t, revocationRefusal, werr.Wrapf(code, "refused"))
		require.Equal(t, status, got.status, code.Code())
		require.Equal(t, code.Code(), got.code)
	}

	for _, reason := range vault.RevocationRefusalValues() {
		got := problemOf(t, revocationRefusal, werr.Wrapf(
			errorz.InvitationRevocationNotAllowed.WithParam(errorz.ParamReason, reason.String()), "refused"))
		require.Equal(t, typedProblem{
			status: http.StatusUnprocessableEntity, code: "invitation.revocation_not_allowed", detail: reason.String(),
		}, got)
	}

	for _, err := range []error{
		werr.Wrapf(errorz.InvitationRevocationNotAllowed, "refused for no reason"),
		werr.Wrapf(errorz.InvitationRevocationNotAllowed.WithParam(errorz.ParamReason, "unknown_hash"), "refused"),
		werr.Wrapf(errorz.StorageFailure, "the database is unreachable"),
	} {
		answer, handlerErr := revocationRefusal(err)
		require.Error(t, handlerErr, "a refusal without a reason the contract names was typed")
		require.Nil(t, answer)
	}
}

// Every refusal of a removal record is the contract's typed response, with
// the status the contract gives its code, and a refusal for a reason
// carries exactly that reason as its detail.
func TestEveryRemovalRefusalIsTypedWithItsCodeAndReason(t *testing.T) {
	t.Parallel()

	for code, status := range map[*errorz.Error]int{
		errorz.VaultNotFound:           http.StatusNotFound,
		errorz.VaultRestoredFromBackup: http.StatusConflict,
	} {
		got := problemOf(t, removalRefusal, werr.Wrapf(code, "refused"))
		require.Equal(t, status, got.status, code.Code())
		require.Equal(t, code.Code(), got.code)
	}

	for _, reason := range vault.RemovalRefusalValues() {
		got := problemOf(t, removalRefusal, werr.Wrapf(
			errorz.VaultRemovalNotAllowed.WithParam(errorz.ParamReason, reason.String()), "refused"))
		require.Equal(t, typedProblem{
			status: http.StatusUnprocessableEntity, code: "vault.removal_not_allowed", detail: reason.String(),
		}, got)
	}

	for _, err := range []error{
		werr.Wrapf(errorz.VaultRemovalNotAllowed, "refused for no reason"),
		werr.Wrapf(errorz.VaultRemovalNotAllowed.WithParam(errorz.ParamReason, "too_early"), "refused"),
		werr.Wrapf(errorz.StorageFailure, "the database is unreachable"),
	} {
		answer, handlerErr := removalRefusal(err)
		require.Error(t, handlerErr, "a refusal without a reason the contract names was typed")
		require.Nil(t, answer)
	}
}

// typedProblem is what a typed problem response says.
type typedProblem struct {
	status       int
	code, detail string
}

// problemOf maps err with refusal and reads the typed problem it answers.
func problemOf[R any](t *testing.T, refusal func(error) (R, error), err error) typedProblem {
	t.Helper()

	answer, handlerErr := refusal(err)
	require.NoError(t, handlerErr, "a refusal travelled as a handler error")

	switch problem := any(answer).(type) {
	case *oas.NotFoundProblem:
		return typedProblem{status: problem.Status, code: problem.Code, detail: problem.Detail}
	case *oas.ConflictProblem:
		return typedProblem{status: problem.Status, code: problem.Code, detail: problem.Detail}
	case *oas.PreconditionProblem:
		return typedProblem{status: problem.Status, code: problem.Code, detail: problem.Detail}
	default:
		t.Fatalf("unexpected response %T", answer)

		return typedProblem{}
	}
}
