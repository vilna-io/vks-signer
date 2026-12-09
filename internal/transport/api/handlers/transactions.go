// The signing-intent half of the manager's surface. See invitations.go for
// why this file is its shape twice over and what the dupl suppression there
// covers.

package handlers

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// ListTransactions serves the signing intents this signer received.
func (h *Handler) ListTransactions(
	ctx context.Context,
	params oas.ListTransactionsParams,
) (oas.ListTransactionsRes, error) {
	resp, err := h.transactions.ListAndCount(ctx, decode.Principal(ctx), decode.ToTransactionListDTO(params))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the transaction page")
	}

	response, err := encode.ToTransactionList(resp.Items, resp.Pager, resp.Total)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the transaction page")
	}

	return response, nil
}

// GetTransaction serves one intent. Its resource {transaction_id} is the
// protocol IntentID, and what the manager reads is the typed view the signer
// computed from the intent it verified — never the canonical bytes themselves.
func (h *Handler) GetTransaction(
	ctx context.Context,
	params oas.GetTransactionParams,
) (oas.GetTransactionRes, error) {
	found, err := h.transactions.Find(ctx, decode.Principal(ctx), ids.IntentID(params.TransactionID))
	if err != nil {
		if errors.Is(err, errorz.TransactionNotFound) {
			return problem.NotFound(), nil
		}

		return nil, werr.Wrapf(err, "reading the transaction")
	}

	response, err := encode.ToTransactionResponse(found.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the transaction")
	}

	return response, nil
}

// ApproveTransaction and RejectTransaction commit a manager's decision.
//
// Both are bodyless for the same reason the invitation actions are: the path
// fixes the verdict and the intent this signer stored supplies everything the
// signed approval carries. Nothing here signs, and nothing here reaches a Hub.
//
// A 200 on approve means the decision is committed LOCALLY. It is not a claim
// that anything has been signed with the vault key, that a signing attempt has
// started, or that the Hub knows about it: the projection returned carries no
// attempt and no result, because an approval creates neither.
func (h *Handler) ApproveTransaction(
	ctx context.Context,
	params oas.ApproveTransactionParams,
) (oas.ApproveTransactionRes, error) {
	return h.decideTransaction(ctx, params.TransactionID, transactiondomain.DecisionApproved)
}

func (h *Handler) RejectTransaction(
	ctx context.Context,
	params oas.RejectTransactionParams,
) (oas.RejectTransactionRes, error) {
	return h.decideTransaction(ctx, params.TransactionID, transactiondomain.DecisionRejected)
}

// transactionDecisionRes is the response set BOTH decision operations declare.
type transactionDecisionRes interface {
	oas.ApproveTransactionRes
	oas.RejectTransactionRes
}

func (h *Handler) decideTransaction(
	ctx context.Context,
	transactionID uuid.UUID,
	decision transactiondomain.Decision,
) (transactionDecisionRes, error) {
	decided, err := h.transactions.DecideAuthenticated(
		ctx,
		decode.Principal(ctx),
		decode.ToTransactionDecideDTO(transactionID, decision),
	)
	if err != nil {
		return transactionDecisionRefusal(err)
	}

	response, err := encode.ToTransactionResponse(decided.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the decided transaction")
	}

	return response, nil
}

// transactionDecisionRefusal is the invitation mapping's twin, over this
// aggregate's own vocabulary. The application classifies each outcome of the
// decision with its public sentinel; what stays here is which response type the
// contract gives each one.
func transactionDecisionRefusal(err error) (transactionDecisionRes, error) {
	switch {
	case errors.Is(err, errorz.TransactionNotFound):
		return problem.NotFound(), nil
	case errors.Is(err, errorz.TransactionDecisionConflict):
		return problem.Conflict(errorz.Resolve(errorz.TransactionDecisionConflict)), nil
	case errors.Is(err, errorz.TransactionNotPending):
		return problem.Conflict(errorz.Resolve(errorz.TransactionNotPending)), nil
	case errors.Is(err, errorz.TransactionImmutableMismatch):
		return problem.Conflict(errorz.Resolve(errorz.TransactionImmutableMismatch)), nil
	case errors.Is(err, errorz.TransactionExpired):
		return problem.Precondition(errorz.Resolve(errorz.TransactionExpired)), nil
	default:
		return nil, werr.Wrapf(err, "deciding the transaction")
	}
}
