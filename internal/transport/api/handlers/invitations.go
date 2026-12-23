// The invitation half of the manager's surface: two reads and two decisions.
//
// An invitation IS a vault in the invited state — the same aggregate,
// the same identifier, seen through one state filter. There is no invitation
// service and no invitation storage behind this file: the reads project the
// vault collection the vaults.go handlers serve, and the decisions are the
// vault service's own Decide. The state filter is applied in the DATABASE,
// before the count and before the page: an invitation collection paged over
// the whole vault table and filtered afterwards answers a page of decided
// vaults with zero items beside a total that counts them, so a manager with
// one invitation among fifty sees empty pages while a decision is outstanding.
//
// This file and transactions.go are deliberately the same shape twice: the
// list/get adapters, which differ only in which application service they
// reach and which projection they render, and the decision handlers and their
// refusal mapping, which differ in the aggregate's own error vocabulary and in
// the pair of generated response interfaces each helper must satisfy. Folding
// either half into a generic helper would hide exactly the facts these files
// exist to state, and neither half can be shared anyway: oas.AcceptInvitationRes
// and oas.ApproveTransactionRes are unrelated types, so one function cannot
// return both.

package handlers

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// ListInvitations serves the vaults in `invited`, paged and counted over that
// slice alone. The query crosses to the application unchanged — the invitation
// surface imposes no order of its own — and the total that comes back
// describes the rows the page holds.
func (h *Handler) ListInvitations(
	ctx context.Context,
	params oas.ListInvitationsParams,
) (oas.ListInvitationsRes, error) {
	resp, err := h.vaults.ListInvitations(ctx, decode.Principal(ctx), decode.ToInvitationListDTO(params))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the invitation page")
	}

	response, err := encode.ToInvitationList(resp.Items, resp.Pager, resp.Total)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the invitation page")
	}

	return response, nil
}

// GetInvitation serves one invitation by the vault's own id: the two are one
// resource, and the route's {invitation_id} maps onto VaultID with no second
// identifier minted anywhere.
//
// A vault that is no longer invited is not an invitation. The projection
// answers 404 rather than showing a decided vault on a surface whose every
// action assumes a pending decision.
func (h *Handler) GetInvitation(
	ctx context.Context,
	params oas.GetInvitationParams,
) (oas.GetInvitationRes, error) {
	found, err := h.vaults.FindInvitation(ctx, decode.Principal(ctx), ids.VaultID(params.InvitationID))
	if err != nil {
		if errors.Is(err, errorz.VaultNotFound) {
			return problem.NotFound(), nil
		}

		return nil, werr.Wrapf(err, "reading the invitation")
	}

	// The projection carries the state as the word the contract spells; the
	// domain owns what that word admits, so the question is asked of the
	// domain rather than answered by a list of state names kept here.
	if !vault.State(found.Item.State).AwaitingDecision() {
		return problem.NotFound(), nil
	}

	response, err := encode.ToVaultResponse(found.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the invitation")
	}

	return response, nil
}

// AcceptInvitation and RejectInvitation commit a manager's decision.
//
// Both are bodyless: the path fixes the verdict, and every other field the
// signed artifact carries comes from the vault this signer already stored.
// There is nothing for a caller to send, so there is nothing for this
// boundary to validate or pass through — and nothing here signs anything.
//
// A 200 means the decision is committed LOCALLY. It is not a claim that the
// Hub has received it, accepted it, or that any ceremony has started; the
// projection returned is this signer's own row.
func (h *Handler) AcceptInvitation(
	ctx context.Context,
	params oas.AcceptInvitationParams,
) (oas.AcceptInvitationRes, error) {
	return h.decideInvitation(ctx, params.InvitationID, vault.DecisionAccepted)
}

func (h *Handler) RejectInvitation(
	ctx context.Context,
	params oas.RejectInvitationParams,
) (oas.RejectInvitationRes, error) {
	return h.decideInvitation(ctx, params.InvitationID, vault.DecisionRejected)
}

// invitationDecisionRes is the response set BOTH decision operations declare.
// Writing the shared helper against it is what lets one implementation serve
// two operations without either of them losing the type the contract gives it.
type invitationDecisionRes interface {
	oas.AcceptInvitationRes
	oas.RejectInvitationRes
}

func (h *Handler) decideInvitation(
	ctx context.Context,
	invitationID uuid.UUID,
	decision vault.Decision,
) (invitationDecisionRes, error) {
	decided, err := h.vaults.DecideAuthenticated(
		ctx,
		decode.Principal(ctx),
		decode.ToVaultDecideDTO(invitationID, decision),
	)
	if err != nil {
		return vaultDecisionRefusal(err)
	}

	response, err := encode.ToVaultResponse(decided.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the decided invitation")
	}

	return response, nil
}

// vaultDecisionRefusal maps the vault decision vocabulary onto the responses
// these two operations declare.
//
// The vault service raises errorz only — single-sentinel refusals with no
// domain twin — so every arm matches by identity against errorz directly and
// there is no dual-sentinel fallback to resolve through.
//
// The classification is per operation and lives here rather than in errorz for
// the reason the pairing refusals already state: 422 means "the request is
// valid but the resource state does not permit this action", and a
// code-to-status table shared by every route cannot express it. An expired
// vault is exactly that — the request was well formed, the window is shut — so
// it is a precondition here and not whatever its kind maps to elsewhere.
//
// Anything unclassified falls through to the default problem, so a refusal
// added later surfaces as a 500 rather than as a misfiled 409.
func vaultDecisionRefusal(err error) (invitationDecisionRes, error) {
	switch {
	case errors.Is(err, errorz.VaultNotFound):
		return problem.NotFound(), nil
	case errors.Is(err, errorz.VaultExpired):
		return problem.Precondition(errorz.Resolve(errorz.VaultExpired)), nil
	case errors.Is(err, errorz.VaultDecisionConflict):
		return problem.Conflict(errorz.Resolve(errorz.VaultDecisionConflict)), nil
	case errors.Is(err, errorz.VaultNotInvited):
		return problem.Conflict(errorz.Resolve(errorz.VaultNotInvited)), nil
	case errors.Is(err, errorz.VaultAccountInProgress):
		return problem.Conflict(errorz.Resolve(errorz.VaultAccountInProgress)), nil
	case errors.Is(err, errorz.VaultImmutableMismatch):
		return problem.Conflict(errorz.Resolve(errorz.VaultImmutableMismatch)), nil
	default:
		return nil, werr.Wrapf(err, "deciding the vault")
	}
}
