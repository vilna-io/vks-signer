// The invitation half of the manager's surface: two reads, two decisions on
// a vault's first version, and the revocation of an acceptance.
//
// An invitation is one vault version this signer was asked to decide on:
// the first version of a vault (its id is the vault's) or a later version
// (its own id). The reads are the vault service's own list and lookup over
// both kinds, filtered by the shown state in the database before the count
// and the page. The decisions on a first version are the vault service's
// Decide; a decision on a later version and a revocation are not served by
// this build, and the revocation route answers so.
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
	ht "github.com/ogen-go/ogen/http"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// ListInvitations serves one page of the managers' invitations of both
// kinds, in the shown states the request names (none: every state).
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

// GetInvitation serves one invitation by its id, in whatever state it is: a
// decided invitation is still one the managers can read. An id no invitation
// carries is 404 invitation.not_found.
func (h *Handler) GetInvitation(
	ctx context.Context,
	params oas.GetInvitationParams,
) (oas.GetInvitationRes, error) {
	found, err := h.vaults.FindInvitation(ctx, decode.Principal(ctx), ids.InvitationID(params.InvitationID))
	if err != nil {
		if errors.Is(err, errorz.InvitationNotFound) {
			return problem.NotFoundAs(errorz.Resolve(errorz.InvitationNotFound)), nil
		}

		return nil, werr.Wrapf(err, "reading the invitation")
	}

	response, err := encode.ToInvitationResponse(found.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the invitation")
	}

	return response, nil
}

// AcceptInvitation and RejectInvitation commit a manager's decision on a
// vault's first version.
//
// The path fixes the verdict, and every other field the signed artifact
// carries comes from the vault this signer already stored. A first version
// needs no body, and a well-formed one is ignored: nothing in it is passed
// through, and nothing here signs anything.
//
// A 200 means the decision is committed LOCALLY. It is not a claim that the
// Hub has received it, accepted it, or that any ceremony has started; the
// invitation returned is this signer's own row.
func (h *Handler) AcceptInvitation(
	ctx context.Context,
	_ oas.OptAcceptInvitationRequest,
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

// RevokeInvitation is not served by this build: it answers 501 before
// reading anything, so no acceptance is ever revoked here.
func (*Handler) RevokeInvitation(
	_ context.Context,
	_ *oas.RevokeInvitationRequest,
	_ oas.RevokeInvitationParams,
) (oas.RevokeInvitationRes, error) {
	return nil, werr.Wrapf(ht.ErrNotImplemented, "revoking an acceptance")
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

	response, err := encode.ToInvitationResponse(decided.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the decided invitation")
	}

	return response, nil
}

// vaultDecisionRefusal maps the vault decision vocabulary onto the responses
// these two operations declare. A vault the decision cannot find is an
// invitation this signer does not have: invitation.not_found, the code these
// routes name.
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
		return problem.NotFoundAs(errorz.Resolve(errorz.InvitationNotFound)), nil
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
