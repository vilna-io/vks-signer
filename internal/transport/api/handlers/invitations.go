// The invitation half of the manager's surface: two reads, the two
// decisions on an invitation, and the revocation of an acceptance.
//
// An invitation is one vault version this signer was asked to decide on:
// the first version of a vault (its id is the vault's) or a later version
// (its own id). The reads are the vault service's own list and lookup over
// both kinds, filtered by the shown state in the database before the count
// and the page. The decisions and the revocation are the vault service's,
// which decides each kind its own way.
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
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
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

// AcceptInvitation and RejectInvitation commit a manager's decision on an
// invitation.
//
// The path fixes the verdict, and every field the signed artifact carries
// comes from what this signer already stored. An acceptance's body is what
// the managers confirmed: it reaches the service as they sent it, which
// compares it, for a later version, with what this signer computes itself,
// and reads none of it for a vault's first version. Nothing here signs
// anything.
//
// A 200 means the decision is committed LOCALLY. It is not a claim that the
// Hub has received it, accepted it, or that any ceremony has started; the
// invitation returned is this signer's own row.
func (h *Handler) AcceptInvitation(
	ctx context.Context,
	req oas.OptAcceptInvitationRequest,
	params oas.AcceptInvitationParams,
) (oas.AcceptInvitationRes, error) {
	decided, err := h.vaults.AcceptInvitation(ctx, decode.Principal(ctx), decode.ToAcceptDTO(params.InvitationID, req))
	if err != nil {
		return vaultDecisionRefusal(err)
	}

	return decidedInvitation(decided)
}

func (h *Handler) RejectInvitation(
	ctx context.Context,
	params oas.RejectInvitationParams,
) (oas.RejectInvitationRes, error) {
	decided, err := h.vaults.RejectInvitation(ctx, decode.Principal(ctx), ids.InvitationID(params.InvitationID))
	if err != nil {
		return vaultDecisionRefusal(err)
	}

	return decidedInvitation(decided)
}

// RevokeInvitation commits the managers' revocation of their acceptance of a
// later version. The one thing the request carries is their confirmation
// that a participant did not accept the version; every condition is judged
// by the service on what this signer stored. A 200 means the revocation is
// committed locally, as for a decision.
func (h *Handler) RevokeInvitation(
	ctx context.Context,
	req *oas.RevokeInvitationRequest,
	params oas.RevokeInvitationParams,
) (oas.RevokeInvitationRes, error) {
	revoked, err := h.vaults.RevokeInvitation(ctx, decode.Principal(ctx),
		decode.ToRevokeDTO(params.InvitationID, req))
	if err != nil {
		return revocationRefusal(err)
	}

	response, err := encode.ToInvitationResponse(revoked.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the invitation after the revocation")
	}

	return response, nil
}

// revocationRefusal maps a refused revocation onto the responses the
// operation declares: invitation.not_found, the restore mark, the missing
// confirmation, and invitation.revocation_not_allowed with its reason as the
// detail -- one of the reasons the contract names, which the service chose
// from a closed set and nothing the caller sent. A refusal without such a
// reason, and anything unclassified, travels as a handler error.
func revocationRefusal(err error) (oas.RevokeInvitationRes, error) {
	switch {
	case errors.Is(err, errorz.InvitationNotFound):
		return problem.NotFoundAs(errorz.Resolve(errorz.InvitationNotFound)), nil
	case errors.Is(err, errorz.VaultRestoredFromBackup):
		return problem.Conflict(errorz.Resolve(errorz.VaultRestoredFromBackup)), nil
	case errors.Is(err, errorz.InvitationMarksMissing):
		return problem.Precondition(errorz.Resolve(errorz.InvitationMarksMissing)), nil
	case errors.Is(err, errorz.InvitationRevocationNotAllowed):
		resolved := errorz.Resolve(err)

		reason, parseErr := vault.ParseRevocationRefusal(resolved.Params[errorz.ParamReason])
		if parseErr != nil {
			return nil, werr.Wrapf(errors.Join(err, parseErr), "a revocation was refused without a reason")
		}

		resolved.Detail = reason.String()

		return problem.Precondition(resolved), nil
	default:
		return nil, werr.Wrapf(err, "revoking the acceptance")
	}
}

// invitationDecisionRes is the response set BOTH decision operations declare.
// Writing the shared helper against it is what lets one implementation serve
// two operations without either of them losing the type the contract gives it.
type invitationDecisionRes interface {
	oas.AcceptInvitationRes
	oas.RejectInvitationRes
}

func decidedInvitation(decided vaultservice.InvitationResp) (invitationDecisionRes, error) {
	response, err := encode.ToInvitationResponse(decided.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the decided invitation")
	}

	return response, nil
}

// vaultDecisionRefusal maps the decision vocabulary onto the responses these
// two operations declare: the invitation codes of a later version and the
// vault codes of a first version. A vault the decision cannot find is an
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
	if errors.Is(err, errorz.VaultNotFound) || errors.Is(err, errorz.InvitationNotFound) {
		return problem.NotFoundAs(errorz.Resolve(errorz.InvitationNotFound)), nil
	}

	for _, code := range []*errorz.Error{
		errorz.InvitationNotPending, errorz.InvitationWithdrawn, errorz.InvitationSiblingLive,
		errorz.VaultRestoredFromBackup, errorz.VaultDecisionConflict, errorz.VaultNotInvited,
		errorz.VaultAccountInProgress, errorz.VaultImmutableMismatch,
	} {
		if errors.Is(err, code) {
			return problem.Conflict(errorz.Resolve(code)), nil
		}
	}

	for _, code := range []*errorz.Error{
		errorz.InvitationExpired, errorz.InvitationMarksMissing, errorz.InvitationAccountsUnconfirmed,
		errorz.VaultExpired,
	} {
		if errors.Is(err, code) {
			return problem.Precondition(errorz.Resolve(code)), nil
		}
	}

	return nil, werr.Wrapf(err, "deciding the vault")
}
