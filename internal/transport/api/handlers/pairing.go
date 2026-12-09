package handlers

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// GetHubPairing reports the singleton Hub relationship. All three states are
// answered by this one read: the committed pairing's own state wins, then the
// one attempt this process holds in memory, and neither is unpaired.
func (h *Handler) GetHubPairing(ctx context.Context,
	_ oas.GetHubPairingParams,
) (oas.GetHubPairingRes, error) {
	found, err := h.pairing.Hub(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the Hub pairing")
	}

	response, err := encode.ToHubPairingResponse(found)
	if err != nil {
		return nil, werr.Wrapf(err, "encoding the Hub pairing")
	}

	return response, nil
}

// BeginHubPairing exchanges an enrollment token for public Hub identity.
// The token is accepted once in the request body and is never returned.
// An unnamed signer receives signer.name_required (422); the manager must set
// a name through PUT /v1/settings before pairing.
func (h *Handler) BeginHubPairing(
	ctx context.Context,
	req *oas.BeginHubPairingRequest,
	_ oas.BeginHubPairingParams,
) (oas.BeginHubPairingRes, error) {
	pending, err := h.pairing.BeginAuthenticated(ctx, decode.Principal(ctx), req.EnrollmentToken)
	if err != nil {
		return beginRefusal(err)
	}

	return encode.ToBeginHubPairingResponse(pending.Item), nil
}

// ConfirmHubPairing commits the pending enrollment. It is bodyless: the action
// is fixed by the path, and the values being committed are the ones the
// manager already saw — nothing the caller sends could change them.
func (h *Handler) ConfirmHubPairing(ctx context.Context,
	_ oas.ConfirmHubPairingParams,
) (oas.ConfirmHubPairingRes, error) {
	committed, err := h.pairing.ConfirmAuthenticated(ctx, decode.Principal(ctx))
	if err != nil {
		return confirmRefusal(err)
	}

	return encode.ToConfirmedHubPairing(committed.Item), nil
}

// CancelHubPairing discards any pending enrollment. It is bodyless and
// idempotent: cancelling nothing is a manager pressing the button twice, not
// an error, and it never touches a committed pairing.
func (h *Handler) CancelHubPairing(ctx context.Context,
	_ oas.CancelHubPairingParams,
) (oas.CancelHubPairingRes, error) {
	err := h.pairing.CancelAuthenticated(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "cancelling the Hub pairing")
	}

	return &oas.CancelHubPairingNoContent{}, nil
}

// beginRefusal and confirmRefusal map the pairing vocabulary onto the contract
// responses each operation declares.
//
// The classification lives here rather than in errorz because it is per
// operation: 422 means "the request is valid but the resource state does not
// permit this action", which the contract declares for pairing and for nothing
// else, and a code-to-kind table shared by every route cannot express it. Each
// arm fixes the status and names the sentinel it falls back to (resolveOr),
// so the wire answer stays in the dot-form vocabulary whichever half of the
// raise reached here. Anything unclassified falls through to the default
// branch, so a new failure mode surfaces as a 500 rather than as a misfiled
// 409.
//
// No branch scrubs the token, and none needs to: every problem detail this
// boundary writes is a registry sentinel's curated constant or the fixed
// transport detail, never a raise site's own message, and the default branch
// travels through NewError which renders backend.failure's constant for
// anything unclassified. The only text that could have carried the credential
// — the error's own — no longer reaches the wire at all, which is a
// structural guarantee rather than the per-message check this file used to
// carry.
func beginRefusal(err error) (oas.BeginHubPairingRes, error) {
	switch {
	case errors.Is(err, errorz.SignerNameRequired):
		// The signer was never named: the manager names it through the
		// settings before pairing, and the answer is the precondition begin
		// declares, with the sentinel's own detail.
		return problem.Precondition(errorz.Resolve(errorz.SignerNameRequired)), nil
	case errors.Is(err, pairing.ErrTokenMalformed):
		return problem.InvalidRequest(problem.ResolveOr(err, errorz.PairingTokenMalformed)), nil
	case errors.Is(err, pairing.ErrTokenRefused):
		return problem.InvalidRequest(problem.ResolveOr(err, errorz.PairingTokenRefused)), nil
	case errors.Is(err, pairing.ErrAlreadyPaired):
		return problem.Conflict(problem.ResolveOr(err, errorz.PairingAlreadyPaired)), nil
	case errors.Is(err, pairing.ErrEnrollmentPending):
		return problem.Conflict(problem.ResolveOr(err, errorz.PairingAlreadyPending)), nil
	case errors.Is(err, pairing.ErrHubSubstitution):
		// The service raises substitution alongside one of the three specific
		// sentinels — relay, identity or key mismatch — so the resolved code
		// names which value was swapped; the fallback covers a raise that
		// arrives without its classification, and the relay mismatch is the
		// substitution the enrollment token itself pins.
		return problem.Conflict(problem.ResolveOr(err, errorz.PairingHubRelayMismatch)), nil
	case errors.Is(err, pairing.ErrEnrollmentExpired):
		// A Hub that answered with a window already closed: the request was
		// valid, the enrollment is not usable. That is a precondition, and it
		// is the status begin declares for one.
		return problem.Precondition(problem.ResolveOr(err, errorz.PairingExpired)), nil
	case errors.Is(err, pairing.ErrHubUnavailable):
		return problem.Unavailable(problem.ResolveOr(err, errorz.PairingHubUnavailable)), nil
	default:
		// The wrapped error, never its text on the wire: the default response
		// renders what errorz resolves, and an unclassified failure answers
		// as backend.failure with the sentinel's curated detail.
		return nil, werr.Wrapf(err, "beginning the Hub pairing")
	}
}

func confirmRefusal(err error) (oas.ConfirmHubPairingRes, error) {
	switch {
	case errors.Is(err, pairing.ErrNoPendingEnrollment):
		return problem.Precondition(problem.ResolveOr(err, errorz.PairingNotPending)), nil
	case errors.Is(err, pairing.ErrEnrollmentExpired):
		return problem.Precondition(problem.ResolveOr(err, errorz.PairingExpired)), nil
	case errors.Is(err, pairing.ErrHubSubstitution):
		// See beginRefusal: the resolved code names which value was swapped,
		// and the relay mismatch is the fallback for an unclassified raise.
		return problem.Conflict(problem.ResolveOr(err, errorz.PairingHubRelayMismatch)), nil
	case errors.Is(err, pairing.ErrIdentityRejected):
		return problem.Conflict(problem.ResolveOr(err, errorz.PairingIdentityRejected)), nil
	case errors.Is(err, pairing.ErrAlreadyPaired):
		return problem.Conflict(problem.ResolveOr(err, errorz.PairingAlreadyPaired)), nil
	case errors.Is(err, pairing.ErrTokenRefused):
		// On confirm the client held a token the Hub had already disowned:
		// a precondition on the client's side, not a malformed request, which
		// is why this arm answers 422 where begin's answered 400.
		return problem.Precondition(problem.ResolveOr(err, errorz.PairingTokenRefused)), nil
	case errors.Is(err, pairing.ErrHubUnavailable):
		return problem.Unavailable(problem.ResolveOr(err, errorz.PairingHubUnavailable)), nil
	default:
		return nil, werr.Wrapf(err, "confirming the Hub pairing")
	}
}
