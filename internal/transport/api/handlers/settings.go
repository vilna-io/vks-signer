package handlers

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// GetSettings reports the settings singleton. A row that was never written is
// no settings resource at all: absence is the 404 this operation declares
// rather than an empty object, because a settings row with nothing in it is
// not a value this service can produce — every write creates one with at
// least a ceiling.
func (h *Handler) GetSettings(ctx context.Context,
	_ oas.GetSettingsParams,
) (oas.GetSettingsRes, error) {
	found, err := h.settings.Get(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "reading signer settings")
	}

	if found.Item == nil {
		return problem.NotFound(), nil
	}

	return encode.ToSettingsResponse(*found.Item), nil
}

// UpdateSettings writes the fields present, and only the fields present, in one
// application call: the contract declares the update partial (a body carrying
// only max_accounts creates nameless settings, which pairing — not this write —
// refuses to act on), and the response always carries the whole stored row.
//
// The generated decoder enforces every field rule the contract's schema can
// express — minProperties: 1, so an empty object never reaches this handler;
// the name's length; the ceiling's range — and answers each refusal as the
// boundary's fixed 400.
//
// The name's character rules are the domain's own (settings.ParseName), so a
// name the rule refuses arrives at the application and is answered as this
// operation's 400 rather than rejected by the router.
func (h *Handler) UpdateSettings(
	ctx context.Context,
	req *oas.UpdateSettingsRequest,
	_ oas.UpdateSettingsParams,
) (oas.UpdateSettingsRes, error) {
	resp, err := h.settings.Update(ctx, decode.Principal(ctx), decode.ToSettingsUpdate(req))
	if err != nil {
		return updateSettingsRefusal(err)
	}

	return encode.ToSettingsResponse(resp.Item), nil
}

// updateSettingsRefusal maps the settings vocabulary onto the responses this
// operation declares. The two InvalidArgument sentinels are the refusals this
// use case produces — the name rule the domain's ParseName raises, and the
// range the storage CHECK would enforce — so matching them by identity is the
// classification and no code table shadows it. The range refusal is only ever
// about the ceiling, which is the axis it names. Anything unclassified falls
// through to the default problem, so a refusal added later surfaces as a 500
// rather than as a misfiled 400.
func updateSettingsRefusal(err error) (oas.UpdateSettingsRes, error) {
	switch {
	case errors.Is(err, errorz.SignerNameInvalid):
		return problem.InvalidRequest(errorz.Resolve(errorz.SignerNameInvalid)), nil
	case errors.Is(err, errorz.SignerSettingsInvalid):
		resolved := errorz.Resolve(errorz.SignerSettingsInvalid)

		return problem.InvalidRequestField(resolved, "max_accounts"), nil
	default:
		return nil, werr.Wrapf(err, "updating signer settings")
	}
}
