package handlers

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
	"github.com/vilna-io/vks-signer/internal/view"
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

	return &oas.SettingsResponse{Item: settingsItem(*found.Item)}, nil
}

// UpdateSettings writes the fields present, and only the fields present: the
// contract declares the update partial (a body carrying only max_accounts
// creates nameless settings, which pairing — not this write — refuses to act
// on), and the response always carries the whole stored row.
//
// The generated decoder enforces every field rule the contract's schema can
// express — minProperties: 1, so an empty object never reaches this handler;
// the name's length; the ceiling's range — and answers each refusal as the
// boundary's fixed 400.
//
// The name's character rules are the domain's own (settings.ParseName), so a
// name the rule refuses arrives at SetName and is answered as this operation's
// 400 rather than rejected by the router.
func (h *Handler) UpdateSettings(
	ctx context.Context,
	req *oas.UpdateSettingsRequest,
	_ oas.UpdateSettingsParams,
) (oas.UpdateSettingsRes, error) {
	var (
		found   view.SettingsView
		written bool
	)

	if req.Name.Set {
		resp, err := h.settings.SetNameAuthenticated(ctx, decode.Principal(ctx), req.Name.Value)
		if err != nil {
			return updateSettingsRefusal(err, "name")
		}

		found, written = resp.Item, true
	}

	if req.MaxAccounts.Set {
		resp, err := h.settings.SetMaxAccountsAuthenticated(ctx, decode.Principal(ctx), int(req.MaxAccounts.Value))
		if err != nil {
			return updateSettingsRefusal(err, "max_accounts")
		}

		found, written = resp.Item, true
	}

	// The contract's minProperties: 1 means the generated decoder never lets a
	// body with neither field reach this handler, so reaching here having
	// written nothing is a bug in this process rather than a client error, and
	// the default problem says so.
	if !written {
		return nil, werr.Wrapf(errorz.BackendFailure, "the settings write produced no stored row")
	}

	return &oas.SettingsResponse{Item: settingsItem(found)}, nil
}

// updateSettingsRefusal maps the settings vocabulary onto the responses this
// operation declares. The two InvalidArgument sentinels are the refusals this
// use case produces — the name rule the domain's ParseName raises, and the
// range the storage CHECK would enforce — so matching them by identity is the
// classification and no code table shadows it. The field parameter names the
// axis the manager must fix; it is the adapter's own knowledge of which write
// was being attempted, not anything derived from the error. Anything
// unclassified falls through to the default problem, so a refusal added later
// surfaces as a 500 rather than as a misfiled 400.
func updateSettingsRefusal(err error, field string) (oas.UpdateSettingsRes, error) {
	switch {
	case errors.Is(err, errorz.SignerNameInvalid):
		return problem.InvalidRequest(errorz.Resolve(errorz.SignerNameInvalid)), nil
	case errors.Is(err, errorz.SignerSettingsInvalid):
		resolved := errorz.Resolve(errorz.SignerSettingsInvalid)

		return problem.InvalidRequest(resolved,
			oas.ProblemFieldsItem{Name: field, Reason: resolved.Detail}), nil
	default:
		return nil, werr.Wrapf(err, "updating signer settings")
	}
}

// settingsItem renders the manager's half of the row onto the contract. The
// Hub's half rides in the same projection — one row projects once — and
// appears in Status rather than here, because it is not a setting the manager
// owns. The name is optional in both directions: absent until written, and
// absent again never (nothing unnames a signer).
func settingsItem(found view.SettingsView) oas.Settings {
	return oas.Settings{
		Name:        optStringFrom(found.Name),
		MaxAccounts: found.MaxAccounts,
		UpdatedAt:   found.UpdatedAt,
	}
}

// optStringFrom spells the empty string absent: a name of "" is the row's
// never-named state, and the contract carries it as a missing field rather
// than as a value the schema itself forbids (minLength 1).
func optStringFrom(value string) oas.OptString {
	if value == "" {
		return oas.OptString{Value: "", Set: false}
	}

	return oas.NewOptString(value)
}
