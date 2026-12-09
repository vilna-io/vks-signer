package encode

import (
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ToSettingsResponse renders the manager's half of the row onto the contract.
// The Hub's half rides in the same projection — one row projects once — and
// appears in the status rather than here, because it is not a setting the
// manager owns.
func ToSettingsResponse(found view.SettingsView) *oas.SettingsResponse {
	return &oas.SettingsResponse{
		Item: oas.Settings{
			Name:        optString(found.Name),
			MaxAccounts: found.MaxAccounts,
			UpdatedAt:   found.UpdatedAt,
		},
	}
}

// optString spells the empty string absent: a name of "" is the row's
// never-named state, and the contract carries it as a missing field rather
// than as a value the schema itself forbids (minLength 1).
func optString(value string) oas.OptString {
	if value == "" {
		return oas.OptString{Value: "", Set: false}
	}

	return oas.NewOptString(value)
}
