package view

import (
	"time"

	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
)

// SettingsView is the addressing singleton as a manager sees it: the name its
// manager gave this signer, what the paired Hub last answered about that name,
// and the ceiling on how many accounts this signer may hold.
//
// Both halves of the row are here because both are read on this surface — the
// manager's own half by the settings resource, the Hub's answer by the status
// projection — and one row projects once. HubNameStatus is carried as the
// plain string the contract spells rather than the domain's typed value, the
// same discipline every other state on this boundary follows.
type SettingsView struct {
	Name          string
	HubName       string
	HubNameStatus string
	MaxAccounts   int64
	UpdatedAt     time.Time
}

// ToSettingsView projects the stored singleton. An empty Name is the never-named
// state: a name is never the empty string (the contract's minLength is 1) and
// nothing unnames a signer, so the emptiness is what the row said and the
// encoder omits it.
func ToSettingsView(value *domainsettings.Settings) SettingsView {
	return SettingsView{
		Name:          string(value.Name),
		HubName:       value.HubName,
		HubNameStatus: string(value.HubNameStatus),
		MaxAccounts:   int64(value.MaxAccounts),
		UpdatedAt:     value.UpdatedAt,
	}
}
