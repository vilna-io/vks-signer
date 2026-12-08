package settingsservice

import (
	"github.com/vilna-io/vks-signer/internal/view"
)

// OneResp is the stored settings row after a write. There is no References
// field: a settings projection composes nothing from another aggregate

type OneResp struct {
	Item view.SettingsView
}

// SetNameResp and SetMaxAccountsResp share OneResp's exact shape through
// aliases: both answer with the row re-read after the write,
// and each operation keeps its own name on the signature.
type (
	SetNameResp        = OneResp
	SetMaxAccountsResp = OneResp
)

// GetResp is the read's own shape, and it is deliberately NOT OneResp.
//
// Item is nil while this signer has never been written to at all. That is a
// STATE rather than a failure — an unnamed signer is what a fresh install is —
// and the two callers of this read answer it differently: the settings
// resource has nothing to show and says 404, while beginning a Hub pairing
// refuses with signer.name_required, which names what the manager must do
// next. A sentinel error here would make the second caller unwrap a failure to
// read a state it is entitled to see.
type GetResp struct {
	Item *view.SettingsView
}

// StatusResp contains only the settings fields exposed in node status.
type StatusResp struct {
	Name          string
	HubName       string
	HubNameStatus string
}
