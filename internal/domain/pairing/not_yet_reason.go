package pairing

// NotYetReason says why this node cannot take a subject now but expects to
// later. The set is closed: the relay contract refuses a value it does not
// define.
//
//   - vault_version_behind: the node does not yet hold, as final, the vault
//     version the subject needs.
//   - account_state_behind: the node does not yet hold the account state, a
//     certificate, the subject builds on.
//   - window_limit: the node's own limit for this account in its current
//     window is spent.
//   - version_undecided: the node's managers have not decided on the vault
//     version the subject needs.
//
// ENUM(vault_version_behind, account_state_behind, window_limit, version_undecided)
//
//go:generate go tool go-enum --values
type NotYetReason string
