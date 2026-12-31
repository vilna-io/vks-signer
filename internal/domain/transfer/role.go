package transfer

// Role is the part the node takes in a change it admits:
//
//   - stays: the node holds a seat in the version of the base certificate,
//     holds its active share at the base's key epoch, and keeps a seat in
//     the version the manifest names;
//   - new: the node holds no seat in the version of the base certificate and
//     becomes a holder of the account through the change.
//
// ENUM(stays, new)
//
//go:generate go tool go-enum --values
type Role string
