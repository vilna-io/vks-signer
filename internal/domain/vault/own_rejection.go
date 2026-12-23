package vault

// RejectionCause says why the node rejects a later version of a vault on its
// own, without its managers: the version's window closed with no decision by
// the node's clock (deadline), or the hub reported that the client stopped
// the revision (stopped).
//
// ENUM(deadline, stopped)
//
//go:generate go tool go-enum --values
type RejectionCause string
