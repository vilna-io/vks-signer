package vault

import "time"

// RevocationRefusal names why the managers cannot revoke their acceptance of
// a later version now, judged on what the node stored itself:
//
//   - not_accepted: the invitation carries no acceptance of the managers that
//     still stands: undecided, expired, rejected by them or by the node on
//     its own, or a version accepted only by its hash;
//   - final: the version is in force for the node, the first version of a
//     vault its managers accepted included;
//   - withdrawn: the version can no longer become final for the node, or the
//     node gave up its seat in the vault;
//   - no_expiry_notice: the node holds no notice from the hub that the
//     version expired before every participant accepted it;
//   - too_early: RevocationDelay has not passed since the version's deadline
//     by the node's clock (RevocableFrom).
//
// ENUM(not_accepted, final, withdrawn, no_expiry_notice, too_early)
//
//go:generate go tool go-enum --values
type RevocationRefusal string

// RemovalRefusal names why the managers cannot record that this node leaves
// a vault with a version:
//
//   - unknown_hash: no version that removes this node is offered under that
//     hash -- an unknown hash and the hash of any other version alike;
//   - not_current: the offered version does not follow the node's current
//     version of the vault, or the node holds none;
//   - withdrawn: the offered version can no longer become final;
//   - sibling_live: an acceptance of this node, or another removal record,
//     binds it on the same previous version.
//
// ENUM(unknown_hash, not_current, withdrawn, sibling_live)
type RemovalRefusal string

// RevocableFrom is the earliest instant, by the node's clock, at which the
// managers may revoke their acceptance of a version whose deadline is
// expiresAt.
func RevocableFrom(expiresAt time.Time) time.Time {
	return expiresAt.Add(RevocationDelay)
}
