package transfer

// VersionStanding is how the vault version a manifest names stands on the
// node's chain of final versions:
//
//   - current: it is the node's current final version of the vault;
//   - not_yet: it is not final for the node yet, or the node does not know
//     the hash at all;
//   - left: it is a final version of the node's chain, and the node holds a
//     later final version than it;
//   - off_chain: the node knows it, and it is not on the node's chain.
//
// ENUM(current, not_yet, left, off_chain)
//
//go:generate go tool go-enum --values
type VersionStanding string
