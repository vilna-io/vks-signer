package vault

// Standing is how a vault version stands on the node's chain of final
// versions of its vault:
//
//   - current: it is the node's current final version of the vault;
//   - not_yet: it is not final for the node yet, or the node does not know
//     the hash at all;
//   - left: it is a final version of the node's chain below the current one:
//     the node holds a later final version than it;
//   - off_chain: the node knows it, and it is not on the node's chain and
//     can never become final on it.
//
// ENUM(current, not_yet, left, off_chain)
//
//go:generate go tool go-enum --values
type Standing string

// Standing is how the version with this hash stands on the node's chain of
// the vault. A version of the chain below the current final one, the first
// version of a vault the node joined later included, is left: the chain the
// node stores is the one it made each of them final on. A version stored
// once, at a depth above the current final version, that may still become
// final (pending, a removal offer, an entry of a proposal's lineage) is not
// yet final; any other version the memory holds, and a hash it holds more
// than once, is off the chain. A chain the memory does not understand
// places no version: every hash is not yet final for it, which grants
// nothing.
func (m Memory) Standing(vaultHash string) Standing {
	current, ok := m.CurrentFinal()
	if !ok {
		return StandingNotYet
	}

	if current.VaultHash == vaultHash {
		return StandingCurrent
	}

	if _, onChain := m.ChainIndex(vaultHash); onChain {
		return StandingLeft
	}

	if matches, _ := m.versionsWithHash(vaultHash); matches == 0 {
		return StandingNotYet
	}

	stored, once := m.storedVersion(vaultHash)
	if once && stored.Sequence > current.Sequence && mayBecomeFinal(stored.Status) {
		return StandingNotYet
	}

	return StandingOffChain
}

// mayBecomeFinal reports whether a stored version in this status may still
// become final for the node.
func mayBecomeFinal(status VersionStatus) bool {
	//nolint:exhaustive // every other status, and any this build does not declare, can never become final.
	switch status {
	case VersionStatusPending, VersionStatusRemovalOffer, VersionStatusProvisional:
		return true
	default:
		return false
	}
}
