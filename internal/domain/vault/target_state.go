package vault

import "github.com/vilna-io/vks-signer/internal/domain/ids"

// TargetState is where the version a transfer names stands on the node's
// memory of the vault:
//
//   - current: it is the node's current final version, and the node removed
//     none of its participants;
//   - not_yet: it may still become the node's current final version, or the
//     node cannot judge it yet: the vault has no current final version for
//     the node, no version is stored under the hash, or the version stored
//     under it is off the chain, not withdrawn, and deeper than the current
//     final one;
//   - not_current: the node left it behind or can no longer take it: it is on
//     the chain below the current final version, it is withdrawn for the
//     node, it is off the chain at a depth not deeper than the current final
//     one, or it is the current final version and names a participant the
//     node knows was removed.
//
// ENUM(current, not_yet, not_current)
//
//go:generate go tool go-enum --values
type TargetState string

// TargetState judges the version stored under vaultHash as the target of a
// transfer. Removed participants are judged on the current final version
// only: a version off the chain, deeper than the current final one and not
// withdrawn is not_yet even when the current final version names a removed
// participant, because it is judged again once it is final. A memory the package does not understand has no current final
// version, so it answers not_yet, which grants nothing: the node takes no
// part and the hub asks again.
func (m Memory) TargetState(vaultHash string) TargetState {
	current, ok := m.CurrentFinal()
	if !ok {
		return TargetStateNotYet
	}

	if _, onChain := m.ChainIndex(vaultHash); onChain {
		if vaultHash != current.VaultHash || m.namesRemoved(current) {
			return TargetStateNotCurrent
		}

		return TargetStateCurrent
	}

	if matches, _ := m.versionsWithHash(vaultHash); matches == 0 {
		return TargetStateNotYet
	}

	if m.WithdrawnForNode(vaultHash) {
		return TargetStateNotCurrent
	}

	version, stored := m.storedVersion(vaultHash)
	if !stored || version.Sequence <= current.Sequence {
		return TargetStateNotCurrent
	}

	return TargetStateNotYet
}

// namesRemoved reports whether the version names a participant the node
// knows was removed from the vault.
func (m Memory) namesRemoved(version Version) bool {
	for _, participant := range version.Manifest.Participants {
		if m.IsRemoved(ids.SignerID(participant.SignerID)) {
			return true
		}
	}

	return false
}
