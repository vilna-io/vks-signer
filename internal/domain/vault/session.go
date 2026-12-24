package vault

import "github.com/vilna-io/vks-signer/internal/domain/ids"

// Key shares never move between holders. A participant that a final version
// of a vault removed still holds a working share of every account created
// before its removal, and so does this node when it is the one removed. What
// keeps such a participant out of a key generation, an activation self-test or
// a signature is that every node that remains refuses a session naming it,
// and that a node no longer holding a seat takes part in no session of the
// vault at all.

// FirstRemoved returns the first of the signers that the node knows was
// removed from the vault. The match is by signer id alone: a removed
// participant named under other keys is still the participant that was
// removed.
func FirstRemoved(signers []ids.SignerID, removed []RemovedParticipant) (ids.SignerID, bool) {
	for _, signer := range signers {
		if isRemoved(removed, signer) {
			return signer, true
		}
	}

	var none ids.SignerID

	return none, false
}

// AdmitsKeyGeneration reports whether the key of a new account may be
// generated under the vault version with the hash, given the node's current
// final version of the vault (isCurrent false when the vault has none).
//
// A key is generated only under the node's current final version, of either
// manifest layout and at any depth: under an earlier version it would give a
// share of a new account to the holders that version had, including any a
// later version removed. The node's own seat and the participants it knows
// were removed are judged beside this rule, by the caller and again by the
// session.
func AdmitsKeyGeneration(current Version, isCurrent bool, vaultHash string) bool {
	return isCurrent && current.VaultHash == vaultHash
}

func isRemoved(removed []RemovedParticipant, id ids.SignerID) bool {
	for _, participant := range removed {
		if participant.SignerID == id {
			return true
		}
	}

	return false
}
