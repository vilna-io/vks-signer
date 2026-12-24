package vault

import (
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// VersionStatus says where a version of a vault stands for this node. Every
// status but expired_only matches vault_versions_status_check:
//
//   - provisional: an entry of a lineage that leads a joining node to a
//     proposal, shared by every stored proposal whose lineage contains it;
//   - pending: stored and undecided: awaiting the managers' decision, or,
//     once its deadline has come, the node's own rejection;
//   - expired_only: a first version whose invitation expired undecided (the
//     vault row in state expired), as VersionZero reads it. A later version
//     is never stored in it: one whose deadline passes undecided stays
//     pending until the node rejects it on its own, and its invitation
//     records an expiry the node signed nothing for;
//   - removal_offer: a version that removes this node, offered for its
//     managers to confirm;
//   - final: accepted by all its participants, as the node verified;
//   - withdrawn: it can no longer become final; WithdrawalCause says why.
//
// A revocation is not a status: an accepted version whose invitation carries
// a revocation is withdrawn for this node all the same (Memory.WithdrawnForNode).
//
// ENUM(provisional, pending, expired_only, removal_offer, final, withdrawn)
//
//go:generate go tool go-enum --values
type VersionStatus string

// WithdrawalCause says why a version was withdrawn and matches
// vault_versions_withdrawal_cause_check: a participant's verified rejection,
// a sibling of the same previous version that became final, or this node's
// own rejection.
//
// ENUM(rejected, sibling_final, own_rejection)
type WithdrawalCause string

// Version is one version of a vault as this node stores it. Versions with a
// sequence of 1 and above are rows of their own; the first version is the
// vault row, read through VersionZero.
//
// BoundTo is set on a provisional version only: the newest stored proposal
// whose lineage contains it. Entry is set on final and provisional versions:
// the lineage entry with the acceptances as they were signed.
type Version struct {
	VaultID           ids.VaultID
	VaultHash         string
	Sequence          uint64
	PreviousVaultHash string
	Manifest          artifacts.VaultManifest
	Status            VersionStatus
	BoundTo           string
	Entry             *artifacts.LineageEntry
	WithdrawalCause   null.Null[WithdrawalCause]
	ExpiresAt         time.Time
	ReceivedAt        time.Time
	StatusAt          time.Time
}

// OnChain reports whether the version is on the node's chain: the first
// version of a vault its managers accepted or the node joined, or a later
// version the node stored as final. Only such a version authorises a ceremony
// for an account whose manifest names it; an account created under an earlier
// version keeps it after a later one becomes final.
//
// The first version's status is derived from the vault row by VersionZero,
// which reads final exactly for an accepted or joined vault, so one comparison
// answers for both kinds of version.
func (v Version) OnChain() bool { return v.Status == VersionStatusFinal }

// HeldAsVault reports whether the node holds the version as a vault of its
// own, whatever its managers decided: a version on its chain, or the first
// version of a vault it was invited to, accepted or not. A later version off
// the chain and the first version of a vault the node is still joining are
// proposals rather than vaults, and are answered as a hash the node never
// stored.
func (v Version) HeldAsVault() bool {
	return (v.Sequence == 0 && v.Status != VersionStatusProvisional) || v.OnChain()
}

// VersionZero reads the first version of a vault from its row. It is on the
// node's chain only when the managers accepted it (accepted) or the node
// joined the vault through a later version (joined); it is the current final
// version only when, in addition, the row's FinalSequence is 0.
//
// The status follows the row's state: on the chain it is final; the root a
// joining row holds is provisional, as every entry of the lineage that leads
// to the proposal; an invitation still open is pending; one whose window
// closed undecided is expired_only, the one status only a first version
// takes; one the managers rejected is withdrawn,
// since it can no longer become final. A final or provisional first version
// carries its lineage entry: the row's RootEntry, with the acceptances a
// verified lineage brought, when it holds one, and otherwise the manifest
// with no acceptances (always so for a first version of the first layout).
// The status does not depend on the acceptances: the managers' acceptance
// alone puts a first version on the chain. A nil row has no first version
// and is not on the chain. A
// row in a state the package does not declare is not on the chain either, and
// its first version reads as withdrawn, with no cause.
func VersionZero(v *Vault) (Version, bool) {
	if v == nil {
		var none Version

		return none, false
	}

	version := Version{
		VaultID:           v.VaultID,
		VaultHash:         v.VaultHash,
		Sequence:          0,
		PreviousVaultHash: "",
		Manifest:          v.Manifest,
		Status:            VersionStatusPending,
		BoundTo:           "",
		Entry:             nil,
		WithdrawalCause:   null.Null[WithdrawalCause]{},
		ExpiresAt:         v.ExpiresAt,
		ReceivedAt:        v.ReceivedAt,
		StatusAt:          v.UpdatedAt,
	}

	onChain := false

	switch v.State {
	case StateAccepted, StateJoined:
		onChain = true
		version.Status = VersionStatusFinal
		version.Entry = v.rootEntry()
	case StateJoining:
		version.Status = VersionStatusProvisional
		version.Entry = v.rootEntry()
	case StateRejected:
		version.Status = VersionStatusWithdrawn
		version.WithdrawalCause = null.From(WithdrawalCauseRejected)
	case StateExpired:
		version.Status = VersionStatusExpiredOnly
	case StateInvited:
		version.Status = VersionStatusPending
	default:
		// A state the package does not declare: off the chain, and nothing
		// that could still become final.
		version.Status = VersionStatusWithdrawn
	}

	return version, onChain
}

// rootEntry is the lineage entry of the row's first version: a copy of the
// stored RootEntry, or the manifest with no acceptances when none is stored.
func (v *Vault) rootEntry() *artifacts.LineageEntry {
	if v.RootEntry != nil {
		return cloneEntry(v.RootEntry)
	}

	return &artifacts.LineageEntry{Manifest: v.Manifest, Acceptances: nil}
}
