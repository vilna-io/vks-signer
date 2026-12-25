package backupservice

import (
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Inventory lists the backup copies the node holds of accountID in vaultID,
// read at one moment, each by its seat and backup hash: the hub learns which
// copies it can ask the node for in a restore. The list reveals what the
// node holds, so the node gives it only for a vault in which it is a member
// holding a seat in its own current final version, and names nothing but the
// seats and hashes of the copies of the asked account in the asked vault.
//
// The answer is a list, empty for an account the node holds no copy of in
// that vault (one it does not know, or one of another vault); or no list and
// the reason: not_member when the node holds no seat in the vault, and
// inventory_too_large when it holds more copies of the account than one list
// carries, so a list is never cut short. A vault marked as restored from a
// backup is listed like any other: the list states only what the node holds
// now. Nothing is stored and no audit event is appended. An error is the
// node's own failure.
func (r *Rounds) Inventory(
	ctx context.Context, vaultID ids.VaultID, accountID ids.AccountID,
) (*pairing.InventoryList, transfer.Reason, error) {
	self, err := selfID(ctx, r.signer)
	if err != nil {
		return nil, "", err
	}

	var (
		seated  bool
		entries []pairing.InventoryEntry
	)

	err = r.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		memory, readErr := r.versions.LoadMemory(ctx, vaultID)
		if readErr != nil {
			return werr.Wrapf(readErr, "reading the vault")
		}

		seated = listsCopies(memory, self)
		if !seated {
			return nil
		}

		entries, readErr = r.listing.CopiesForInventory(ctx, vaultID, accountID)
		if readErr != nil {
			return werr.Wrapf(readErr, "reading the copies of the account")
		}

		return nil
	})
	if err != nil {
		return nil, "", werr.Wrapf(err, "listing the copies of an account")
	}

	switch {
	case !seated:
		return nil, transfer.ReasonNotMember, nil
	case len(entries) > pairing.MaxInventoryEntries:
		return nil, transfer.ReasonInventoryTooLarge, nil
	default:
		return &pairing.InventoryList{VaultID: vaultID, AccountID: accountID, Backups: entries}, "", nil
	}
}

// listsCopies reports whether the node holds a seat in the vault on its own
// memory of it, which is when it lists the copies it holds of the vault: it
// did not give its seat up, and its current final version seats it. A
// memory the domain does not understand has no current final version and
// answers false. Unlike taking part in a round (seatedMember), a vault
// marked as restored from a backup is listed.
func listsCopies(memory vault.Memory, self ids.SignerID) bool {
	if memory.Vault == nil || memory.Vault.Membership != vault.MembershipMember {
		return false
	}

	current, onChain := memory.CurrentFinal()
	if !onChain {
		return false
	}

	_, seated := current.Manifest.SeatOf(self.UUID())

	return seated
}
