package vault

import (
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// AccountVersion is an account with the vault version it was created under:
// the version its manifest names by hash. An account's key shares are bound
// to that version's seats and stay there when a later version changes who
// holds them.
type AccountVersion struct {
	AccountID ids.AccountID
	Version   artifacts.VaultManifest
}

// AccountsLosingSigning names the accounts that could no longer be signed if
// proposed became the vault's final version. It is computed from what the
// node holds: each account's own version, the proposal and the participants
// the node knows were removed from the vault.
//
// A holder of an account's own version counts only if both hold:
//
//   - proposed still seats it on the same seat, with the same signer id and
//     the same identity and encryption key fingerprints. A share is bound to
//     its seat, so a holder the proposal names on another seat, or with
//     another key, holds no share of the account there;
//   - it is not among removed. A removed participant is matched by signer id
//     alone: that can only exclude more holders, so it can only list more
//     accounts, never fewer.
//
// An account is listed when its counting holders no longer satisfy the access
// rule of the account's own version, not the proposal's: that rule is the one
// its key was generated under. The check is accessrule.Rule.Authorizes.
//
// The answer is sorted by account id, and is an empty, non-nil list when no
// account is listed, including for no accounts at all.
//
// proposed must pass Validate (ErrInvalidProposal otherwise, even with no
// accounts). Every account's version must pass Validate and belong to the
// proposal's vault, and no account may appear twice (ErrInvalidAccountVersion
// otherwise, naming the account and nothing of its roster). The function
// judges no succession: whether proposed may follow the node's current final
// version is for the caller to have checked.
func AccountsLosingSigning(
	accounts []AccountVersion, proposed artifacts.VaultManifest, removed []RemovedParticipant,
) ([]ids.AccountID, error) {
	if proposed.Validate() != nil {
		return nil, werr.Wrapf(ErrInvalidProposal, "the proposed vault version fails validation")
	}

	seen := make(map[ids.AccountID]struct{}, len(accounts))
	losing := make([]ids.AccountID, 0, len(accounts))

	for _, held := range accounts {
		if _, repeated := seen[held.AccountID]; repeated {
			return nil, werr.Wrapf(ErrInvalidAccountVersion, "account %s is listed more than once", held.AccountID)
		}

		seen[held.AccountID] = struct{}{}

		if held.Version.Validate() != nil {
			return nil, werr.Wrapf(ErrInvalidAccountVersion,
				"the vault version of account %s fails validation", held.AccountID)
		}

		if held.Version.VaultID != proposed.VaultID {
			return nil, werr.Wrapf(ErrInvalidAccountVersion,
				"the vault version of account %s belongs to another vault", held.AccountID)
		}

		if !held.Version.AccessRule.Authorizes(keptHolders(held.Version, proposed, removed)) {
			losing = append(losing, held.AccountID)
		}
	}

	slices.SortFunc(losing, ids.AccountID.Compare)

	return losing, nil
}

// keptHolders returns the signer ids of own's holders that proposed keeps on
// their seats unchanged and that are not removed.
func keptHolders(own, proposed artifacts.VaultManifest, removed []RemovedParticipant) []accessrule.SignerID {
	kept := make([]accessrule.SignerID, 0, len(own.Participants))

	for _, holder := range own.Participants {
		seat, seated := own.SeatOf(holder.SignerID)
		if !seated {
			continue
		}

		successor, held := proposed.HolderOf(seat)
		if !held ||
			successor.SignerID != holder.SignerID ||
			successor.IdentityKeyFingerprint != holder.IdentityKeyFingerprint ||
			successor.EncryptionKeyFingerprint != holder.EncryptionKeyFingerprint {
			continue
		}

		if slices.ContainsFunc(removed, func(gone RemovedParticipant) bool {
			return gone.SignerID.UUID() == holder.SignerID
		}) {
			continue
		}

		kept = append(kept, holder.SignerID)
	}

	return kept
}
