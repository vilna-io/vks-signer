package vault

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"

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
	valid := []artifacts.VaultManifest{proposed}

	for _, held := range accounts {
		if _, repeated := seen[held.AccountID]; repeated {
			return nil, werr.Wrapf(ErrInvalidAccountVersion, "account %s is listed more than once", held.AccountID)
		}

		seen[held.AccountID] = struct{}{}

		if !validates(&valid, held.Version) {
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

// maxValidVersions bounds the versions validates remembers.
const maxValidVersions = 64

// validates reports whether version passes Validate, remembering in valid
// the versions it found valid, so that a version many accounts share is
// validated once: equal manifests validate alike.
func validates(valid *[]artifacts.VaultManifest, version artifacts.VaultManifest) bool {
	for _, known := range *valid {
		if reflect.DeepEqual(known, version) {
			return true
		}
	}

	if version.Validate() != nil {
		return false
	}

	if len(*valid) < maxValidVersions {
		*valid = append(*valid, version)
	}

	return true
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

// AtRisk is one account of the at-risk list an operator confirms before
// accepting a version, with what the account would lose.
type AtRisk struct {
	AccountID ids.AccountID
	Reason    AtRiskReason
}

// atRiskListTag opens the text AtRiskHash hashes and names its encoding.
const atRiskListTag = "vks-accounts-at-risk-v1"

// AccountsAtRisk builds the at-risk list from the accounts that would lose
// signing (AccountsLosingSigning) and those that would lose restorability:
// the signing entries first, then the restorability ones, each part ascending
// by account id. An account in both is listed once, as signing; an account
// given twice under one reason is listed once. The list is empty, never nil,
// when nothing is at risk. The inputs are not modified.
func AccountsAtRisk(signing, restorability []ids.AccountID) []AtRisk {
	list := make([]AtRisk, 0, len(signing)+len(restorability))
	listed := make(map[ids.AccountID]struct{}, len(signing)+len(restorability))

	for _, part := range []struct {
		accounts []ids.AccountID
		reason   AtRiskReason
	}{
		{accounts: signing, reason: AtRiskReasonSigning},
		{accounts: restorability, reason: AtRiskReasonRestorability},
	} {
		sorted := slices.Clone(part.accounts)
		slices.SortFunc(sorted, ids.AccountID.Compare)

		for _, accountID := range sorted {
			if _, repeated := listed[accountID]; repeated {
				continue
			}

			listed[accountID] = struct{}{}
			list = append(list, AtRisk{AccountID: accountID, Reason: part.reason})
		}
	}

	return list
}

// AtRiskHash is the hash an operator's acceptance names the at-risk list by:
// "sha256:" and the lowercase hex SHA-256 of the line
// "vks-accounts-at-risk-v1" followed by one line "<account id> <reason>" per
// entry, the id in its lowercase hyphenated form, every line ended by "\n".
// The entries are hashed in the order of the at-risk list: signing entries
// first, ascending by account id within a reason. The hash puts a copy of
// list in that order itself, so one list has one hash whatever order it is
// given in; the list itself is not modified, and an entry it holds twice is
// hashed twice (AccountsAtRisk builds a list without such entries). The
// empty list hashes the first line alone.
func AtRiskHash(list []AtRisk) string {
	ordered := slices.Clone(list)
	slices.SortStableFunc(ordered, func(a, b AtRisk) int {
		if byReason := cmp.Compare(reasonRank(a.Reason), reasonRank(b.Reason)); byReason != 0 {
			return byReason
		}

		return a.AccountID.Compare(b.AccountID)
	})

	var text strings.Builder

	text.WriteString(atRiskListTag)
	text.WriteByte('\n')

	for _, entry := range ordered {
		text.WriteString(entry.AccountID.String())
		text.WriteByte(' ')
		text.WriteString(entry.Reason.String())
		text.WriteByte('\n')
	}

	sum := sha256.Sum256([]byte(text.String()))

	return "sha256:" + hex.EncodeToString(sum[:])
}

// WellFormedAtRiskHash reports whether hash has the shape AtRiskHash gives
// every list: "sha256:" and 64 lowercase hex digits. It says nothing of which
// list the hash names.
func WellFormedAtRiskHash(hash string) bool {
	digest, prefixed := strings.CutPrefix(hash, "sha256:")
	if !prefixed || len(digest) != hex.EncodedLen(sha256.Size) {
		return false
	}

	return strings.IndexFunc(digest, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'f')
	}) < 0
}

// reasonRank is reason's place in the at-risk list, the order the enum
// declares: signing first, then restorability. A value outside the enum goes
// after every reason.
func reasonRank(reason AtRiskReason) int {
	reasons := AtRiskReasonValues()

	rank := slices.Index(reasons, reason)
	if rank < 0 {
		return len(reasons)
	}

	return rank
}
