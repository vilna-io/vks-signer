package backup

import (
	"reflect"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// HeldIssues are the recovery key issues each signer of a vault still holds:
// for another holder, the held issues of the newest announcement the node
// verified from it; for the node itself, the issues of its own keys. Each
// list is ascending.
type HeldIssues map[ids.SignerID][]uint64

// ConfirmedRound is what a confirmed round of a vault tells about its
// account's restorability: the version and recovery key set it ran under,
// the seats whose copies the node holds of it, the hash of the account
// certificate it ran under, and that certificate's file when the node does
// not hold the account itself (nil otherwise).
type ConfirmedRound struct {
	AccountID       ids.AccountID
	RoundID         ids.RoundID
	VaultHash       string
	Keys            []artifacts.RecoveryKeySetEntry
	Seats           []string
	CertificateHash string
	CertificateFile []byte
}

// RestorableRound is a round the node confirmed for an account, as
// AccountsLosingRestorability reads it: the version it ran under, the
// recovery key set it encrypted to, and the seats whose copies the node
// holds of it.
type RestorableRound struct {
	RoundID ids.RoundID
	Version artifacts.VaultManifest
	Keys    []artifacts.RecoveryKeySetEntry
	Seats   []string
}

// RestorabilityAccount is an account with the version its shares were made
// under and the rounds the node confirmed for it. A round that was attested
// and never confirmed is not one of them.
type RestorabilityAccount struct {
	AccountID ids.AccountID
	Own       artifacts.VaultManifest
	Rounds    []RestorableRound
}

// AccountsLosingRestorability names the accounts a seat of which could no
// longer be restored if proposed became the vault's final version. chain is
// the node's final versions of the vault in order, and proposed must follow
// its last one; held is what each holder still holds (HeldIssues).
//
// A seat S of an account's own version needs restoring when proposed does not
// seat the same holder on it: the same signer id with the same identity and
// encryption key fingerprints, or no holder at all. S is restorable when some
// round R of the account holds a copy of S and the seats T of R's version
// that count satisfy R's version's seat rule (artifacts.SeatRule.Authorizes).
// T counts only when all of these hold:
//
//   - T is not S, and T's holder in R's version is not the signer that holds
//     S in the account's own version: a seat's own holder never counts toward
//     restoring it, matched by signer id alone so that it can only count
//     fewer holders;
//   - T's holder in R's version is the same holder (signer id and both
//     fingerprints) in every version of chain from R's version on and in
//     proposed;
//   - R's key set has exactly one entry for T, that entry names T's holder,
//     and held lists the entry's issue for that holder.
//
// An account is listed when one of the seats that need restoring is not
// restorable. Where the input leaves a case open the account is listed, since
// an account wrongly left out is the error that loses a share: a round that
// holds no copy of S, a seat the key set names for no signer, for another
// signer or twice, a holder the node knows no announcement from, a seat S
// that R's version does not hold, and a seat rule the core does not build
// all leave the seat unrestored by that round.
//
// The account's own version is compared with proposed alone and need not be
// in chain; only a round's version must be.
//
// The answer is sorted by account id, and is an empty, non-nil list when no
// account is listed. The function reads nothing but its arguments and
// modifies none of them.
//
// Errors: ErrInvalidProposal when proposed fails validation or does not
// follow chain's last version (the same vault, the next sequence and the
// last version's hash as its previous one); ErrInvalidChain when chain is
// empty, one of its versions fails validation or belongs to another vault
// than proposed, or a version does not follow the one before it;
// ErrInvalidAccount when an account's own version fails validation or
// belongs to another vault, an account is given twice, or a round's version
// is not in chain (matched by hash). No error names a key.
func AccountsLosingRestorability(
	accounts []RestorabilityAccount, chain []artifacts.VaultManifest, proposed artifacts.VaultManifest, held HeldIssues,
) ([]ids.AccountID, error) {
	if proposed.Validate() != nil {
		return nil, werr.Wrapf(ErrInvalidProposal, "the proposed vault version fails validation")
	}

	positions, err := chainPositions(chain, ids.VaultID(proposed.VaultID))
	if err != nil {
		return nil, err
	}

	if !follows(proposed, chain[len(chain)-1]) {
		return nil, werr.Wrapf(ErrInvalidProposal, "the proposed vault version does not follow the last final version")
	}

	seen := make(map[ids.AccountID]struct{}, len(accounts))
	losing := make([]ids.AccountID, 0, len(accounts))
	known := knownVersions{chain: chain, positions: positions, valid: append(slices.Clone(chain), proposed)}

	for _, account := range accounts {
		rounds, checkErr := checkAccount(account, ids.VaultID(proposed.VaultID), &known, seen)
		if checkErr != nil {
			return nil, checkErr
		}

		judge := restorabilityJudge{chain: chain, proposed: proposed, held: held, rounds: rounds}
		if !judge.keepsEverySeat(account.Own) {
			losing = append(losing, account.AccountID)
		}
	}

	slices.SortFunc(losing, ids.AccountID.Compare)

	return losing, nil
}

// chainPositions checks chain and returns the position of each of its
// versions by hash.
func chainPositions(chain []artifacts.VaultManifest, vaultID ids.VaultID) (map[string]int, error) {
	if len(chain) == 0 {
		return nil, werr.Wrapf(ErrInvalidChain, "the chain holds no final version")
	}

	positions := make(map[string]int, len(chain))

	for index, version := range chain {
		if version.Validate() != nil {
			return nil, werr.Wrapf(ErrInvalidChain, "final version %d of the chain fails validation", index)
		}

		if ids.VaultID(version.VaultID) != vaultID {
			return nil, werr.Wrapf(ErrInvalidChain, "final version %d of the chain belongs to another vault", index)
		}

		if index > 0 && !follows(version, chain[index-1]) {
			return nil, werr.Wrapf(ErrInvalidChain,
				"final version %d of the chain does not follow the one before it", index)
		}

		positions[version.Hash()] = index
	}

	return positions, nil
}

// follows reports whether next is the version right after previous.
func follows(next, previous artifacts.VaultManifest) bool {
	return next.VaultID == previous.VaultID && next.Sequence == previous.Sequence+1 &&
		next.PreviousVaultHash == previous.Hash()
}

// knownVersions is what one call has checked of the versions its accounts
// and rounds name, so that a version many accounts share is validated and
// hashed once: the chain's positions, and the versions found valid, the
// chain and the proposal first. Equal manifests validate alike and have
// equal hashes, so comparing a version with one already checked stands in
// for checking it again.
type knownVersions struct {
	chain     []artifacts.VaultManifest
	positions map[string]int
	valid     []artifacts.VaultManifest
}

// maxKnownVersions bounds the versions knownVersions remembers beyond the
// chain and the proposal; a version past it is checked each time.
const maxKnownVersions = 64

// validates reports whether version passes Validate.
func (k *knownVersions) validates(version artifacts.VaultManifest) bool {
	for _, valid := range k.valid {
		if reflect.DeepEqual(valid, version) {
			return true
		}
	}

	if version.Validate() != nil {
		return false
	}

	if len(k.valid) < len(k.chain)+1+maxKnownVersions {
		k.valid = append(k.valid, version)
	}

	return true
}

// position is the position in the chain of the version with version's hash.
func (k *knownVersions) position(version artifacts.VaultManifest) (int, bool) {
	for index, final := range k.chain {
		if reflect.DeepEqual(final, version) {
			return index, true
		}
	}

	position, known := k.positions[version.Hash()]

	return position, known
}

// positionedRound is a round with the position of its version in the chain.
type positionedRound struct {
	round    RestorableRound
	position int
}

// checkAccount checks one account and records it in seen, returning its
// rounds placed on the chain.
func checkAccount(
	account RestorabilityAccount, vaultID ids.VaultID, known *knownVersions, seen map[ids.AccountID]struct{},
) ([]positionedRound, error) {
	if _, repeated := seen[account.AccountID]; repeated {
		return nil, werr.Wrapf(ErrInvalidAccount, "account %s is listed more than once", account.AccountID)
	}

	seen[account.AccountID] = struct{}{}

	if !known.validates(account.Own) {
		return nil, werr.Wrapf(ErrInvalidAccount, "the vault version of account %s fails validation", account.AccountID)
	}

	if ids.VaultID(account.Own.VaultID) != vaultID {
		return nil, werr.Wrapf(ErrInvalidAccount,
			"the vault version of account %s belongs to another vault", account.AccountID)
	}

	rounds := make([]positionedRound, 0, len(account.Rounds))

	for _, round := range account.Rounds {
		position, inChain := known.position(round.Version)
		if !inChain {
			return nil, werr.Wrapf(ErrInvalidAccount,
				"round %s of account %s ran under a version the chain does not hold", round.RoundID, account.AccountID)
		}

		rounds = append(rounds, positionedRound{round: round, position: position})
	}

	return rounds, nil
}

// restorabilityJudge judges the seats of one account.
type restorabilityJudge struct {
	chain    []artifacts.VaultManifest
	proposed artifacts.VaultManifest
	held     HeldIssues
	rounds   []positionedRound
}

// keepsEverySeat reports whether every seat of own whose holder proposed
// changes is restorable from one of the rounds.
func (j restorabilityJudge) keepsEverySeat(own artifacts.VaultManifest) bool {
	for _, holder := range own.Participants {
		seat, seated := own.SeatOf(holder.SignerID)
		if !seated {
			return false
		}

		successor, kept := j.proposed.HolderOf(seat)
		if kept && sameHolder(holder, successor) {
			continue
		}

		if !slices.ContainsFunc(j.rounds, func(round positionedRound) bool {
			return j.restores(round, seat, ids.SignerID(holder.SignerID))
		}) {
			return false
		}
	}

	return true
}

// restores reports whether round holds a copy of seat that the seats counting
// for it can open under the round version's seat rule. leaving is the signer
// holding seat in the account's own version.
func (j restorabilityJudge) restores(round positionedRound, seat string, leaving ids.SignerID) bool {
	if !slices.Contains(round.round.Seats, seat) {
		return false
	}

	version := j.chain[round.position]
	if _, held := version.HolderOf(seat); !held {
		return false
	}

	rule, err := version.SeatRule()
	if err != nil {
		return false
	}

	counting := make([]string, 0, len(version.Participants))

	for _, holder := range version.Participants {
		other, seated := version.SeatOf(holder.SignerID)
		if !seated || other == seat || ids.SignerID(holder.SignerID) == leaving {
			continue
		}

		if !j.unchangedSince(round.position, other, holder) ||
			!j.holdsIssue(round.round.Keys, other, ids.SignerID(holder.SignerID)) {
			continue
		}

		counting = append(counting, other)
	}

	return rule.Authorizes(counting)
}

// unchangedSince reports whether holder holds seat, unchanged, in every
// version of the chain from position on and in the proposal.
func (j restorabilityJudge) unchangedSince(position int, seat string, holder artifacts.Participant) bool {
	for _, version := range j.chain[position:] {
		current, held := version.HolderOf(seat)
		if !held || !sameHolder(holder, current) {
			return false
		}
	}

	current, held := j.proposed.HolderOf(seat)

	return held && sameHolder(holder, current)
}

// holdsIssue reports whether keys has exactly one entry for seat, naming
// signerID, whose issue the node knows signerID still holds.
func (j restorabilityJudge) holdsIssue(keys []artifacts.RecoveryKeySetEntry, seat string, signerID ids.SignerID) bool {
	var (
		entry artifacts.RecoveryKeySetEntry
		found int
	)

	for _, candidate := range keys {
		if candidate.Seat == seat {
			entry = candidate
			found++
		}
	}

	if found != 1 || ids.SignerID(entry.SignerID) != signerID {
		return false
	}

	return slices.Contains(j.held[signerID], entry.Issue)
}

// sameHolder reports whether two participants are the same holder: the same
// signer id under the same identity and encryption key fingerprints.
func sameHolder(a, b artifacts.Participant) bool {
	return a.SignerID == b.SignerID &&
		a.IdentityKeyFingerprint == b.IdentityKeyFingerprint &&
		a.EncryptionKeyFingerprint == b.EncryptionKeyFingerprint
}
