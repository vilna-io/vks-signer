package backupservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// judge is the first judgement of a round start, in the open consistent
// read; a refusal is returned as a refusal error, with the conflicting
// announcements it found. The cheap checks on the node's own rows come
// first; the certificate and the key set are verified only for a frame that
// passed them, and the limit of unconfirmed rounds is counted under the
// certificate the round runs under.
func (r *Rounds) judge(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, now time.Time,
) (started, []announced, error) {
	var none started

	version, found, err := r.versions.VersionByHash(ctx, frame.VaultHash)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading the vault version")
	}

	if !found {
		return none, nil, refuse(backup.RefusalUnknownVault)
	}

	memory, err := r.versions.LoadMemory(ctx, version.VaultID)
	if err != nil {
		return none, nil, werr.Wrapf(err, "reading the vault")
	}

	look, err := r.admitted(ctx, memory, frame, self.SignerID, now)
	if err != nil {
		return none, nil, err
	}

	certificate, held, err := r.underCertificate(ctx, &look, frame, memory)
	if err != nil {
		return none, nil, err
	}

	keys, err := r.keySet(ctx, &look, frame, certificate, self)
	if err != nil {
		return none, nil, err
	}

	_, conflicts, err := r.replays(ctx, look.vaultID, keys, now)
	if err != nil {
		// The vault goes with the refusal: its conflicting announcements
		// are recorded under its lock.
		return look, conflicts, err
	}

	look.others = keys

	look.publish, err = r.publishingOf(ctx, held, look.current, self.SignerID)
	if err != nil {
		return none, nil, err
	}

	return look, nil, nil
}

// admitted judges, on memory, the node's current final version against the
// frame's hash, its seat in it and the round id, and returns the vault and
// version the round runs under.
func (r *Rounds) admitted(
	ctx context.Context, memory vault.Memory, frame pairing.BackupFrame, self ids.SignerID, now time.Time,
) (started, error) {
	current, err := currentFor(memory, frame.VaultHash, self)
	if err != nil {
		return started{}, err
	}

	err = r.roundAdmitted(ctx, frame, current.VaultID, now)
	if err != nil {
		return started{}, err
	}

	return started{
		vaultID: current.VaultID, current: current, certificateHash: "", certificateFile: nil, set: nil,
		others: nil, publish: publishing{seat: "", material: nil}, own: nil,
	}, nil
}

// underCertificate records into look the account certificate the round
// runs under, keeping its file for a holder without the account, and judges
// the limit of unconfirmed rounds under it. It returns the certificate and
// the account row when the node holds the account.
func (r *Rounds) underCertificate(
	ctx context.Context, look *started, frame pairing.BackupFrame, memory vault.Memory,
) (*artifacts.AccountCertificate, *account.Account, error) {
	certificate, held, err := r.certificateOf(ctx, frame, memory, look.vaultID)
	if err != nil {
		return nil, nil, err
	}

	look.certificateHash = certificate.Hash()
	if held == nil {
		look.certificateFile = certificate.EncodeFile()
	}

	err = r.underRoundLimit(ctx, frame.AccountID, look.current.VaultHash, look.certificateHash)
	if err != nil {
		return nil, nil, err
	}

	return certificate, held, nil
}

// keySet builds the round's key set into look and checks the node's own
// entry, returning the other holders' admitted announcements.
func (r *Rounds) keySet(
	ctx context.Context, look *started, frame pairing.BackupFrame, certificate *artifacts.AccountCertificate,
	self domainsigner.Identity,
) ([]announced, error) {
	set, keys, err := keySetOf(frame, look.current, certificate, self)
	if err != nil {
		return nil, err
	}

	look.set = set

	err = r.ownEntryIsNewest(ctx, look.vaultID, set, self.SignerID)
	if err != nil {
		return nil, err
	}

	others := make([]announced, 0, len(keys))

	for _, key := range keys {
		if ids.SignerID(key.key.SignerID) != self.SignerID {
			others = append(others, key)
		}
	}

	return others, nil
}

// currentFor is the node's current final version of the vault on memory
// when the frame names it and the node holds a seat there, or the refusal.
// A recorded version conflict is not consulted.
func currentFor(memory vault.Memory, vaultHash string, self ids.SignerID) (vault.Version, error) {
	var none vault.Version

	current, onChain := memory.CurrentFinal()
	if !onChain || current.VaultHash != vaultHash {
		return none, refuse(backup.RefusalNotCurrentVersion)
	}

	_, seated := current.Manifest.SeatOf(self.UUID())

	switch {
	case !seated:
		return none, refuse(backup.RefusalNoSeat)
	case memory.Vault.Membership != vault.MembershipMember:
		return none, refuse(backup.RefusalNotMember)
	case memory.Vault.RestoredFromBackup:
		return none, refuse(backup.RefusalRestored)
	default:
		return current, nil
	}
}

// roundAdmitted judges the frame's round id against the greatest the node
// saw for the account. An account whose backup record names another vault
// is refused.
func (r *Rounds) roundAdmitted(
	ctx context.Context, frame pairing.BackupFrame, vaultID ids.VaultID, now time.Time,
) error {
	record, recorded, err := r.backups.Account(ctx, frame.AccountID)
	if err != nil {
		return werr.Wrapf(err, "reading the account's backup record")
	}

	if recorded && record.VaultID != vaultID {
		return refuse(backup.RefusalAccountUnknown)
	}

	reason, admitted := backup.CheckRoundID(frame.RoundID, record.GreatestRoundID, now)
	if !admitted {
		return refuse(reason)
	}

	return nil
}

// underRoundLimit judges every attested round of the account, the version
// and the certificate the round runs under against the limit, whatever its
// order against the newest confirmed one: a confirmed list need not name
// every seat, and an older attested round keeps the copies of the seats it
// does not name. Once MaxUnconfirmedRounds such rounds hold copies, the node
// takes no further round of that version and certificate for the account
// until one of them is confirmed or left without a copy. The rounds of a
// certificate the account left are not counted: a hub supersedes them
// without a result, so they would refuse every round of the account's
// certificate for good.
func (r *Rounds) underRoundLimit(
	ctx context.Context, accountID ids.AccountID, vaultHash, certificateHash string,
) error {
	unconfirmed, err := r.backups.CountUnconfirmed(ctx, accountID, vaultHash, certificateHash)
	if err != nil {
		return werr.Wrapf(err, "counting the account's unconfirmed rounds")
	}

	if unconfirmed >= backup.MaxUnconfirmedRounds {
		return refuse(backup.RefusalRoundLimit)
	}

	return nil
}

// certificateOf is the account certificate the round runs under and the
// account row when the node holds the account: its own stored active
// certificate, which the frame must carry or leave out, or, for a holder
// without the account, the frame's certificate once it verified under the
// node's chain set and is bound to the frame's account and a version of the
// node's own chain.
func (r *Rounds) certificateOf(
	ctx context.Context, frame pairing.BackupFrame, memory vault.Memory, vaultID ids.VaultID,
) (*artifacts.AccountCertificate, *account.Account, error) {
	held, found, err := r.accounts.GetByAccountID(ctx, frame.AccountID)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the account")
	}

	if found {
		certificate, ownErr := r.ownCertificate(ctx, held, vaultID)
		if ownErr != nil {
			return nil, nil, ownErr
		}

		if !carriedOrLeftOut(frame.Certificate, certificate) {
			return nil, nil, refuse(backup.RefusalCertificateNotCurrent)
		}

		return certificate, held, nil
	}

	certificate, err := r.framedCertificate(frame, memory)
	if err != nil {
		return nil, nil, err
	}

	return certificate, nil, nil
}

// framedCertificate assembles and verifies the frame's certificate for a
// holder without the account, against the node's own chain of the vault.
func (r *Rounds) framedCertificate(
	frame pairing.BackupFrame, memory vault.Memory,
) (*artifacts.AccountCertificate, error) {
	if frame.Certificate == nil {
		return nil, refuse(backup.RefusalCertificateMissing)
	}

	acceptances := make([]artifact.Signed, 0, len(frame.Certificate.Acceptances))
	for _, signed := range frame.Certificate.Acceptances {
		acceptances = append(acceptances, artifact.Signed{
			Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature,
		})
	}

	hashes := make([]string, 0, len(memory.Chain))
	for _, link := range memory.Chain {
		hashes = append(hashes, link.VaultHash)
	}

	certificate, err := artifact.AssembleCertificate(frame.Certificate.Canonical, acceptances)
	if err == nil {
		err = artifact.VerifyFinalCertificate(certificate,
			artifact.FinalBinding{AccountID: frame.AccountID, Chain: hashes}, r.chains)
	}

	if errors.Is(err, artifact.ErrCertificateInvalid) {
		return nil, refuse(backup.RefusalCertificateInvalid)
	}

	if err != nil {
		return nil, werr.Wrapf(err, "verifying the frame's certificate")
	}

	return certificate, nil
}

// ownCertificate is the stored active certificate of an account the node
// holds in the vault. An account in another vault is unknown here; one with
// no active certificate (provisioning or failed) has none. An active
// certificate the node cannot read back is its own storage failure.
func (r *Rounds) ownCertificate(
	ctx context.Context, held *account.Account, vaultID ids.VaultID,
) (*artifacts.AccountCertificate, error) {
	if held.VaultID != vaultID {
		return nil, refuse(backup.RefusalAccountUnknown)
	}

	activeHash, active := held.ActiveCertificateHash.Get()
	if !active {
		return nil, refuse(backup.RefusalCertificateMissing)
	}

	stored, found, err := r.accounts.Certificate(ctx, held.AccountID, held.KeyEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account certificate")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the account's active certificate is not stored")
	}

	certificate, err := artifacts.DecodeAccountCertificate(stored.CertificateBytes)
	if err != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "the stored account certificate does not decode")
	}

	if certificate.Hash() != account.PrefixedHash(activeHash) {
		return nil, werr.Wrapf(errorz.StorageFailure,
			"the stored account certificate is not the account's active one")
	}

	return certificate, nil
}

// carriedOrLeftOut reports whether a round start carries active, the node's
// own active certificate, in framed, or no certificate at all. The node takes
// part in a round of an account it holds only under its own active
// certificate, so its attestation of the round shows the state it stands
// on; a round under any other is refused as not current.
func carriedOrLeftOut(framed *pairing.CertificateFrame, active *artifacts.AccountCertificate) bool {
	if framed == nil {
		return true
	}

	carried, err := artifacts.DecodeAccountCertificate(framed.Canonical)

	return err == nil && carried.Hash() == active.Hash()
}

// certificateStill judges again, under the vault's lock, the account
// certificate a first look judged under hash, and reports whether the node
// holds the account. When it does, it must hold it in the vault with an
// active certificate (else account_unknown or certificate_missing, as the
// first look refuses), and that certificate must be the one of hash (else
// certificate_moved).
func (r *Rounds) certificateStill(
	ctx context.Context, accountID ids.AccountID, vaultID ids.VaultID, hash string,
) (bool, error) {
	held, found, err := r.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return false, werr.Wrapf(err, "reading the account")
	}

	if !found {
		return false, nil
	}

	if held.VaultID != vaultID {
		return true, refuse(backup.RefusalAccountUnknown)
	}

	activeHash, active := held.ActiveCertificateHash.Get()

	switch {
	case !active:
		return true, refuse(backup.RefusalCertificateMissing)
	case account.PrefixedHash(activeHash) != hash:
		return true, refuse(backup.RefusalCertificateMoved)
	default:
		return true, nil
	}
}

// keySetOf builds the round's recovery key set from the frame's
// announcements, each attributed to the identity key the node itself holds
// for its signer, and returns it with the announcements it admitted. The
// list and each announcement are bounded before anything is decoded.
func keySetOf(
	frame pairing.BackupFrame, current vault.Version, certificate *artifacts.AccountCertificate,
	self domainsigner.Identity,
) (*artifacts.RecoveryKeySet, []announced, error) {
	if !boundedKeys(frame.RecoveryKeys) {
		return nil, nil, refuse(backup.RefusalKeySetRefused)
	}

	// The holders' keys come from what the node stored and verified itself,
	// never from the frame: a failure to read them is the node's own.
	holders, err := holderKeys(current, certificate, self)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the holders' identity keys")
	}

	attributed := make([]artifacts.AttributedRecoveryKey, 0, len(frame.RecoveryKeys))
	keys := make([]announced, 0, len(frame.RecoveryKeys))

	for _, signed := range frame.RecoveryKeys {
		key, decodeErr := artifacts.DecodeRecoveryKey(signed.Canonical)
		if decodeErr != nil {
			return nil, nil, refuse(backup.RefusalKeySetRefused)
		}

		key.IdentitySignature = bytes.Clone(signed.IdentitySignature)

		holder, known := holders[key.SignerID]
		if !known {
			return nil, nil, refuse(backup.RefusalKeySetRefused)
		}

		attributed = append(attributed, artifacts.AttributedRecoveryKey{Key: key, IdentityPublicKey: holder})
		keys = append(keys, announced{key: key, signed: backup.Signed{
			Canonical: bytes.Clone(signed.Canonical), IdentitySignature: bytes.Clone(signed.IdentitySignature),
		}})
	}

	set, err := artifacts.NewRecoveryKeySet(current.Manifest, attributed)
	if err != nil {
		return nil, nil, refuse(backup.RefusalKeySetRefused)
	}

	return set, keys, nil
}

// boundedKeys reports whether the frame's announcements are within the
// contract's bounds: at most one per participant a vault can have, each
// within its canonical length and with a signature of an identity key's
// length.
func boundedKeys(keys []pairing.SignedArtifact) bool {
	if len(keys) == 0 || len(keys) > accessrule.MaxParticipants {
		return false
	}

	for _, signed := range keys {
		if len(signed.Canonical) > backup.MaxRecoveryKeyCanonicalBytes ||
			len(signed.IdentitySignature) != ed25519.SignatureSize {
			return false
		}
	}

	return true
}

// ownEntryIsNewest refuses a key set whose entry for this node is not the
// node's own newest recovery key of the vault, by issue and public key, or
// when the node holds none.
func (r *Rounds) ownEntryIsNewest(
	ctx context.Context, vaultID ids.VaultID, set *artifacts.RecoveryKeySet, self ids.SignerID,
) error {
	newest, held, err := r.keys.Newest(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "reading the node's recovery key")
	}

	index := slices.IndexFunc(set.Entries, func(entry artifacts.RecoveryKeySetEntry) bool {
		return entry.SignerID == self.UUID()
	})

	if !held || index < 0 || set.Entries[index].Issue != newest.Issue ||
		!bytes.Equal(set.Entries[index].PublicKey, newest.PublicKey) {
		return refuse(backup.RefusalOwnKeyMismatch)
	}

	return nil
}

// replays judges every other holder's announcement against the newest one
// the node saw from it, and returns the rows the node records when it takes
// part. Any announcement it does not admit refuses the frame; those that
// conflict with the one the node holds are returned for the evidence.
func (r *Rounds) replays(
	ctx context.Context, vaultID ids.VaultID, others []announced, now time.Time,
) ([]backup.SeenKey, []announced, error) {
	seen, err := r.keys.Seen(ctx, vaultID)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the announcements the node saw")
	}

	var (
		rows      []backup.SeenKey
		conflicts []announced
		refusing  bool
	)

	for _, other := range others {
		held := seenOf(seen, ids.SignerID(other.key.SignerID))

		switch backup.JudgeReplay(held, other.key, now) {
		case backup.ReplayFresh, backup.ReplayRaised:
			rows = append(rows, seenRow(vaultID, other, now))
		case backup.ReplaySame:
			rows = append(rows, seenRow(vaultID, other, held.RaisedAt))
		case backup.ReplayOtherKey:
			conflicts = append(conflicts, other)
			refusing = true
		case backup.ReplayLower, backup.ReplayTooSoon:
			refusing = true
		default:
			return nil, nil, werr.Wrapf(errorz.BackendFailure, "a replay verdict this build does not know")
		}
	}

	if refusing {
		return nil, conflicts, refuse(backup.RefusalReplayedKey)
	}

	return rows, nil, nil
}

func seenOf(seen []backup.SeenKey, signerID ids.SignerID) *backup.SeenKey {
	index := slices.IndexFunc(seen, func(row backup.SeenKey) bool { return row.SignerID == signerID })
	if index < 0 {
		return nil
	}

	return &seen[index]
}

func seenRow(vaultID ids.VaultID, other announced, raisedAt time.Time) backup.SeenKey {
	return backup.SeenKey{
		VaultID:            vaultID,
		SignerID:           ids.SignerID(other.key.SignerID),
		Issue:              other.key.Issue,
		PublicKey:          bytes.Clone(other.key.PublicKey),
		HeldIssues:         slices.Clone(other.key.HeldIssues),
		Announcement:       other.signed,
		RaisedAt:           raisedAt,
		ConflictRecordedAt: null.Null[time.Time]{},
	}
}

// publishingOf is the seat and share the node publishes a copy of, when it
// holds the account active with the active share of its key epoch and its
// seat in current carries the share the account was made with; a publishing
// with no share otherwise.
func (r *Rounds) publishingOf(
	ctx context.Context, held *account.Account, current vault.Version, self ids.SignerID,
) (publishing, error) {
	nothing := publishing{seat: "", material: nil}

	if held == nil || held.State != account.StateActive {
		return nothing, nil
	}

	material, found, err := r.accounts.Material(ctx, held.AccountID, held.KeyEpoch)
	if err != nil {
		return nothing, werr.Wrapf(err, "reading the account's share")
	}

	if !found || material.State != account.MaterialStateActive {
		return nothing, nil
	}

	made, found, err := r.versions.VersionByHash(ctx, held.Manifest.VaultHash)
	if err != nil {
		return nothing, werr.Wrapf(err, "reading the vault version the account was made under")
	}

	if !found {
		return nothing, werr.Wrapf(errorz.StorageFailure, "the vault version the account was made under is not stored")
	}

	seat, publishes := backup.PublishingSeat(made.Manifest, current.Manifest, self)
	if !publishes {
		return nothing, nil
	}

	return publishing{seat: seat, material: material}, nil
}

// recordConflicts records, in one unit on the vault, each conflicting
// announcement the node still finds conflicting under the vault's lock.
//
// Under the lock only the verdict is judged again, not whether the node
// still takes part in the vault: the evidence is a contradiction its holder
// signed, which stays true whatever the vault does next, and it is recorded
// once per holder.
func (r *Rounds) recordConflicts(
	ctx context.Context, vaultID ids.VaultID, conflicts []announced, now time.Time,
) error {
	err := inVaultUnit(ctx, r.manager, r.vaults, r.versions, vaultID,
		func(ctx context.Context, _ vault.Memory) error {
			seen, err := r.keys.Seen(ctx, vaultID)
			if err != nil {
				return werr.Wrapf(err, "reading the announcements the node saw")
			}

			for _, conflict := range conflicts {
				err = r.recordConflict(ctx, vaultID, seen, conflict, now)
				if err != nil {
					return err
				}
			}

			return nil
		})
	if err != nil {
		return werr.Wrapf(err, "recording conflicting announcements")
	}

	return nil
}

// recordConflict records one conflicting announcement: the first one from a
// signer marks its row and appends one recovery_key_conflict_recorded event
// over the announcement; a later one records nothing.
func (r *Rounds) recordConflict(
	ctx context.Context, vaultID ids.VaultID, seen []backup.SeenKey, conflict announced, now time.Time,
) error {
	signerID := ids.SignerID(conflict.key.SignerID)
	if backup.JudgeReplay(seenOf(seen, signerID), conflict.key, now) != backup.ReplayOtherKey {
		return nil
	}

	marked, err := r.keys.MarkConflict(ctx, vaultID, signerID, now)
	if err != nil {
		return werr.Wrapf(err, "recording the conflicting announcement")
	}

	if !marked {
		return nil
	}

	payload := artifact.Hash(artifact.Signed{
		Canonical: conflict.signed.Canonical, IdentitySignature: conflict.signed.IdentitySignature,
	}.Encode())

	_, err = r.auditor.Append(ctx, audit.VaultSubject(vaultID), audit.EventTypeRecoveryKeyConflictRecorded,
		payload, now)
	if err != nil {
		return werr.Wrapf(err, "recording the conflict's evidence")
	}

	return nil
}
