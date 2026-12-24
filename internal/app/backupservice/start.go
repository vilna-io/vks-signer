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
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// started is what the first judgement of a round start found: the vault
// and its current final version, the account certificate the round runs
// under, the key set the node built, the other holders' admitted
// announcements and, when the node publishes a copy, the seat and the share
// it publishes.
type started struct {
	vaultID         ids.VaultID
	current         vault.Version
	certificateHash string
	certificateFile []byte
	set             *artifacts.RecoveryKeySet
	others          []announced
	publish         publishing
	// own is the node's signed copy, once it made one.
	own *backup.Signed
}

// announced is one holder's recovery key as the frame carried it, decoded
// and verified in the key set, with the signed pair it came in.
type announced struct {
	key    *artifacts.RecoveryKey
	signed backup.Signed
}

// publishing is the seat the node publishes a copy of its share for, and
// the sealed share itself; a nil material publishes nothing.
type publishing struct {
	seat     string
	material *account.Material
}

// admission is what the unit stores for a round it admits: the account's
// backup record, the announcements it records and the node's copy.
type admission struct {
	record backup.AccountRounds
	rows   []backup.SeenKey
	own    *backup.Signed
}

// refusal is a judgement that the node takes no part in a round start, with
// its reason. It carries the reason alone, never a byte of the frame, and
// ends the judgement as an error so that a refused unit rolls back.
type refusal struct {
	reason backup.Refusal
}

func (r refusal) Error() string { return "the backup frame is refused: " + string(r.reason) }

func refuse(reason backup.Refusal) error { return refusal{reason: reason} }

// refusalOf splits err into the refusal it is, or the node's own failure.
func refusalOf(err error) (backup.Refusal, error) {
	judged, isRefusal := errors.AsType[refusal](err)
	if isRefusal {
		return judged.reason, nil
	}

	return "", err
}

// Start takes the node's part in the start of a backup round a hub sent, and
// returns the node's signed copy of its own share to answer with: nil when
// the node takes part without publishing one (it does not hold the account,
// or not its seat's active share), refused with the reason when it takes no
// part. A refusal stores nothing except the evidence of a conflicting
// recovery key announcement. An error is the node's own failure, never a
// verdict on the frame; no error text quotes the frame's bytes.
//
// A round the node stored already is answered with its stored copy and
// nothing is recomputed. Otherwise:
//
//  1. in one consistent read, judge the frame: the node's current final
//     version under the frame's hash, its seat and membership, the round id
//     and the limit of unconfirmed rounds, the account certificate, the key
//     set it builds itself, its own entry and every other holder's
//     announcement against the newest the node saw from it;
//  2. outside any unit, when it publishes: open its share (the custody
//     gate), encrypt it to the set (the library gate), zero it and sign the
//     copy (the identity gate);
//  3. in one unit that locks the vault row first, judge again and store the
//     round with the announcements it admitted. A changed judgement discards
//     the copy and refuses with the new reason.
func (r *Rounds) Start(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error) {
	var none backup.Outcome

	if frame.Class != pairing.BackupClassRoundStart {
		return none, werr.Wrapf(errorz.BackendFailure, "a round start was handed a frame of another class")
	}

	self, err := selfIdentity(ctx, r.signer)
	if err != nil {
		return none, err
	}

	now := r.now().UTC().Truncate(time.Millisecond)

	look, stored, err := r.firstLook(ctx, frame, self, now)
	if stored != nil {
		return backup.Outcome{Answer: stored.OwnCopy, Refused: false, Reason: ""}, nil
	}

	reason, err := refusalOf(err)
	if err != nil {
		return none, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	return r.takePart(ctx, frame, self, look, now)
}

// takePart makes the node's copy when it publishes one and stores the
// round.
func (r *Rounds) takePart(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, look started, now time.Time,
) (backup.Outcome, error) {
	if look.publish.material == nil {
		return r.keep(ctx, frame, self, look, now)
	}

	own, err := r.ownCopy(ctx, frame, self, look, now)

	reason, err := refusalOf(err)
	if err != nil {
		return backup.Outcome{Answer: nil, Refused: false, Reason: ""}, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	look.own = own

	return r.keep(ctx, frame, self, look, now)
}

func refused(reason backup.Refusal) backup.Outcome {
	return backup.Outcome{Answer: nil, Refused: true, Reason: reason}
}

// firstLook reads, in one consistent read, the stored round of the frame,
// or else judges the frame. A judgement refused for a conflicting
// announcement records the evidence in a unit of its own after the read.
func (r *Rounds) firstLook(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, now time.Time,
) (started, *backup.Round, error) {
	var (
		look      started
		stored    *backup.Round
		conflicts []announced
		judged    error
	)

	err := r.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		round, found, err := r.backups.Round(ctx, frame.AccountID, frame.RoundID)
		if err != nil {
			return werr.Wrapf(err, "reading the stored round")
		}

		if found {
			stored = &round

			return nil
		}

		look, conflicts, judged = r.judge(ctx, frame, self, now)

		_, ownErr := refusalOf(judged)

		return ownErr
	})
	if err != nil {
		return started{}, nil, werr.Wrapf(err, "judging the round start")
	}

	if len(conflicts) > 0 {
		err = r.recordConflicts(ctx, look.vaultID, conflicts, now)
		if err != nil {
			return started{}, nil, err
		}
	}

	return look, stored, judged
}

// judge is the first judgement of a round start, in the open consistent
// read; a refusal is returned as a refusal error, with the conflicting
// announcements it found. The cheap checks on the node's own rows come
// first; the certificate and the key set are verified only for a frame that
// passed them.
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

	certificate, held, err := r.certificateOf(ctx, frame, memory, look.vaultID)
	if err != nil {
		return none, nil, err
	}

	look.certificateHash = certificate.Hash()
	if held == nil {
		look.certificateFile = certificate.EncodeFile()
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
// frame's hash, its seat in it, the round id and the limit of unconfirmed
// rounds, and returns the vault and version the round runs under.
func (r *Rounds) admitted(
	ctx context.Context, memory vault.Memory, frame pairing.BackupFrame, self ids.SignerID, now time.Time,
) (started, error) {
	current, err := currentFor(memory, frame.VaultHash, self)
	if err != nil {
		return started{}, err
	}

	err = r.roundAdmitted(ctx, frame, current.VaultID, current.VaultHash, now)
	if err != nil {
		return started{}, err
	}

	return started{
		vaultID: current.VaultID, current: current, certificateHash: "", certificateFile: nil, set: nil,
		others: nil, publish: publishing{seat: "", material: nil}, own: nil,
	}, nil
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
// saw for the account, and the account's attested rounds of the version
// newer than its newest confirmed one against the limit. An account whose
// backup record names another vault is refused.
func (r *Rounds) roundAdmitted(
	ctx context.Context, frame pairing.BackupFrame, vaultID ids.VaultID, vaultHash string, now time.Time,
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

	unconfirmed, err := r.backups.CountUnconfirmed(ctx, frame.AccountID, vaultHash,
		record.ConfirmedRoundID.Or(ids.RoundID{}))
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
// certificate, or, for a holder without the account, the frame's
// certificate once it verified under the node's chain set and is bound to
// the frame's account and a version of the node's own chain.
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

		return certificate, held, nil
	}

	certificate, err := r.framedCertificate(frame, memory)
	if err != nil {
		return nil, nil, err
	}

	return certificate, nil, nil
}

// framedCertificate assembles and verifies the frame's certificate for a
// holder without the account.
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
			artifact.FinalBinding{AccountID: frame.AccountID, VaultHashes: hashes}, r.chains)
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
// no active certificate (provisioning or failed) has none.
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
		return nil, refuse(backup.RefusalCertificateMissing)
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

	holders, err := holderKeys(current, certificate, self)
	if err != nil {
		return nil, nil, refuse(backup.RefusalKeySetRefused)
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

// ownCopy makes and signs the node's copy of its share, outside any unit.
// The share is in the clear only between opening and encryption, and is
// zeroed however ownCopy returns, a panic included. A recovery key the
// library cannot encrypt to refuses the key set.
func (r *Rounds) ownCopy(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, look started, now time.Time,
) (*backup.Signed, error) {
	setHash := look.set.Hash()

	label, err := artifacts.BackupLabel(look.vaultID.UUID(), frame.AccountID.UUID(), look.publish.seat,
		look.current.VaultHash, setHash)
	if err != nil {
		return nil, refuse(backup.RefusalKeySetRefused)
	}

	encrypted, err := r.encrypt(ctx, look, label)
	if errors.Is(err, mpc.ErrShareRefused) {
		return nil, refuse(backup.RefusalKeySetRefused)
	}

	if err != nil {
		return nil, err
	}

	signed, err := r.signer.SignShareBackup(ctx, artifacts.ShareBackup{
		Version:           0,
		VaultID:           look.vaultID.UUID(),
		AccountID:         frame.AccountID.UUID(),
		Seat:              look.publish.seat,
		SignerID:          self.SignerID.UUID(),
		VaultHash:         look.current.VaultHash,
		KeySetHash:        setHash,
		RoundID:           frame.RoundID.UUID(),
		OwnPublicShare:    encrypted.OwnPublicShare,
		PublicShare:       encrypted.PublicShare,
		Ciphertext:        encrypted.Ciphertext,
		CreatedAtUnixMs:   now.UnixMilli(),
		IdentitySignature: nil,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "signing the node's copy of its share")
	}

	return &backup.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}, nil
}

// encrypt opens the node's share and encrypts it to the key set under
// label. The opened share is zeroed as encrypt returns, however it returns.
func (r *Rounds) encrypt(ctx context.Context, look started, label string) (mpc.EncryptedShare, error) {
	var none mpc.EncryptedShare

	material := look.publish.material

	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the sealed share")
	}

	share, err := r.custody.OpenMaterial(ctx, domainsigner.MaterialBinding{
		AccountID:      material.AccountID,
		KeyEpoch:       uint64(material.KeyEpoch),
		Suite:          material.Suite,
		BackendVersion: material.BackendVersion,
	}, sealed)
	defer share.Zero()

	if err != nil {
		return none, werr.Wrapf(err, "opening the node's share")
	}

	encrypted, err := r.library.EncryptShare(ctx, mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: look.current.Manifest, KeySet: *look.set},
		Label:  label,
	}, share)

	share.Zero()

	if err != nil {
		return none, werr.Wrapf(err, "encrypting the node's share")
	}

	return encrypted, nil
}

// keep stores the round in one unit on the vault, after judging the frame
// again under the vault's lock, and answers the node's own copy. A round
// stored meanwhile is answered with its stored copy, and a changed
// judgement refuses with its reason; either way the prepared copy is
// discarded.
func (r *Rounds) keep(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, look started, now time.Time,
) (backup.Outcome, error) {
	var (
		answer = look.own
		reason backup.Refusal
	)

	err := inVaultUnit(ctx, r.manager, r.vaults, r.versions, look.vaultID,
		func(ctx context.Context, memory vault.Memory) error {
			stored, found, err := r.backups.Round(ctx, frame.AccountID, frame.RoundID)
			if err != nil {
				return werr.Wrapf(err, "reading the stored round")
			}

			if found {
				answer = stored.OwnCopy

				return errDiscard
			}

			reason, err = refusalOf(r.store(ctx, memory, frame, self, look, now))
			if reason != "" {
				return errDiscard
			}

			return err
		})
	if err != nil {
		return backup.Outcome{Answer: nil, Refused: false, Reason: ""}, werr.Wrapf(err, "storing the round")
	}

	if reason != "" {
		return refused(reason), nil
	}

	return backup.Outcome{Answer: answer, Refused: false, Reason: ""}, nil
}

// store judges the frame again on memory, read under the vault's lock, and
// stores the round. A refusal is returned as a refusal error.
func (r *Rounds) store(
	ctx context.Context, memory vault.Memory, frame pairing.BackupFrame, self domainsigner.Identity,
	look started, now time.Time,
) error {
	if memory.Vault == nil || memory.Vault.VaultID != look.vaultID {
		return refuse(backup.RefusalNotCurrentVersion)
	}

	_, err := r.admitted(ctx, memory, frame, self.SignerID, now)
	if err != nil {
		return err
	}

	err = r.ownEntryIsNewest(ctx, look.vaultID, look.set, self.SignerID)
	if err != nil {
		return err
	}

	rows, _, err := r.replays(ctx, look.vaultID, look.others, now)
	if err != nil {
		return err
	}

	record, recorded, err := r.backups.Account(ctx, frame.AccountID)
	if err != nil {
		return werr.Wrapf(err, "reading the account's backup record")
	}

	if !recorded {
		record = backup.AccountRounds{
			AccountID: frame.AccountID, VaultID: look.vaultID, GreatestRoundID: frame.RoundID,
			ConfirmedRoundID: null.Null[ids.RoundID]{}, ConfirmedTarget: null.Null[string]{},
		}
	}

	record.GreatestRoundID = frame.RoundID

	return r.write(ctx, frame, look, admission{record: record, rows: rows, own: look.own}, now)
}

// write stores what store admitted, in its unit: the account's started round
// goes, the account's record takes the round id, the round is inserted
// started with its key set and the node's copy, and every admitted
// announcement is recorded. The statements' own rules, which the judgement
// keeps, map to the refusal they stand for.
func (r *Rounds) write(
	ctx context.Context, frame pairing.BackupFrame, look started, admit admission, now time.Time,
) error {
	_, err := r.backups.DeleteStarted(ctx, frame.AccountID)
	if err != nil {
		return werr.Wrapf(err, "deleting the account's unattested round")
	}

	err = r.backups.PutAccount(ctx, admit.record, now)
	if err != nil {
		return statementRefusal(err, "storing the account's backup record")
	}

	err = r.backups.InsertRound(ctx, backup.Round{
		AccountID:       frame.AccountID,
		RoundID:         frame.RoundID,
		VaultID:         look.vaultID,
		VaultHash:       look.current.VaultHash,
		KeySet:          *look.set,
		CertificateHash: look.certificateHash,
		CertificateFile: look.certificateFile,
		State:           backup.RoundStateStarted,
		OwnCopy:         admit.own,
		Attestation:     nil,
		Result:          nil,
		StartedAt:       now,
		AttestedAt:      null.Null[time.Time]{},
		ConfirmedAt:     null.Null[time.Time]{},
	})
	if err != nil {
		return statementRefusal(err, "storing the round")
	}

	for _, row := range admit.rows {
		err = r.keys.PutSeen(ctx, row, now)
		if err != nil {
			return statementRefusal(err, "recording a holder's announcement")
		}
	}

	return nil
}

// statementRefusal turns a statement's own rule, which the judgement under
// the lock keeps, into the refusal it stands for; any other error stays the
// node's own failure.
func statementRefusal(err error, what string) error {
	switch {
	case errors.Is(err, backup.ErrAccountInAnotherVault):
		return refuse(backup.RefusalAccountUnknown)
	case errors.Is(err, backup.ErrVaultJoining):
		return refuse(backup.RefusalNotCurrentVersion)
	case errors.Is(err, backup.ErrLowerIssue):
		return refuse(backup.RefusalReplayedKey)
	default:
		return werr.Wrapf(err, "%s", what)
	}
}

// recordConflicts records, in one unit on the vault, each conflicting
// announcement the node still finds conflicting under the vault's lock.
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
