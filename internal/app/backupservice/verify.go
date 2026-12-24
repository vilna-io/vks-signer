package backupservice

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// verifying is what the first judgement of a frame of copies found: the
// started round, the node's current final version it still runs under and
// the node's memory of the vault, the account certificate the round runs
// under, the holders' identity keys, the seats' pins, whether the node holds
// the account, and the seat and share of its own it compares a copy with;
// self is the node's own identity.
type verifying struct {
	self        domainsigner.Identity
	round       backup.Round
	current     vault.Version
	memory      vault.Memory
	certificate *artifacts.AccountCertificate
	holders     map[uuid.UUID]identity.PublicKey
	pins        []backup.Pin
	held        bool
	own         publishing
}

// errPinMoved ends the unit that would store an attestation when a seat it
// lists was pinned, while its copy was verified, to another own public
// share. It is the node's own failure: nothing is stored, and the repeated
// frame is judged again from the start.
var errPinMoved = errors.New("a seat was pinned to another share while its copy was verified")

// Verify checks the copies a hub relays for a round the node started, stores
// those that pass and returns the node's signed attestation listing them,
// or the refusal with its reason. A refusal stores nothing except the
// evidence of a copy that contradicts a seat's pin. An error is the node's
// own failure, never a verdict on the frame: nothing is stored or signed,
// and the repeated frame is handled again from the start. No error text
// quotes the frame's bytes.
//
// A round the node attested already is answered with its stored
// attestation and nothing is recomputed. Otherwise:
//
//  1. in one consistent read, the stored round and the judgement of taking
//     part a start makes, from the node's own stored state: the round's
//     version is still its current final version (else the round's version
//     moved), it holds a seat there, it is a member and the vault is not
//     marked restored; then the account certificate the round runs under,
//     the holders' identity keys and the seats' pins;
//  2. outside any unit, each copy on its own: its bounds, its decoding, the
//     round's checks under its holder's key, its holder not removed, the
//     seat's pin; the evidence of a pin a copy contradicts commits in a unit
//     of its own before any library call; then the node's own seat against
//     the share it holds and the library's check of the ciphertext under
//     the label and key set of the node's own. Two validly signed copies of
//     one seat leave that seat out;
//  3. outside any unit, the node still holds the recovery key issue the key
//     set names for it, and signs the attestation of the copies that
//     passed;
//  4. in one unit that locks the vault row first, judge the round, the
//     node's part in it, the account certificate, the own issue and the
//     pins again and store the attestation, the copies and the pins of the
//     seats not pinned yet. A changed judgement discards the attestation.
func (r *Rounds) Verify(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error) {
	var none backup.Outcome

	if frame.Class != pairing.BackupClassShareBackups {
		return none, werr.Wrapf(errorz.BackendFailure, "a frame of copies was handed a frame of another class")
	}

	self, err := selfIdentity(ctx, r.signer)
	if err != nil {
		return none, err
	}

	now := r.now().UTC().Truncate(time.Millisecond)

	look, answer, err := r.lookAtCopies(ctx, frame, self)
	if answer != nil {
		return backup.Outcome{Answer: answer, Refused: false, Reason: ""}, nil
	}

	reason, err := refusalOf(err)
	if err != nil {
		return none, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	return r.attestCopies(ctx, frame, look, self, now)
}

// attestCopies checks the frame's copies against what the first judgement
// found, signs the attestation of those that pass and stores it.
func (r *Rounds) attestCopies(
	ctx context.Context, frame pairing.BackupFrame, look verifying, self domainsigner.Identity, now time.Time,
) (backup.Outcome, error) {
	var none backup.Outcome

	checked := screen(frame.Backups, look)

	if len(checked.contradicting) > 0 {
		err := r.recordMismatches(ctx, look, checked.contradicting, now)
		if err != nil {
			return none, err
		}
	}

	passed, err := r.verifyCopies(ctx, look, checked.candidates)
	if err != nil {
		return none, err
	}

	if len(passed) == 0 {
		return refused(backup.RefusalNothingVerified), nil
	}

	attestation, err := r.attestation(ctx, look, self, passed, now)

	reason, err := refusalOf(err)
	if err != nil {
		return none, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	return r.keepAttestation(ctx, look, passed, attestation, now)
}

// lookAtCopies reads, in one consistent read, the stored round of the
// frame and judges it: the attestation to answer with when the node
// attested the round already, or what the copies are checked against.
func (r *Rounds) lookAtCopies(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity,
) (verifying, *backup.Signed, error) {
	var (
		look   verifying
		answer *backup.Signed
		judged error
	)

	err := r.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		round, found, err := r.backups.Round(ctx, frame.AccountID, frame.RoundID)
		if err != nil {
			return werr.Wrapf(err, "reading the stored round")
		}

		if !found {
			judged = refuse(backup.RefusalNoStart)

			return nil
		}

		if round.State != backup.RoundStateStarted {
			answer, err = attestationOf(round)

			return err
		}

		look, judged = r.judgeCopies(ctx, round, self)

		_, ownErr := refusalOf(judged)

		return ownErr
	})
	if err != nil {
		return verifying{}, nil, werr.Wrapf(err, "judging the round's copies")
	}

	return look, answer, judged
}

// attestationOf is the stored attestation of a round the node attested or
// confirmed.
func attestationOf(round backup.Round) (*backup.Signed, error) {
	switch round.State {
	case backup.RoundStateAttested, backup.RoundStateConfirmed:
	case backup.RoundStateStarted:
		return nil, werr.Wrapf(errorz.BackendFailure, "a started round has no attestation")
	default:
		return nil, werr.Wrapf(errorz.StorageFailure, "a round is stored in a state this build does not know")
	}

	if round.Attestation == nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "an attested round is stored without its attestation")
	}

	return round.Attestation, nil
}

// judgeCopies judges a started round in the open consistent read: the
// node must still take part in it under its current final version, and the
// certificate, the holders' keys, the pins and the node's own share are
// read for the checks of the copies.
func (r *Rounds) judgeCopies(
	ctx context.Context, round backup.Round, self domainsigner.Identity,
) (verifying, error) {
	var none verifying

	memory, err := r.versions.LoadMemory(ctx, round.VaultID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the vault")
	}

	current, err := roundVersion(memory, round, self.SignerID)
	if err != nil {
		return none, err
	}

	certificate, held, err := r.roundCertificate(ctx, round)
	if err != nil {
		return none, err
	}

	holders, err := holderKeys(current, certificate, self)
	if err != nil {
		return none, werr.Wrapf(err, "reading the holders' identity keys")
	}

	err = ownInputs(current, certificate, holders, round)
	if err != nil {
		return none, err
	}

	pins, err := r.copies.Pins(ctx, round.AccountID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the seats' pins")
	}

	own, err := r.publishingOf(ctx, held, current, self.SignerID)
	if err != nil {
		return none, err
	}

	return verifying{
		self: self, round: round, current: current, memory: memory, certificate: certificate,
		holders: holders, pins: pins, held: held != nil, own: own,
	}, nil
}

// roundVersion judges again, on memory, whether the node takes part in the
// round, as a round start judges it: the round's version must still be the
// node's current final version (else version_moved), and the node must hold
// a seat there, be a member and the vault not be marked restored.
func roundVersion(memory vault.Memory, round backup.Round, self ids.SignerID) (vault.Version, error) {
	current, err := currentFor(memory, round.VaultHash, self)

	reason, ownErr := refusalOf(err)
	if ownErr != nil {
		return vault.Version{}, ownErr
	}

	switch {
	case reason == backup.RefusalNotCurrentVersion || (reason == "" && current.VaultID != round.VaultID):
		return vault.Version{}, refuse(backup.RefusalVersionMoved)
	case reason != "":
		return vault.Version{}, err
	default:
		return current, nil
	}
}

// roundCertificate is the account certificate the round runs under, and the
// account row when the node holds the account: its own stored active
// certificate, which must be the one the round started under, or, for a
// holder without the account, the certificate file it stored with the
// round, verified when it started. A stored file that does not decode, or
// is not the round's certificate, is the node's own storage failure.
func (r *Rounds) roundCertificate(
	ctx context.Context, round backup.Round,
) (*artifacts.AccountCertificate, *account.Account, error) {
	held, found, err := r.accounts.GetByAccountID(ctx, round.AccountID)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the account")
	}

	if found {
		certificate, ownErr := r.ownCertificate(ctx, held, round.VaultID)
		if ownErr != nil {
			return nil, nil, ownErr
		}

		if certificate.Hash() != round.CertificateHash {
			return nil, nil, refuse(backup.RefusalCertificateMoved)
		}

		return certificate, held, nil
	}

	if len(round.CertificateFile) == 0 {
		return nil, nil, werr.Wrapf(errorz.StorageFailure,
			"the round of an account the node does not hold is stored without its certificate")
	}

	certificate, err := artifacts.DecodeAccountCertificateFile(round.CertificateFile)
	if err != nil {
		return nil, nil, werr.Wrapf(errorz.StorageFailure, "the round's stored certificate does not decode")
	}

	if certificate.Hash() != round.CertificateHash {
		return nil, nil, werr.Wrapf(errorz.StorageFailure, "the round's stored certificate is not its own")
	}

	return certificate, nil, nil
}

// attestation signs the node's attestation of the copies that passed, once
// it read, in a consistent read of its own, that it still holds the
// recovery key issue the round's key set names for it.
func (r *Rounds) attestation(
	ctx context.Context, look verifying, self domainsigner.Identity, passed []copied, now time.Time,
) (*backup.Signed, error) {
	var judged error

	err := r.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		judged = r.ownIssueHeld(ctx, look.round, self.SignerID)

		_, ownErr := refusalOf(judged)

		return ownErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "judging the node's own issue")
	}

	if judged != nil {
		return nil, judged
	}

	refs := make([]artifacts.BackupRef, 0, len(passed))
	for _, candidate := range passed {
		refs = append(refs, artifacts.BackupRef{Seat: candidate.backup.Seat, BackupHash: candidate.backup.Hash()})
	}

	slices.SortFunc(refs, func(a, b artifacts.BackupRef) int { return strings.Compare(a.Seat, b.Seat) })

	signed, err := r.signer.SignBackupAttestation(ctx, artifacts.BackupAttestation{
		Version:           0,
		VaultID:           look.round.VaultID.UUID(),
		AccountID:         look.round.AccountID.UUID(),
		VaultHash:         look.current.VaultHash,
		KeySetHash:        look.round.KeySet.Hash(),
		RoundID:           look.round.RoundID.UUID(),
		SignerID:          self.SignerID.UUID(),
		Backups:           refs,
		CreatedAtUnixMs:   now.UnixMilli(),
		IdentitySignature: nil,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "signing the node's attestation")
	}

	return &backup.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}, nil
}

// ownIssueHeld refuses with own_key_mismatch when the round's key set names
// no entry of the node's, or the node no longer holds the recovery key
// issue its entry names.
func (r *Rounds) ownIssueHeld(ctx context.Context, round backup.Round, self ids.SignerID) error {
	index := slices.IndexFunc(round.KeySet.Entries, func(entry artifacts.RecoveryKeySetEntry) bool {
		return entry.SignerID == self.UUID()
	})
	if index < 0 {
		return refuse(backup.RefusalOwnKeyMismatch)
	}

	held, err := r.keys.HeldOwn(ctx, round.VaultID)
	if err != nil {
		return werr.Wrapf(err, "reading the node's recovery key issues")
	}

	if !slices.Contains(held, round.KeySet.Entries[index].Issue) {
		return refuse(backup.RefusalOwnKeyMismatch)
	}

	return nil
}

// keepAttestation stores the attestation in one unit on the vault, after
// judging the round again under the vault's lock, and answers it. A round
// attested meanwhile is answered with its stored attestation, and a changed
// judgement refuses with its reason; either way the signed attestation is
// discarded.
func (r *Rounds) keepAttestation(
	ctx context.Context, look verifying, passed []copied, attestation *backup.Signed, now time.Time,
) (backup.Outcome, error) {
	var (
		answer *backup.Signed
		reason backup.Refusal
	)

	err := inVaultUnit(ctx, r.manager, r.vaults, r.versions, look.round.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var err error

			answer, reason, err = r.storeJudged(ctx, memory, look, passed, attestation, now)

			return err
		})
	if err != nil {
		return backup.Outcome{Answer: nil, Refused: false, Reason: ""}, werr.Wrapf(err, "storing the attestation")
	}

	if reason != "" {
		return refused(reason), nil
	}

	return backup.Outcome{Answer: answer, Refused: false, Reason: ""}, nil
}

// storeJudged judges the round again in the unit and stores the
// attestation, returning what to answer with: the stored attestation of a
// round attested meanwhile, or the refusal of a changed judgement, each with
// errDiscard so the unit stores nothing.
func (r *Rounds) storeJudged(
	ctx context.Context, memory vault.Memory, look verifying, passed []copied, attestation *backup.Signed,
	now time.Time,
) (*backup.Signed, backup.Refusal, error) {
	round, found, err := r.backups.Round(ctx, look.round.AccountID, look.round.RoundID)
	if err != nil {
		return nil, "", werr.Wrapf(err, "reading the stored round")
	}

	if !found {
		return nil, backup.RefusalNoStart, errDiscard
	}

	if round.State != backup.RoundStateStarted {
		stored, storedErr := attestationOf(round)
		if storedErr != nil {
			return nil, "", storedErr
		}

		return stored, "", errDiscard
	}

	reason, err := refusalOf(r.rejudge(ctx, memory, round, look, passed))
	if reason != "" {
		return nil, reason, errDiscard
	}

	if err != nil {
		return nil, "", err
	}

	return attestation, "", r.storeAttestation(ctx, look.round, passed, *attestation, now)
}

// rejudge judges a started round again on what the unit reads under the
// vault's lock: the node's part in it, the account certificate the round
// runs under, its own issue and the pins of the seats it attests.
func (r *Rounds) rejudge(
	ctx context.Context, memory vault.Memory, round backup.Round, look verifying, passed []copied,
) error {
	self := look.self.SignerID

	_, err := roundVersion(memory, round, self)
	if err != nil {
		return err
	}

	held, err := r.certificateStill(ctx, round.AccountID, round.VaultID, round.CertificateHash)
	if err != nil {
		return err
	}

	// An account the first look held and the unit no longer finds moved as
	// well.
	if !held && look.held {
		return refuse(backup.RefusalCertificateMoved)
	}

	err = r.ownIssueHeld(ctx, round, self)
	if err != nil {
		return err
	}

	pins, err := r.copies.Pins(ctx, round.AccountID)
	if err != nil {
		return werr.Wrapf(err, "reading the seats' pins")
	}

	for _, candidate := range passed {
		if contradictsPin(pins, candidate.backup) {
			return werr.Wrap(errPinMoved)
		}
	}

	return nil
}

// storeAttestation moves the round to attested with the node's attestation
// and the copies it lists, and pins every listed seat not pinned yet to the
// own public share its copy carries.
func (r *Rounds) storeAttestation(
	ctx context.Context, round backup.Round, passed []copied, attestation backup.Signed, now time.Time,
) error {
	copies := make([]backup.Copy, 0, len(passed))
	for _, candidate := range passed {
		copies = append(copies, backup.Copy{
			AccountID:      round.AccountID,
			RoundID:        round.RoundID,
			Seat:           candidate.backup.Seat,
			SignerID:       ids.SignerID(candidate.backup.SignerID),
			BackupHash:     candidate.backup.Hash(),
			OwnPublicShare: bytes.Clone(candidate.backup.OwnPublicShare),
			Artifact:       candidate.signed,
			StoredAt:       now,
		})
	}

	err := r.copies.RecordAttestation(ctx, round.AccountID, round.RoundID, attestation, copies, now)
	if err != nil {
		return werr.Wrapf(err, "recording the attestation")
	}

	for _, stored := range copies {
		_, err = r.copies.InsertPin(ctx, backup.Pin{
			AccountID:          round.AccountID,
			Seat:               stored.Seat,
			OwnPublicShare:     stored.OwnPublicShare,
			PinnedAt:           now,
			MismatchRecordedAt: null.Null[time.Time]{},
		})
		if err != nil {
			return werr.Wrapf(err, "pinning a seat's own public share")
		}
	}

	return nil
}
