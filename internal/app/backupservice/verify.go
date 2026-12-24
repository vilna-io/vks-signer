package backupservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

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

// copied is one copy of the frame, decoded with the signature the frame
// carried beside it, and the signed pair as it came.
type copied struct {
	backup *artifacts.ShareBackup
	signed backup.Signed
}

// screened is what the checks without the library left of a frame's
// copies: the candidates for the library's checks, and the copies that
// contradict their seat's pin.
type screened struct {
	candidates    []copied
	contradicting []copied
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
//  1. in one consistent read, the stored round, the node's current final
//     version (the round's own, else the round's version moved), the
//     account certificate the round runs under, the holders' identity keys
//     and the seats' pins;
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
//  4. in one unit that locks the vault row first, judge the round, its
//     version, the own issue and the pins again and store the attestation,
//     the copies and the pins of the seats not pinned yet. A changed
//     judgement discards the attestation.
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
// node's current final version must still be the round's, and the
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

	current, err := roundVersion(memory, round)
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

// roundVersion is the node's current final version on memory when it is
// still the version the round runs under, or version_moved.
func roundVersion(memory vault.Memory, round backup.Round) (vault.Version, error) {
	current, onChain := memory.CurrentFinal()
	if !onChain || current.VaultID != round.VaultID || current.VaultHash != round.VaultHash {
		return vault.Version{}, refuse(backup.RefusalVersionMoved)
	}

	return current, nil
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
			return nil, nil, refuse(backup.RefusalCertificateMissing)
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

// screen runs every check of the frame's copies that needs no library and
// returns the copies left for the library, and those that contradict a
// seat's pin. A list outside the contract's bounds leaves nothing. A copy
// outside its bounds, that does not decode, whose signer the node holds no
// identity key of, that fails the round's checks or whose signer a version
// removed is left out. Of the validly signed copies, every one whose seat
// is pinned to another own public share contradicts the pin, and a seat
// named by two of them keeps neither.
func screen(signed []pairing.SignedArtifact, look verifying) screened {
	var result screened

	if len(signed) == 0 || len(signed) > accessrule.MaxParticipants {
		return result
	}

	setHash := look.round.KeySet.Hash()
	valid := make([]copied, 0, len(signed))
	named := make(map[string]int, len(signed))

	for _, pair := range signed {
		candidate, ok := validCopy(pair, look, setHash)
		if ok {
			valid = append(valid, candidate)
			named[candidate.backup.Seat]++
		}
	}

	for _, candidate := range valid {
		pin := pinOf(look.pins, candidate.backup.Seat)

		switch {
		case pin != nil && !bytes.Equal(pin.OwnPublicShare, candidate.backup.OwnPublicShare):
			result.contradicting = append(result.contradicting, candidate)
		case named[candidate.backup.Seat] > 1:
		default:
			result.candidates = append(result.candidates, candidate)
		}
	}

	return result
}

// validCopy decodes one copy within its bounds and checks it against the
// round under its signer's identity key, as the node holds it: the round's
// version, the account certificate, the round id and the key set's hash.
// Its signer must not be one a version of the vault removed.
func validCopy(pair pairing.SignedArtifact, look verifying, setHash string) (copied, bool) {
	var none copied

	if len(pair.Canonical) == 0 || len(pair.Canonical) > backup.MaxShareBackupCanonicalBytes ||
		len(pair.IdentitySignature) != ed25519.SignatureSize {
		return none, false
	}

	decoded, err := artifacts.DecodeShareBackup(pair.Canonical)
	if err != nil {
		return none, false
	}

	decoded.IdentitySignature = bytes.Clone(pair.IdentitySignature)

	holder, known := look.holders[decoded.SignerID]
	if !known {
		return none, false
	}

	err = artifacts.CheckBackupForRound(decoded, holder, look.current.Manifest, look.certificate,
		look.round.RoundID.UUID(), setHash)
	if err != nil || look.memory.IsRemoved(ids.SignerID(decoded.SignerID)) {
		return none, false
	}

	return copied{backup: decoded, signed: backup.Signed{
		Canonical: bytes.Clone(pair.Canonical), IdentitySignature: bytes.Clone(pair.IdentitySignature),
	}}, true
}

func pinOf(pins []backup.Pin, seat string) *backup.Pin {
	index := slices.IndexFunc(pins, func(pin backup.Pin) bool { return pin.Seat == seat })
	if index < 0 {
		return nil
	}

	return &pins[index]
}

// recordMismatches records, in one unit on the vault, each copy that still
// contradicts its seat's pin under the vault's lock: the first one of a
// seat marks the pin and appends one backup_share_mismatch_recorded event
// over the copy; a later one records nothing.
func (r *Rounds) recordMismatches(ctx context.Context, look verifying, contradicting []copied, now time.Time) error {
	subject := audit.VaultSubject(look.round.VaultID)
	if look.held {
		subject = audit.AccountInVault(look.round.VaultID, look.round.AccountID)
	}

	err := inVaultUnit(ctx, r.manager, r.vaults, r.versions, look.round.VaultID,
		func(ctx context.Context, _ vault.Memory) error {
			pins, err := r.copies.Pins(ctx, look.round.AccountID)
			if err != nil {
				return werr.Wrapf(err, "reading the seats' pins")
			}

			for _, contradiction := range contradicting {
				err = r.recordMismatch(ctx, look.round.AccountID, subject, pins, contradiction, now)
				if err != nil {
					return err
				}
			}

			return nil
		})
	if err != nil {
		return werr.Wrapf(err, "recording copies that contradict their seats' pins")
	}

	return nil
}

// recordMismatch records one copy that contradicts its seat's pin, read
// under the vault's lock: the first one of a seat marks the pin and appends
// one backup_share_mismatch_recorded event over the copy; a later one, or a
// copy that no longer contradicts the pin, records nothing.
func (r *Rounds) recordMismatch(
	ctx context.Context, accountID ids.AccountID, subject audit.Subject, pins []backup.Pin, contradiction copied,
	now time.Time,
) error {
	pin := pinOf(pins, contradiction.backup.Seat)
	if pin == nil || bytes.Equal(pin.OwnPublicShare, contradiction.backup.OwnPublicShare) {
		return nil
	}

	marked, err := r.copies.MarkPinMismatch(ctx, accountID, contradiction.backup.Seat, now)
	if err != nil {
		return werr.Wrapf(err, "recording the copy that contradicts its seat's pin")
	}

	if !marked {
		return nil
	}

	payload := artifact.Hash(artifact.Signed{
		Canonical:         contradiction.signed.Canonical,
		IdentitySignature: contradiction.signed.IdentitySignature,
	}.Encode())

	_, err = r.auditor.Append(ctx, subject, audit.EventTypeBackupShareMismatchRecorded, payload, now)
	if err != nil {
		return werr.Wrapf(err, "recording the mismatch's evidence")
	}

	return nil
}

// verifyCopies runs the checks that need the library over the candidates,
// one copy at a time, and returns those that pass. A copy of the node's own
// seat must carry the own public share of the share the node holds. Each
// ciphertext is checked against the node's own current version and the
// round's stored key set, under the label the node derives itself. A copy
// the library refuses is left out; any other failure is the node's own and
// ends the verification.
func (r *Rounds) verifyCopies(ctx context.Context, look verifying, candidates []copied) ([]copied, error) {
	ownShare, err := r.ownPublicShare(ctx, look, candidates)
	if err != nil {
		return nil, err
	}

	setHash := look.round.KeySet.Hash()
	passed := make([]copied, 0, len(candidates))

	for _, candidate := range candidates {
		passes, checkErr := r.checkCopy(ctx, look, ownShare, setHash, candidate.backup)
		if checkErr != nil {
			return nil, checkErr
		}

		if passes {
			passed = append(passed, candidate)
		}
	}

	return passed, nil
}

// checkCopy runs the library's checks over one copy and reports whether it
// passed. Only a refusal of the copy's values is a verdict; any other
// failure is the node's own.
func (r *Rounds) checkCopy(
	ctx context.Context, look verifying, ownShare []byte, setHash string, value *artifacts.ShareBackup,
) (bool, error) {
	if ownShare != nil && value.Seat == look.own.seat && !bytes.Equal(ownShare, value.OwnPublicShare) {
		return false, nil
	}

	label, err := artifacts.BackupLabel(look.round.VaultID.UUID(), look.round.AccountID.UUID(), value.Seat,
		look.current.VaultHash, setHash)
	if err != nil {
		return false, nil //nolint:nilerr // a label the copy's seat cannot make refuses that copy alone.
	}

	err = r.library.VerifyShare(ctx, mpc.VerifyShareRequest{
		Leaves:           mpc.BackupLeaves{Version: look.current.Manifest, KeySet: look.round.KeySet},
		Label:            label,
		OwnPublicShare:   value.OwnPublicShare,
		PublicShare:      value.PublicShare,
		AccountPublicKey: look.certificate.PublicKey,
		Ciphertext:       value.Ciphertext,
	})
	if errors.Is(err, mpc.ErrShareRefused) {
		return false, nil
	}

	if err != nil {
		return false, werr.Wrapf(err, "checking a holder's copy")
	}

	return true, nil
}

// ownPublicShare is the own public share of the share the node holds for
// its own seat, read when a candidate names that seat; nil otherwise. The
// opened share is zeroed as it returns, however it returns.
func (r *Rounds) ownPublicShare(ctx context.Context, look verifying, candidates []copied) ([]byte, error) {
	material := look.own.material
	ownSeat := func(c copied) bool { return c.backup.Seat == look.own.seat }

	if material == nil || !slices.ContainsFunc(candidates, ownSeat) {
		return nil, nil
	}

	sealed, err := secret.DecodeSealed(material.SealedBytes)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the sealed share")
	}

	share, err := r.custody.OpenMaterial(ctx, domainsigner.MaterialBinding{
		AccountID:      material.AccountID,
		KeyEpoch:       uint64(material.KeyEpoch),
		Suite:          material.Suite,
		BackendVersion: material.BackendVersion,
	}, sealed)
	defer share.Zero()

	if err != nil {
		return nil, werr.Wrapf(err, "opening the node's share")
	}

	public, err := r.library.OwnPublicShare(ctx, share)

	share.Zero()

	if err != nil {
		return nil, werr.Wrapf(err, "reading the node's own public share")
	}

	return public, nil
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

	reason, err := refusalOf(r.rejudge(ctx, memory, round, look.self.SignerID, passed))
	if reason != "" {
		return nil, reason, errDiscard
	}

	if err != nil {
		return nil, "", err
	}

	return attestation, "", r.storeAttestation(ctx, look.round, passed, *attestation, now)
}

// rejudge judges a started round again on what the unit reads under the
// vault's lock: its version, the node's own issue and the pins of the
// seats it attests.
func (r *Rounds) rejudge(
	ctx context.Context, memory vault.Memory, round backup.Round, self ids.SignerID, passed []copied,
) error {
	_, err := roundVersion(memory, round)
	if err != nil {
		return err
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
		pin := pinOf(pins, candidate.backup.Seat)
		if pin != nil && !bytes.Equal(pin.OwnPublicShare, candidate.backup.OwnPublicShare) {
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
