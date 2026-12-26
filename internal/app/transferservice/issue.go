package transferservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Issue answers the hub's request for the node's part of a restore of one
// seat of an account, as one of the seat's issuers. The hub is not trusted:
// nothing the request carries chooses the version a part is made under, the
// copy it decrypts or whom it is sealed to. The version is the node's own
// current final version, the copy is the one of the seat with the request's
// hash among those the node verified and stored, and the part is sealed to
// the holder of the seat in the node's own version, under the encryption key
// that version records for it.
//
// It runs, in this order:
//
//  1. the request: its manifest decodes and names the request's account, its
//     seat and backup hash are well formed, and its deadline is after now
//     and within the manifest's window;
//  2. the admission of the try, as the manifest door admits it, with the
//     request's certificate as the base of an account the node holds no
//     state of. A version the node holds no seat in, or no longer holds as
//     its current final one, is a signed refusal that is not stored; a base
//     or a version the node cannot judge yet gets no answer;
//  3. the node's own seat is not one it restores for another, and the seat
//     is one of the node's version: either is the error frame, unsigned;
//  4. a stored answer for the seat of the try is answered again, the copy
//     beside a part when asked, if it names the request's backup hash;
//  5. the issuer's refusals, in their order (refusalOf); a refusal is signed,
//     stored as the answer for the seat of the try and read back;
//  6. the seat's holder's encryption key from directory, within the
//     request's deadline, whose fingerprint must be the one the node's
//     version records: a directory that answers another one is a failure
//     of the hub, never a refusal;
//  7. the deadline again; then, outside any unit, the node's recovery key is
//     opened, its part of the copy decrypted, the key zeroed, the part
//     sealed and signed, and the part zeroed;
//  8. the storing unit, which locks the vault row and then the try row,
//     judges the try and the node's standing in it again (the mark, the
//     version, the try's window), stores the part once with its
//     restore_part_issued event, and reads the answer back.
//
// No key is opened before every refusal and the check of the recipient's
// key have passed, and whatever was opened -- the recovery key and the
// decrypted part -- is zeroed however the issue ends, a failed decryption or
// seal and a panic included. A part is answered only once it is stored: a
// failure before the unit commits leaves nothing but zeroed memory, and the
// repeat decrypts again.
//
// An outcome with nothing set is no answer. An error beside a Refusal is a
// refusal at the account limit the node failed to record on the audit
// chain: the refusal stands. An error with no Refusal is the node's own
// failure, or the hub's directory's, and its text quotes nothing the hub
// chose; the request is handled again from the start.
func (t *Transfers) Issue(
	ctx context.Context, req pairing.RestoreRequest, directory Directory,
) (transfer.Outcome, error) {
	manifest, refusal := t.checkRequest(req)
	if refusal != "" {
		return refusedWith(refusal), nil
	}

	result, err := t.admit(ctx, Admission{
		AccountID: req.AccountID, AttemptID: req.AttemptID, Manifest: req.Manifest,
		BaseKeyEpoch: null.Null[uint64]{}, Certificate: req.Certificate, Proofs: req.SpentEpochProofs,
	})
	if err != nil && result.refusal == nil {
		return transfer.Outcome{}, err
	}

	switch {
	case result.refusal != nil:
		return refusedAs(result.refusal), err
	case result.signed != "":
		return t.signUnstored(ctx, req, manifest, result)
	case result.try == nil:
		return transfer.Outcome{
			Part:           nil,
			Backup:         nil,
			Attestation:    nil,
			KeyAttestation: nil,
			Refusal:        nil,
			Mark:           nil,
			Acceptance:     nil,
			Silent:         result.silent,
		}, nil
	}

	return t.answer(ctx, request{
		req: req, manifest: manifest, try: *result.try, target: result.target, base: result.base,
		memory: result.memory, self: result.self,
	}, directory)
}

// refusedWith is the error frame for reason.
func refusedWith(reason transfer.Reason) transfer.Outcome {
	return refusedAs(&transfer.Refusal{Expired: reason == transfer.ReasonExpired, Reason: reason})
}

func refusedAs(refusal *transfer.Refusal) transfer.Outcome {
	return transfer.Outcome{
		Part: nil, Backup: nil, Attestation: nil, KeyAttestation: nil, Refusal: refusal, Mark: nil, Acceptance: nil,
		Silent: "",
	}
}

// answeredWith is the signed answer part, with the copy it was made from
// when copied is set.
func answeredWith(part transfer.Signed, copied *transfer.Signed) transfer.Outcome {
	return transfer.Outcome{
		Part: &part, Backup: copied, Attestation: nil, KeyAttestation: nil, Refusal: nil, Mark: nil, Acceptance: nil,
		Silent: "",
	}
}

// checkRequest decodes the request's manifest and judges the request before
// anything is read: its account, its seat and backup hash, which a signed
// answer quotes, and its deadline against now and the manifest's window.
func (t *Transfers) checkRequest(req pairing.RestoreRequest) (artifacts.AccountManifest, transfer.Reason) {
	manifest, err := artifacts.DecodeAccountManifest(req.Manifest)
	if err != nil {
		var none artifacts.AccountManifest

		return none, transfer.ReasonManifestInvalid
	}

	switch {
	case ids.AccountID(manifest.AccountID) != req.AccountID:
		return *manifest, transfer.ReasonAccountMismatch
	case req.AttemptID.IsZero() || artifacts.ValidateSeat(req.Seat) != nil || !wellFormedHash(req.BackupHash):
		return *manifest, transfer.ReasonManifestInvalid
	case t.now().UnixMilli() >= req.DeadlineUnixMs:
		return *manifest, transfer.ReasonExpired
	case req.DeadlineUnixMs > manifest.ExpiresAtUnixMs:
		return *manifest, transfer.ReasonManifestInvalid
	default:
		return *manifest, ""
	}
}

// wellFormedHash reports whether value is a hash as the artifacts write one:
// sha256: and 64 lowercase hex digits.
func wellFormedHash(value string) bool {
	digest, prefixed := strings.CutPrefix(value, "sha256:")
	if !prefixed || len(digest) != hex.EncodedLen(sha256.Size) || strings.ToLower(digest) != digest {
		return false
	}

	_, err := hex.DecodeString(digest)

	return err == nil
}

// signUnstored signs the refusal the admission came to for the version or
// the node's seat in it. There is no try to store it under, so it is signed
// afresh each time.
func (t *Transfers) signUnstored(
	ctx context.Context, req pairing.RestoreRequest, manifest artifacts.AccountManifest, result admitted,
) (transfer.Outcome, error) {
	vaultID := ids.VaultID(result.base.VaultManifest.VaultID)

	signed, err := t.custody.SignRestoreRefusal(ctx,
		refusalPart(req, manifest, vaultID, result.signed, t.now().UnixMilli()))
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "signing the node's refusal")
	}

	return answeredWith(signedOf(signed), nil), nil
}

// answer answers an admitted request: the error frame for the node's own
// seat or for a seat its version does not have, a stored answer again, a
// signed and stored refusal, or the part. Neither seat ever has an answer
// stored, so judging them before the stored answers changes no answer.
func (t *Transfers) answer(ctx context.Context, r request, directory Directory) (transfer.Outcome, error) {
	if reason := seatRefusal(r); reason != "" {
		return refusedWith(reason), nil
	}

	var (
		outcome  transfer.Outcome
		answered bool
		decided  verdict
	)

	err := t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		stored, found, err := t.tries.Answer(ctx, r.req.AccountID, r.try.KeyEpoch, r.req.Seat)
		if err != nil {
			return werr.Wrapf(err, "reading the stored answer")
		}

		if found {
			answered = true
			outcome, err = t.fromStorage(ctx, r.req, stored)

			return err
		}

		decided, err = t.refusalOf(ctx, r)

		return err
	})
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "judging the restore request")
	}

	switch {
	case answered:
		return outcome, nil
	case decided.frame != "":
		return refusedWith(decided.frame), nil
	case decided.refusal != "":
		return t.refuse(ctx, r, decided.refusal)
	default:
		return t.issuePart(ctx, r, *decided.source, directory)
	}
}

// seatRefusal is the error frame for a request for the node's own seat, and
// for a seat the node's version does not have. An answer is stored only for
// a seat of the node's own version, so the answers of one try are bounded by
// that version's seats: a seat the version does not have is judged on the
// version alone, and an honest hub never asks for one, so it gets the error
// frame, nothing is signed and nothing is stored.
func seatRefusal(r request) transfer.Reason {
	holder, seated := r.target.Manifest.HolderOf(r.req.Seat)

	switch {
	case !seated:
		return transfer.ReasonManifestInvalid
	case ids.SignerID(holder.SignerID) == r.self:
		return transfer.ReasonOwnSeatRequested
	default:
		return ""
	}
}

// fromStorage is the answer stored for the seat of the try, to a request
// that names its backup hash, with the stored copy beside a part when the
// request asks for it. Another hash is copy_changed: one copy per seat and
// try. A copy no longer stored is copy_changed too, and an answer of another
// attempt is a try that was replaced meanwhile.
func (t *Transfers) fromStorage(
	ctx context.Context, req pairing.RestoreRequest, stored *transfer.Answer,
) (transfer.Outcome, error) {
	switch {
	case stored.AttemptID != req.AttemptID:
		return refusedWith(transfer.ReasonTryGone), nil
	case stored.BackupHash != req.BackupHash:
		return refusedWith(transfer.ReasonCopyChanged), nil
	}

	if stored.Refusal != "" || !req.IncludeBackup {
		return answeredWith(stored.Part, nil), nil
	}

	copied, found, err := t.copies.CopyForRestore(ctx, req.AccountID, req.Seat, req.BackupHash)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "reading the copy the part was made from")
	}

	if !found {
		return refusedWith(transfer.ReasonCopyChanged), nil
	}

	return answeredWith(stored.Part, &copied.Copy), nil
}

// refuse signs the node's refusal with code and stores it as the answer for
// the seat of the try.
func (t *Transfers) refuse(ctx context.Context, r request, code artifacts.RestoreRefusal) (transfer.Outcome, error) {
	now := t.now()

	signed, err := t.custody.SignRestoreRefusal(
		ctx,
		refusalPart(r.req, r.manifest, r.try.VaultID, code, now.UnixMilli()),
	)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "signing the node's refusal")
	}

	return t.storeAnswer(ctx, r, transfer.Answer{
		AccountID: r.req.AccountID, KeyEpoch: r.try.KeyEpoch, Seat: r.req.Seat, AttemptID: r.req.AttemptID,
		BackupHash: r.req.BackupHash, Refusal: string(code), Part: signedOf(signed), StoredAt: now,
	})
}

// issuePart resolves the recipient, judges the deadline again, makes the
// part outside any unit and stores it.
func (t *Transfers) issuePart(
	ctx context.Context, r request, made source, directory Directory,
) (transfer.Outcome, error) {
	deadline := time.UnixMilli(r.req.DeadlineUnixMs)

	recipient, err := resolveRecipient(ctx, directory, made.holder, deadline, t.now())
	if err != nil {
		return transfer.Outcome{}, err
	}

	now := t.now()
	if !now.Before(deadline) {
		return refusedWith(transfer.ReasonExpired), nil
	}

	signed, err := t.seal(ctx, r, made, recipient, now)
	if err != nil {
		return transfer.Outcome{}, err
	}

	return t.storeAnswer(ctx, r, transfer.Answer{
		AccountID: r.req.AccountID, KeyEpoch: r.try.KeyEpoch, Seat: r.req.Seat, AttemptID: r.req.AttemptID,
		BackupHash: r.req.BackupHash, Refusal: "", Part: signed, StoredAt: now,
	})
}

// recipientLookupBound is the longest the node waits for the hub's
// directory to answer the key of a seat's holder, whatever deadline the
// request names: the lookup holds the session's backup strand, and the hub
// chooses the deadline.
const recipientLookupBound = 30 * time.Second

// resolveRecipient is the encryption key of holder, the holder of the seat in the
// node's own version, as the hub's directory answers it by the earlier of
// the request's deadline and recipientLookupBound from now. A lookup that
// reaches either is the node's own failure, like any failed lookup: nothing
// is sent, and the request is handled again when the hub sends it again.
// The key is used only when its fingerprint is the one that version
// records: the directory chooses nothing.
func resolveRecipient(
	ctx context.Context, directory Directory, holder artifacts.Participant, deadline, now time.Time,
) (envelope.EncryptionPublicKey, error) {
	until := deadline
	if bound := now.Add(recipientLookupBound); bound.Before(until) {
		until = bound
	}

	bounded, cancel := context.WithDeadline(ctx, until)
	defer cancel()

	holderID := ids.SignerID(holder.SignerID)

	bundles, err := directory.ResolveSigners(bounded, []ids.SignerID{holderID})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "resolving the seat holder's key")
	}

	if len(bundles) != 1 || bundles[0].SignerID != holderID ||
		bundles[0].EncryptionPublicKey.Fingerprint() != holder.EncryptionKeyFingerprint {
		return nil, werr.Wrapf(errorz.BackendFailure,
			"the directory's key of the seat's holder is not the one the node's version records")
	}

	return bytes.Clone(bundles[0].EncryptionPublicKey), nil
}

// seal opens the node's recovery key, decrypts its part of the copy with
// it, and seals and signs the part to recipient under the node's own
// version, at now. The key is zeroed as soon as the decryption is done and
// the part as soon as it is sealed; both are zeroed however seal returns, a
// panic included. Neither the adapter nor the custodian zeroes either.
func (t *Transfers) seal(
	ctx context.Context, r request, made source, recipient envelope.EncryptionPublicKey, now time.Time,
) (transfer.Signed, error) {
	key, err := t.custody.OpenRecoveryKey(ctx,
		domainsigner.RecoveryKeyBinding{VaultID: r.target.VaultID, Issue: made.key.Issue}, made.key.Sealed)
	defer key.Zero()

	if err != nil {
		return transfer.Signed{}, werr.Wrapf(err, "opening the node's recovery key")
	}

	// The copy is decrypted under the version it was made under, from the
	// node's chain, at the node's own seat in it, under the label the node
	// derived: the values it verified the copy under before it stored it.
	part, err := t.library.DecryptRestorePart(ctx, mpc.DecryptPartRequest{
		Version: made.version.Manifest, Leaf: made.leaf, Ciphertext: made.copy.Ciphertext, Label: made.label,
	}, key)
	defer part.Zero()

	key.Zero()

	if err != nil {
		return transfer.Signed{}, werr.Wrapf(err, "decrypting the node's part of the copy")
	}

	signed, err := t.custody.SealRestorePart(ctx, artifacts.ShareRestorePart{
		VaultID: r.target.VaultID.UUID(), AccountID: r.req.AccountID.UUID(), AccountManifestHash: r.manifest.Hash(),
		KeyEpoch: r.try.KeyEpoch, Seat: r.req.Seat, AttemptID: r.req.AttemptID.UUID(), BackupHash: r.req.BackupHash,
		Version: 0, IssuerSignerID: uuid.Nil, RecipientSignerID: uuid.Nil, Refusal: "", Part: nil,
		IdentitySignature: nil, CreatedAtUnixMs: now.UnixMilli(),
	}, transfer.RestoreSeal{
		Version: r.target.Manifest, Recipient: recipient, Suite: r.base.AccountManifest.Protocol.Suite,
		ExpiresAtUnixMs: r.req.DeadlineUnixMs,
	}, part)

	part.Zero()

	if err != nil {
		return transfer.Signed{}, werr.Wrapf(err, "sealing the node's part")
	}

	return signedOf(signed), nil
}

// storeAnswer is the unit that stores an answer for the seat of the try,
// a part when it names no refusal: it locks the vault row and then the try
// row, and stores the answer only while the try is the one the request was
// admitted under and the node's standing in it holds, and, for a part,
// while the copy it was made from is still stored. An
// answer stored meanwhile is answered instead. A part is recorded on the
// audit chain once per account, target version, key epoch, seat and copy.
// The answer is read back from its row.
func (t *Transfers) storeAnswer(ctx context.Context, r request, answer transfer.Answer) (transfer.Outcome, error) {
	var outcome transfer.Outcome

	err := inVaultUnit(ctx, t.manager, t.vaults, t.versions, r.try.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var unitErr error

			outcome, unitErr = t.answerLocked(ctx, r, answer, memory)

			return unitErr
		})

	switch {
	case errors.Is(err, transfer.ErrTryGone):
		return refusedWith(transfer.ReasonTryGone), nil
	case err != nil:
		return transfer.Outcome{}, werr.Wrapf(err, "storing the answer")
	default:
		return outcome, nil
	}
}

// answerLocked is the body of the storing unit, after the vault row lock.
// It takes the try row lock and stores answer only while the try is the one
// the request was admitted under, the node's standing in it holds, no
// answer for the seat was stored meanwhile, and the copy a part was made
// from is still stored.
func (t *Transfers) answerLocked(
	ctx context.Context, r request, answer transfer.Answer, memory vault.Memory,
) (transfer.Outcome, error) {
	reason, err := t.judgeLocked(ctx, r, memory)
	if err != nil || reason != "" {
		return refusedWith(reason), err
	}

	existing, found, err := t.tries.Answer(ctx, r.req.AccountID, r.try.KeyEpoch, r.req.Seat)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "reading the stored answer")
	}

	if found {
		return t.fromStorage(ctx, r.req, existing)
	}

	if answer.Refusal == "" {
		reason, err = t.copyKept(ctx, r.req)
		if err != nil || reason != "" {
			return refusedWith(reason), err
		}
	}

	err = t.putAnswer(ctx, r, answer)
	if err != nil {
		return transfer.Outcome{}, err
	}

	return t.readBack(ctx, r.req, r.try.KeyEpoch)
}

// judgeLocked takes the try row lock and judges the try and the node's
// standing in it again under it: try_gone for a try deleted or replaced
// since the request was admitted, then the standing the restorer's storing
// unit judges (tryStanding) on the try as the row has it.
func (t *Transfers) judgeLocked(ctx context.Context, r request, memory vault.Memory) (transfer.Reason, error) {
	stored, found, err := t.tries.LockAccountTry(ctx, r.req.AccountID)
	if err != nil {
		return "", werr.Wrapf(err, "locking the transfer try")
	}

	if !found || !sameTry(*stored, r.try) {
		return transfer.ReasonTryGone, nil
	}

	_, reason := tryStanding(memory, *stored, r.self, t.now())

	return reason, nil
}

// copyKept is copy_changed when the copy with the request's hash is no
// longer stored.
func (t *Transfers) copyKept(ctx context.Context, req pairing.RestoreRequest) (transfer.Reason, error) {
	_, kept, err := t.copies.CopyForRestore(ctx, req.AccountID, req.Seat, req.BackupHash)
	if err != nil {
		return "", werr.Wrapf(err, "reading the copy the part was made from")
	}

	if !kept {
		return transfer.ReasonCopyChanged, nil
	}

	return "", nil
}

// readBack is the answer stored for the seat of the try, read back from its
// row.
func (t *Transfers) readBack(
	ctx context.Context, req pairing.RestoreRequest, keyEpoch uint64,
) (transfer.Outcome, error) {
	stored, found, err := t.tries.Answer(ctx, req.AccountID, keyEpoch, req.Seat)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "reading the answer back")
	}

	if !found {
		return transfer.Outcome{}, werr.Wrapf(errorz.StorageFailure, "the answer stored is not read back")
	}

	return t.fromStorage(ctx, req, stored)
}

// putAnswer stores the answer, which the try row lock showed absent, and
// for a part its event: filed under the account in the vault when the node
// holds the account, under the vault otherwise.
func (t *Transfers) putAnswer(ctx context.Context, r request, answer transfer.Answer) error {
	inserted, err := t.tries.PutAnswer(ctx, answer)
	if err != nil {
		return werr.Wrapf(err, "storing the answer")
	}

	if !inserted {
		return werr.Wrapf(errorz.StorageFailure, "an answer the try row lock showed absent was stored already")
	}

	if answer.Refusal != "" {
		return nil
	}

	held, err := t.heldAccount(ctx, r.req.AccountID)
	if err != nil {
		return err
	}

	subject := audit.VaultSubject(r.try.VaultID)
	if held != nil {
		subject = audit.AccountInVault(r.try.VaultID, r.req.AccountID)
	}

	_, err = t.auditor.AppendIfAbsent(ctx, subject, audit.EventTypeRestorePartIssued,
		PartKey(r.req.AccountID, r.try.TargetHash, r.try.KeyEpoch, r.req.Seat, r.req.BackupHash), answer.StoredAt)
	if err != nil {
		return werr.Wrapf(err, "recording the part issued")
	}

	return nil
}

func signedOf(signed artifact.Signed) transfer.Signed {
	return transfer.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}
