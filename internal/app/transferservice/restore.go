package transferservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Restore answers the hub's bundle for the restore of the node's own seat,
// as the seat's new holder in a try it admitted: with its signed restore
// attestation, that the share is restored or why it is not. The hub and the
// issuers are not trusted: every piece of the bundle is verified against
// the node's own facts before anything is opened, and the attestation names
// only values of the try, of the node's identity and of the copy the node
// hashed itself.
//
// It runs, in this order:
//
//  1. the match: the try stored under the bundle's attempt is of the
//     bundle's account, the node's role in it is new and its manifest has
//     the hash of the bundle's manifest. A bundle that matches no such try
//     gets no answer and nothing is stored;
//  2. an attestation stored for the try is answered again;
//  3. the vault is not marked as restored from a backup (restored_vault),
//     the target is still the node's current final version, with the node
//     on the try's seat (version_moved otherwise), and neither the try's
//     window, the bundle's deadline nor the expiry a part's header carries
//     has passed (the error frame, never a signed refusal: a late part is no
//     fault of the part's issuer the node could judge);
//  4. the certificate: it assembles, it is the try's base and it verifies
//     as a final certificate of the account against the node's own chain
//     (certificate_invalid);
//  5. the copy: it decodes within its bounds and is of the node's own seat,
//     its version is on the node's chain, it passes the round's checks with
//     that version and the base, under its holder's identity key as the
//     node's lineage gives it, the round's recovery key announcements build
//     the key set the copy names under the identity keys the same lineage
//     gives, its version keeps the target's seat rule, and the library
//     verifies its ciphertext under the label the node derives itself
//     against the own public share the base records for the seat
//     (backup_invalid);
//  6. the parts: they decode within their bounds and pass the core's check
//     against the node's current final version and the try's values, under
//     the identity keys that version's acceptances carry; then they are
//     opened, aggregated and attached (parts_inconsistent), and the restored
//     share is compared with the base (certificate_invalid);
//  7. the restored share is sealed and zeroed, and the restore attestation
//     and the key attestation of origin restored are signed;
//  8. the storing unit, which locks the vault row and then the try rows,
//     judges the try, the mark, the version and the window again, stores
//     both attestations and the sealed share together with one
//     share_restored and one transfer_key_attested event, and reads the
//     answer back. When the account holds a share an acceptance attests,
//     the unit locks it after the try row: a rebuilt share with its own
//     public share stores the restore attestation alone, the try's key
//     attestation being signed from the attested share (attestHeld); one
//     with another is share_attested and stores nothing.
//
// A refusal of steps 4 to 6 is signed and stored as the try's attestation
// alone, in the same kind of unit, and answered from storage after that; it
// signs and stores no key attestation. The bundle is answered with the
// restore attestation only: the key attestation answers the try's next
// manifest.
// Whatever was opened -- the decryption parts and the restored share -- is
// zeroed however the restore ends, a failed call and a panic included; the
// sealed share is the only form stored.
//
// An outcome with nothing set is no answer. An error is the node's own
// failure, quoting nothing the hub chose: nothing is stored and the bundle
// is handled again from the start.
func (t *Transfers) Restore(ctx context.Context, bundle pairing.RestoreBundle) (transfer.Outcome, error) {
	try, matched, err := t.matchBundle(ctx, bundle)
	if err != nil {
		return transfer.Outcome{}, err
	}

	if !matched {
		return silentWith(transfer.ReasonNotMatched), nil
	}

	if try.Attestation != nil {
		return attestedWith(*try.Attestation), nil
	}

	self, err := t.signer.Metadata(ctx)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "reading the node's identity")
	}

	r, reason, err := t.lookRestore(ctx, *try, self, bundle)
	if err != nil {
		return transfer.Outcome{}, err
	}

	if reason != "" {
		return refusedWith(reason), nil
	}

	made, refusal, err := t.checkBundle(ctx, r, bundle)
	if err != nil {
		return transfer.Outcome{}, err
	}

	if refusal != "" {
		return t.refuseRestore(ctx, r, refusal)
	}

	return t.restoreShare(ctx, r, made)
}

func silentWith(reason transfer.Reason) transfer.Outcome {
	return transfer.Outcome{
		Part: nil, Backup: nil, Attestation: nil, KeyAttestation: nil, Refusal: nil, Mark: nil, Acceptance: nil,
		Silent: reason,
	}
}

func attestedWith(attestation transfer.Signed) transfer.Outcome {
	return transfer.Outcome{
		Part: nil, Backup: nil, Attestation: &attestation, KeyAttestation: nil, Refusal: nil, Mark: nil,
		Acceptance: nil, Silent: "",
	}
}

// restoring is a bundle matched to a try, with what the node read for it:
// the try, the node's identity, its memory of the try's vault and its
// current final version (the target), the bundle's parts as they decode, and
// the hash of the bundle's copy as the node computes it over the copy's
// bytes.
type restoring struct {
	try        transfer.Try
	self       domainsigner.Identity
	memory     vault.Memory
	target     vault.Version
	parts      []*artifacts.ShareRestorePart
	backupHash string
}

// restorable is what a share is restored from once every check passed: the
// base certificate, the copy, the version it was made under, the label the
// node derived, the own public share the restored share must have, and the
// checked parts with their issuers' authenticated identity keys.
type restorable struct {
	base        *artifacts.AccountCertificate
	copied      *artifacts.ShareBackup
	copyVersion vault.Version
	label       string
	expected    []byte
	leaves      []artifacts.RestoreLeafPart
	issuers     map[uuid.UUID]identity.PublicKey
}

// matchBundle is the try the bundle names: the try stored under its attempt,
// of its account, in which the node is the seat's new holder, admitted with
// a manifest of the hash of the bundle's manifest. False when there is none.
func (t *Transfers) matchBundle(ctx context.Context, bundle pairing.RestoreBundle) (*transfer.Try, bool, error) {
	if len(bundle.Manifest) == 0 || len(bundle.Manifest) > account.MaxManifestCanonicalBytes {
		return nil, false, nil
	}

	manifest, err := artifacts.DecodeAccountManifest(bundle.Manifest)
	if err != nil {
		//nolint:nilerr // the hub's manifest matches no try, which is no failure of the node.
		return nil, false, nil
	}

	try, found, err := t.tries.TryByAttempt(ctx, bundle.AttemptID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the try of the bundle's attempt")
	}

	if !found || try.AccountID != bundle.AccountID || try.Role != transfer.RoleNew ||
		try.ManifestHash != manifest.Hash() {
		return nil, false, nil
	}

	return try, true, nil
}

// lookRestore reads, in one consistent read, the node's memory of the try's
// vault and judges the target on it, then the deadlines: version_moved for
// a target that is no longer the node's current final version or a seat of
// the node's that is no longer the try's, expired for a bundle or a part
// whose deadline has passed.
func (t *Transfers) lookRestore(
	ctx context.Context, try transfer.Try, self domainsigner.Identity, bundle pairing.RestoreBundle,
) (restoring, transfer.Reason, error) {
	var (
		memory vault.Memory
		target vault.Version
	)

	r := restoring{
		try: try, self: self, memory: memory, target: target, parts: decodeParts(bundle.Parts),
		backupHash: transfer.CopyHash(bundle.Backup.Canonical),
	}

	err := t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		read, err := t.versions.LoadMemory(ctx, try.VaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the try's vault")
		}

		r.memory = read

		return nil
	})
	if err != nil {
		return r, "", werr.Wrapf(err, "judging the restore bundle")
	}

	now := t.now()

	target, reason := tryStanding(r.memory, try, self.SignerID, now)
	if reason != "" {
		return r, reason, nil
	}

	r.target = target

	if expired(bundle.DeadlineUnixMs, r.parts, now) {
		return r, transfer.ReasonExpired, nil
	}

	return r, "", nil
}

// tryStanding judges, on the node's memory of the try's vault at now,
// whether the node may still act in the try, and is the try's target when
// it may: restored_vault for a vault the node marked as restored from a
// backup, as the admission refuses it; version_moved for a target that is
// no longer the node's current final version or a seat of the node's that
// is no longer the try's; expired once the try's own window has ended,
// whatever expiry the parts carry. Each is the error frame: the node does
// not act, and the frame is not to blame. The restorer judges it before its
// checks, and both storing units, the issuer's and the restorer's, judge it
// again on what they read under their locks.
func tryStanding(
	memory vault.Memory, try transfer.Try, self ids.SignerID, now time.Time,
) (vault.Version, transfer.Reason) {
	var none vault.Version

	if restoredMarked(memory) {
		return none, transfer.ReasonRestoredVault
	}

	target, current := currentTarget(memory, try, self)
	if !current {
		return none, transfer.ReasonVersionMoved
	}

	if !now.Before(try.ExpiresAt) {
		return none, transfer.ReasonExpired
	}

	return target, ""
}

// currentTarget is the try's target when it is still the node's current
// final version and seats the node on the try's own seat.
func currentTarget(memory vault.Memory, try transfer.Try, self ids.SignerID) (vault.Version, bool) {
	current, silent, signed := standing(memory, try.TargetHash, self)
	if silent != "" || signed != "" || current.VaultHash != try.TargetHash {
		var none vault.Version

		return none, false
	}

	seat, seated := current.Manifest.SeatOf(self.UUID())

	return current, seated && seat == try.OwnSeat
}

// expired reports whether the bundle's deadline, or the expiry the header of
// a decoded part carries, has passed at now. The core's checks read no
// clock, so this is the node's own.
func expired(deadlineUnixMs int64, parts []*artifacts.ShareRestorePart, now time.Time) bool {
	instant := now.UnixMilli()
	if instant >= deadlineUnixMs {
		return true
	}

	return slices.ContainsFunc(parts, func(part *artifacts.ShareRestorePart) bool {
		return part != nil && part.Part != nil && part.Part.Header.ExpiresAtUnixMs <= instant
	})
}

// decodeParts decodes each of the bundle's parts within its bounds, with the
// signature the bundle carried beside it; a part that does not decode is
// nil. At most transfer.MaxBundleParts are decoded; the check of the parts
// refuses a bundle that carries more.
func decodeParts(signed []pairing.SignedArtifact) []*artifacts.ShareRestorePart {
	parts := make([]*artifacts.ShareRestorePart, 0, min(len(signed), transfer.MaxBundleParts))

	for _, pair := range signed[:min(len(signed), transfer.MaxBundleParts)] {
		if len(pair.Canonical) == 0 || len(pair.Canonical) > transfer.MaxRestorePartCanonicalBytes ||
			len(pair.IdentitySignature) != ed25519.SignatureSize {
			parts = append(parts, nil)

			continue
		}

		part, err := artifacts.DecodeShareRestorePart(pair.Canonical)
		if err != nil {
			parts = append(parts, nil)

			continue
		}

		part.IdentitySignature = bytes.Clone(pair.IdentitySignature)
		parts = append(parts, part)
	}

	return parts
}

// checkBundle runs the checks of the certificate, the copy and the parts, in
// that order, and is what the share is restored from when all pass, or the
// refusal of the first that fails.
func (t *Transfers) checkBundle(
	ctx context.Context, r restoring, bundle pairing.RestoreBundle,
) (restorable, artifacts.RestoreAttestationRefusal, error) {
	var made restorable

	base, refusal, err := t.checkCertificate(r, bundle.Certificate)
	if err != nil || refusal != "" {
		return made, refusal, err
	}

	made, refusal, err = t.checkCopy(ctx, r, base, bundle)
	if err != nil || refusal != "" {
		return made, refusal, err
	}

	checked, refusal, err := checkParts(r, len(bundle.Parts))
	made.leaves, made.issuers = checked.leaves, checked.issuers

	return made, refusal, err
}

// checkCertificate is the bundle's certificate when it assembles, is the
// try's base, which the node verified when it admitted the try, and
// verifies again as a final certificate of the account against the node's
// own chain of its vault.
func (t *Transfers) checkCertificate(
	r restoring, frame pairing.CertificateFrame,
) (*artifacts.AccountCertificate, artifacts.RestoreAttestationRefusal, error) {
	certificate, assembled, err := assemble(frame)
	if err != nil {
		return nil, "", err
	}

	if !assembled || ids.AccountID(certificate.AccountID) != r.try.AccountID ||
		certificate.Hash() != r.try.BaseCertificateHash {
		return nil, artifacts.RestoreAttestationCertificateInvalid, nil
	}

	final, err := t.recorder.verifyFinal(certificate, r.try.AccountID, r.memory)
	if err != nil {
		return nil, "", err
	}

	if !final {
		return nil, artifacts.RestoreAttestationCertificateInvalid, nil
	}

	return certificate, "", nil
}

// checkCopy checks the bundle's copy of the node's own seat against the
// node's own facts and is what the share is restored from, the parts aside.
//
// The copy's version is the one the copy names, taken from the node's own
// chain: the node's current version seats the node, not the copy's holder,
// so the round's check can pass only under the version the copy was made
// under. The identity keys of that version's holders come from the node's
// lineage, never from the bundle, and so do those the round's recovery key
// announcements are verified under. The hub may name any copy of the seat
// it holds, one of an older or unconfirmed round too: what makes the node
// hold the restored share is its comparison with the base certificate, made
// after the restore.
func (t *Transfers) checkCopy(
	ctx context.Context, r restoring, base *artifacts.AccountCertificate, bundle pairing.RestoreBundle,
) (restorable, artifacts.RestoreAttestationRefusal, error) {
	var made restorable

	expected, recorded := recordedShare(base, r.try.OwnSeat)
	if !recorded {
		return made, artifacts.RestoreAttestationCertificateInvalid, nil
	}

	held, refusal, err := heldCopy(r, base, bundle)
	if err != nil || refusal != "" {
		return made, refusal, err
	}

	if expected == nil {
		expected = bytes.Clone(held.copied.OwnPublicShare)
	}

	label, err := artifacts.BackupLabel(r.try.VaultID.UUID(), r.try.AccountID.UUID(), r.try.OwnSeat,
		held.copied.VaultHash, held.copied.KeySetHash)
	if err != nil {
		//nolint:nilerr // a label the copy's values do not make is a refusal of the copy.
		return made, artifacts.RestoreAttestationBackupInvalid, nil
	}

	// The aggregation verifies nothing, so the ciphertext is verified here,
	// with the ciphertext, label and own public share the restore is then
	// given, against the base's account key.
	err = t.library.VerifyShare(ctx, mpc.VerifyShareRequest{
		Leaves: mpc.BackupLeaves{Version: held.version.Manifest, KeySet: *held.set}, Label: label,
		OwnPublicShare: expected, PublicShare: held.copied.PublicShare, AccountPublicKey: base.PublicKey,
		Ciphertext: held.copied.Ciphertext,
	})
	if errors.Is(err, mpc.ErrShareRefused) {
		return made, artifacts.RestoreAttestationBackupInvalid, nil
	}

	if err != nil {
		return made, "", werr.Wrapf(err, "verifying the copy")
	}

	return restorable{
		base: base, copied: held.copied, copyVersion: held.version, label: label, expected: expected,
		leaves: nil, issuers: nil,
	}, "", nil
}

// signedCopy is the bundle's copy once the checks without the library
// passed: the copy, the version it was made under on the node's chain, and
// the key set the round's announcements make.
type signedCopy struct {
	copied  *artifacts.ShareBackup
	version vault.Version
	set     *artifacts.RecoveryKeySet
}

// heldCopy runs the checks of the bundle's copy that need no library: it
// decodes within its bounds and is of the node's own seat, its version is on
// the node's chain and keeps the target's seat rule, it passes the round's
// checks under its holder's identity key, and the announcements make the key
// set it names.
func heldCopy(
	r restoring, base *artifacts.AccountCertificate, bundle pairing.RestoreBundle,
) (signedCopy, artifacts.RestoreAttestationRefusal, error) {
	var none signedCopy

	copied, ok := decodeCopy(bundle.Backup, r.backupHash)
	if !ok || copied.Seat != r.try.OwnSeat {
		return none, artifacts.RestoreAttestationBackupInvalid, nil
	}

	version, ok := copyVersionOf(r, base, copied)
	if !ok {
		return none, artifacts.RestoreAttestationBackupInvalid, nil
	}

	holders, err := vault.HolderKeys(version, base, r.self.SignerID, r.self.IdentityPublicKey)
	if err != nil {
		return none, "", werr.Wrapf(err, "reading the identity keys of the copy's version")
	}

	holder, known := holders[copied.SignerID]
	if !known {
		return none, artifacts.RestoreAttestationBackupInvalid, nil
	}

	err = artifacts.CheckBackupForRound(copied, holder, version.Manifest, base, copied.RoundID, copied.KeySetHash)
	if err != nil {
		//nolint:nilerr // a copy the round's checks refuse is a refusal of the copy.
		return none, artifacts.RestoreAttestationBackupInvalid, nil
	}

	set, ok := keySetOf(bundle.RecoveryKeys, version, holders)
	if !ok || set.Hash() != copied.KeySetHash {
		return none, artifacts.RestoreAttestationBackupInvalid, nil
	}

	return signedCopy{copied: copied, version: version, set: set}, "", nil
}

// copyVersionOf is the version the copy names, from the node's own chain,
// when the node can read its holders' keys and it keeps the target's seat
// rule. A first version's holders' keys are read from a certificate made
// under it, and the base is the only certificate the node takes them from.
func copyVersionOf(
	r restoring,
	base *artifacts.AccountCertificate,
	copied *artifacts.ShareBackup,
) (vault.Version, bool) {
	var none vault.Version

	depth, onChain := r.memory.ChainIndex(copied.VaultHash)
	if !onChain {
		return none, false
	}

	version := r.memory.Chain[depth]
	if version.Sequence == 0 && base.VaultHash != version.VaultHash {
		return none, false
	}

	return version, sameSeatRule(version, r.target)
}

// decodeCopy decodes the bundle's copy within its bounds, with the signature
// the bundle carried beside it; false when it does not decode or its
// encoding is not the canonical one hash names.
func decodeCopy(signed pairing.SignedArtifact, hash string) (*artifacts.ShareBackup, bool) {
	if len(signed.Canonical) == 0 || len(signed.Canonical) > backup.MaxShareBackupCanonicalBytes ||
		len(signed.IdentitySignature) != ed25519.SignatureSize {
		return nil, false
	}

	copied, err := artifacts.DecodeShareBackup(signed.Canonical)
	if err != nil || copied.Hash() != hash {
		return nil, false
	}

	copied.IdentitySignature = bytes.Clone(signed.IdentitySignature)

	return copied, true
}

// keySetOf builds the copy's version's key set from the round's recovery key
// announcements, each verified under the identity key holders, the node's
// own reading of that version, names for its signer. False when the
// announcements are outside their bounds or do not make a set.
func keySetOf(
	signed []pairing.SignedArtifact, version vault.Version, holders map[uuid.UUID]identity.PublicKey,
) (*artifacts.RecoveryKeySet, bool) {
	if len(signed) == 0 || len(signed) > accessrule.MaxParticipants {
		return nil, false
	}

	attributed := make([]artifacts.AttributedRecoveryKey, 0, len(signed))

	for _, pair := range signed {
		key, ok := attributedKey(pair, holders)
		if !ok {
			return nil, false
		}

		attributed = append(attributed, key)
	}

	set, err := artifacts.NewRecoveryKeySet(version.Manifest, attributed)
	if err != nil {
		return nil, false
	}

	return set, true
}

// attributedKey is one announcement decoded within its bounds, with the
// signature the bundle carried beside it, attributed to the identity key
// holders names for its signer; false when it is outside its bounds, does
// not decode or names a signer holders does not.
func attributedKey(
	pair pairing.SignedArtifact, holders map[uuid.UUID]identity.PublicKey,
) (artifacts.AttributedRecoveryKey, bool) {
	var none artifacts.AttributedRecoveryKey

	if len(pair.Canonical) == 0 || len(pair.Canonical) > backup.MaxRecoveryKeyCanonicalBytes ||
		len(pair.IdentitySignature) != ed25519.SignatureSize {
		return none, false
	}

	key, err := artifacts.DecodeRecoveryKey(pair.Canonical)
	if err != nil {
		return none, false
	}

	key.IdentitySignature = bytes.Clone(pair.IdentitySignature)

	holder, known := holders[key.SignerID]
	if !known {
		return none, false
	}

	return artifacts.AttributedRecoveryKey{Key: key, IdentityPublicKey: holder}, true
}

// sameSeatRule reports whether the copy's version keeps the target's seat
// rule: a copy made under another rule cannot be restored into the target,
// whose seats the restored share is framed for.
func sameSeatRule(copyVersion, target vault.Version) bool {
	copied, err := copyVersion.Manifest.SeatRule()
	if err != nil {
		return false
	}

	targeted, err := target.Manifest.SeatRule()

	return err == nil && copied.Equal(targeted)
}

// recordedShare is the own public share a second-layout base records for
// the seat, which the restored share must have; nil for a first-layout base,
// which records none, and whose restore must give the copy's own. False when
// a second-layout base records none for the seat: a defect of the base,
// judged before the copy so that the copy is never blamed for it.
func recordedShare(base *artifacts.AccountCertificate, seat string) ([]byte, bool) {
	if base.Version != artifacts.AccountCertificateVersion2 {
		return nil, true
	}

	index := slices.IndexFunc(base.KeyAttestations, func(attestation *artifacts.KeyAttestation) bool {
		return attestation != nil && attestation.Seat == seat
	})
	if index < 0 {
		return nil, false
	}

	return bytes.Clone(base.KeyAttestations[index].OwnPublicShare), true
}

// checkedParts are the bundle's parts with their issuers' seats, in the
// order the core gives them, and the issuers' authenticated identity keys.
type checkedParts struct {
	leaves  []artifacts.RestoreLeafPart
	issuers map[uuid.UUID]identity.PublicKey
}

// checkParts checks the decoded parts against the node's restore: the
// node's current final version, the try's account, manifest, key epoch,
// seat and attempt, the copy's hash and the node as recipient, under the
// identity keys the node's own entry of that version carries. sent is how
// many parts the bundle carried.
func checkParts(r restoring, sent int) (checkedParts, artifacts.RestoreAttestationRefusal, error) {
	var none checkedParts

	if sent == 0 || sent > transfer.MaxBundleParts || slices.Contains(r.parts, nil) {
		return none, artifacts.RestoreAttestationPartsInconsistent, nil
	}

	issuers, err := vault.HolderKeys(r.target, nil, r.self.SignerID, r.self.IdentityPublicKey)
	if err != nil {
		return none, "", werr.Wrapf(err, "reading the identity keys of the node's version")
	}

	restore := artifacts.RestoreContext{
		VaultID: r.try.VaultID.UUID(), VaultHash: r.try.TargetHash, AccountID: r.try.AccountID.UUID(),
		AccountManifestHash: r.try.ManifestHash, KeyEpoch: r.try.KeyEpoch, Seat: r.try.OwnSeat,
		AttemptID: r.try.AttemptID.UUID(), BackupHash: r.backupHash, RecipientSignerID: r.self.SignerID.UUID(),
	}

	leaves, err := restore.CheckParts(r.target.Manifest, r.parts, issuers)
	if err != nil {
		//nolint:nilerr // parts the core refuses are a refusal of the parts.
		return none, artifacts.RestoreAttestationPartsInconsistent, nil
	}

	return checkedParts{leaves: leaves, issuers: issuers}, "", nil
}

// sealedShare is a restored share in the only form the node keeps it in.
type sealedShare struct {
	sealed  secret.Sealed
	suite   string
	backend string
}

// restoredSeat is what a restore that succeeded stores beside its restore
// attestation: the sealed share and the key attestation signed for it.
type restoredSeat struct {
	share transfer.RestoredShare
	key   transfer.Signed
}

// restoreShare rebuilds the share outside any unit, signs the node's
// restore attestation of it and its key attestation, both outside any unit
// and after the share was zeroed, and stores them.
func (t *Transfers) restoreShare(ctx context.Context, r restoring, made restorable) (transfer.Outcome, error) {
	share, refusal, err := t.rebuild(ctx, r, made)
	if err != nil {
		return transfer.Outcome{}, err
	}

	if refusal != "" {
		return t.refuseRestore(ctx, r, refusal)
	}

	now := t.now()

	signed, err := t.custody.SignShareRestoreAttestation(ctx, t.attestation(r, "", made.expected, now))
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "signing the node's restore attestation")
	}

	key, err := t.custody.SignKeyAttestation(ctx, restoredKey(r, made, now))
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "signing the node's key attestation")
	}

	return t.storeRestore(ctx, r, signedOf(signed), &restoredSeat{
		share: transfer.RestoredShare{
			AccountID: r.try.AccountID, KeyEpoch: r.try.KeyEpoch, AttemptID: null.From(r.try.AttemptID),
			Seat: r.try.OwnSeat, Suite: share.suite, BackendVersion: share.backend, Sealed: share.sealed,
			OwnPublicShare: bytes.Clone(made.expected), StoredAt: now,
		},
		key: signedOf(key),
	}, now)
}

// restoredKey is the node's key attestation of the share it restored for
// the try's seat: every value is the try's, the base certificate's or the
// own public share the restored share was compared with, so nothing beyond
// what the restore opened is read for it.
func restoredKey(r restoring, made restorable, now time.Time) artifacts.KeyAttestation {
	//nolint:exhaustruct_v5 // the custodian sets the version, the signer, the identity key and the signature.
	return artifacts.KeyAttestation{
		AccountID:           r.try.AccountID.UUID(),
		AccountManifestHash: r.try.ManifestHash,
		KeyEpoch:            r.try.KeyEpoch,
		AttemptID:           r.try.AttemptID.UUID(),
		PublicKey:           made.base.PublicKey,
		Address:             made.base.Address,
		Seat:                r.try.OwnSeat,
		OwnPublicShare:      bytes.Clone(made.expected),
		Origin:              artifacts.KeyOriginRestored,
		BaseCertificateHash: r.try.BaseCertificateHash,
		CreatedAtUnixMs:     now.UnixMilli(),
	}
}

// rebuild opens the parts, rebuilds the share from them and seals it, and is
// the sealed share, or the refusal the library's or the custodian's answer
// makes. The parts are opened only with the keys the node authenticated, and
// in the order of the checked parts, which are the leaves the share is
// rebuilt from. Every buffer opened -- the parts and the restored share -- is
// zeroed however this returns, a panic included: neither the custodian nor
// the library zeroes what it hands back.
func (t *Transfers) rebuild(
	ctx context.Context, r restoring, made restorable,
) (sealedShare, artifacts.RestoreAttestationRefusal, error) {
	var none sealedShare

	partials, err := t.custody.OpenRestoreParts(ctx, made.leaves, made.issuers)
	defer zeroAll(partials)

	if errors.Is(err, transfer.ErrPartUnopened) {
		return none, artifacts.RestoreAttestationPartsInconsistent, nil
	}

	if err != nil {
		return none, "", werr.Wrapf(err, "opening the restore parts")
	}

	seats := make([]string, 0, len(made.leaves))
	for _, leaf := range made.leaves {
		seats = append(seats, leaf.Seat)
	}

	// The hub may name any copy of the seat it holds, one of an older or an
	// unconfirmed round too, and the copy's checks show only that the copy's
	// holder made it. What makes the node hold the share is the comparison
	// the restore makes with OwnPublicShare, the share the base records for
	// the seat, and with the base's account key: a share of any other key or
	// seat is refused there.
	material, err := t.library.RestoreShare(ctx, mpc.RestoreShareRequest{
		CopyVersion: made.copyVersion.Manifest, TargetVersion: r.target.Manifest, Leaves: seats,
		Ciphertext: made.copied.Ciphertext, Label: made.label, PublicShare: made.copied.PublicShare,
		OwnPublicShare: made.expected, AccountPublicKey: made.base.PublicKey,
	}, partials)
	defer material.Zero()

	zeroAll(partials)

	if err != nil {
		refusal, refused := restoreRefusal(err)
		if refused {
			return none, refusal, nil
		}

		return none, "", werr.Wrapf(err, "restoring the share")
	}

	protocol := made.base.AccountManifest.Protocol

	sealed, err := t.custody.SealMaterial(ctx, domainsigner.MaterialBinding{
		AccountID: r.try.AccountID, KeyEpoch: r.try.KeyEpoch, Suite: protocol.Suite,
		BackendVersion: protocol.BackendVersion,
	}, material)

	material.Zero()

	if err != nil {
		return none, "", werr.Wrapf(err, "sealing the restored share")
	}

	return sealedShare{sealed: sealed, suite: string(protocol.Suite), backend: protocol.BackendVersion}, "", nil
}

// restoreRefusal maps the library's refusal of a restore to the node's,
// in a fixed order, because the chains overlap: a refusal of the parts also
// carries the library's own class of the failure. A context that ended and
// a failure the library does not classify as a verdict are no refusal: they
// are the node's own failure.
//
// The library refuses, before any call, versions of different seat rules
// and leaves that are not distinct seats of the copy's version: the copy's
// check refused the first and the core's check of the parts the second, so
// neither reaches it, and should one, it is the node's own failure.
func restoreRefusal(err error) (artifacts.RestoreAttestationRefusal, bool) {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "", false
	case errors.Is(err, mpc.ErrPartsRefused):
		return artifacts.RestoreAttestationPartsInconsistent, true
	case errors.Is(err, mpc.ErrRestoredShareMismatch):
		return artifacts.RestoreAttestationCertificateInvalid, true
	case errors.Is(err, mpc.ErrShareRefused):
		return artifacts.RestoreAttestationBackupInvalid, true
	default:
		return "", false
	}
}

func zeroAll(buffers []*secret.Buf) {
	for _, buffer := range buffers {
		buffer.Zero()
	}
}

// attestation is the node's attestation of the restore of the try's seat:
// every value but the copy's hash and the outcome is the try's, and the
// copy's hash is the one the node computed over the copy's bytes. On a
// refusal made before the copy was verified, the hash names the bytes the
// node was handed; it is never read from a field of the bundle.
func (*Transfers) attestation(
	r restoring, refusal artifacts.RestoreAttestationRefusal, ownPublicShare []byte, now time.Time,
) artifacts.ShareRestoreAttestation {
	return artifacts.ShareRestoreAttestation{
		Version: 0, VaultID: r.try.VaultID.UUID(), AccountID: r.try.AccountID.UUID(),
		AccountManifestHash: r.try.ManifestHash, KeyEpoch: r.try.KeyEpoch, Seat: r.try.OwnSeat,
		AttemptID: r.try.AttemptID.UUID(), BackupHash: r.backupHash, SignerID: uuid.Nil, Refusal: refusal,
		OwnPublicShare: ownPublicShare, CreatedAtUnixMs: now.UnixMilli(), IdentitySignature: nil,
	}
}

// refuseRestore signs the node's refusal of the restore with code and stores
// it as the try's attestation.
func (t *Transfers) refuseRestore(
	ctx context.Context, r restoring, code artifacts.RestoreAttestationRefusal,
) (transfer.Outcome, error) {
	now := t.now()

	signed, err := t.custody.SignShareRestoreAttestation(ctx, t.attestation(r, code, nil, now))
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "signing the node's restore refusal")
	}

	return t.storeRestore(ctx, r, signedOf(signed), nil, now)
}

// storeRestore is the unit that stores the try's attestation, and beside a
// restored one the key attestation and the share: it locks the vault row,
// then the try row of the account's restored share when another try holds
// it and this try's row, both rows of the account in key epoch order, and
// stores only while the try is the one the bundle matched, the target is
// still the node's current final version on the try's seat, and the try has
// no attestation yet. An attestation stored meanwhile is answered instead.
// A restored share replaces the account's previous one, whose try loses
// both its attestations with it, and is recorded on the audit chain once
// per account, target version, key epoch, seat and copy; its key
// attestation once per fact of KeyAttestedKey. The answer is read back from
// the try's row.
func (t *Transfers) storeRestore(
	ctx context.Context, r restoring, attestation transfer.Signed, restored *restoredSeat, now time.Time,
) (transfer.Outcome, error) {
	var outcome transfer.Outcome

	err := inVaultUnit(ctx, t.manager, t.vaults, t.versions, r.try.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var unitErr error

			outcome, unitErr = t.restoreLocked(ctx, r, attestation, restored, memory, now)

			return unitErr
		})

	switch {
	case errors.Is(err, transfer.ErrTryGone):
		return refusedWith(transfer.ReasonTryGone), nil
	case err != nil:
		return transfer.Outcome{}, werr.Wrapf(err, "storing the restore attestation")
	default:
		return outcome, nil
	}
}

// restoreLocked is the body of the storing unit, after the vault row lock.
func (t *Transfers) restoreLocked(
	ctx context.Context,
	r restoring,
	attestation transfer.Signed,
	restored *restoredSeat,
	memory vault.Memory,
	now time.Time,
) (transfer.Outcome, error) {
	stored, reason, err := t.lockRestoreTries(ctx, r.try)
	if err != nil || reason != "" {
		return refusedWith(reason), err
	}

	// An attestation stored meanwhile is answered as the lock-free path
	// answers it, whatever the node's standing became: it repeats what the
	// node said, and nothing new is stored or signed.
	if stored.Attestation != nil {
		return attestedWith(*stored.Attestation), nil
	}

	// Judged again on what the unit reads under its locks, the try's window
	// as the stored row has it.
	if _, judged := tryStanding(memory, *stored, r.self.SignerID, t.now()); judged != "" {
		return refusedWith(judged), nil
	}

	share, reason, err := t.heldRestore(ctx, r.try.AccountID, restored)
	if err != nil || reason != "" {
		return refusedWith(reason), err
	}

	err = t.putAttestation(ctx, r.try, attestation, now)
	if err != nil {
		return transfer.Outcome{}, err
	}

	if share != nil {
		err = t.putRestored(ctx, r, *share)
		if err != nil {
			return transfer.Outcome{}, err
		}
	}

	return t.attestationBack(ctx, r.try)
}

// putAttestation stores the try's restore attestation, which the try row
// lock showed absent.
func (t *Transfers) putAttestation(
	ctx context.Context, try transfer.Try, attestation transfer.Signed, now time.Time,
) error {
	attested, err := t.restores.Attest(ctx, try.AccountID, try.KeyEpoch, try.AttemptID, attestation, now)
	if err != nil {
		return werr.Wrapf(err, "storing the restore attestation")
	}

	if !attested {
		return werr.Wrapf(errorz.StorageFailure, "an attestation the try row lock showed absent was not stored")
	}

	return nil
}

// heldRestore judges a rebuilt share against a share an acceptance attests,
// which the node never replaces, and is what the unit stores beside the
// restore attestation: it locks the account's restored share, after the try
// row. A rebuilt share with the attested share's own public share is that
// share again, so nothing is stored beside the restore attestation and the
// attested share stays as it is; one with another is share_attested, and
// nothing is stored. Without an attested share, restored is stored as it
// is; a refusal of the restore rebuilt nothing and is stored as for any
// try.
func (t *Transfers) heldRestore(
	ctx context.Context, accountID ids.AccountID, restored *restoredSeat,
) (*restoredSeat, transfer.Reason, error) {
	if restored == nil {
		return nil, "", nil
	}

	share, found, err := t.restores.LockRestored(ctx, accountID)
	if err != nil {
		return nil, "", werr.Wrapf(err, "locking the account's restored share")
	}

	if !found || !share.Attested() {
		return restored, "", nil
	}

	if !bytes.Equal(share.OwnPublicShare, restored.share.OwnPublicShare) {
		return nil, transfer.ReasonShareAttested, nil
	}

	return nil, "", nil
}

// lockRestoreTries takes the account's try row, the one row of the storing
// unit: the account's restored share, if it holds one, belongs to that try.
// try_gone when this try was deleted or replaced since the bundle was
// matched.
func (t *Transfers) lockRestoreTries(ctx context.Context, try transfer.Try) (*transfer.Try, transfer.Reason, error) {
	own, found, err := t.tries.LockAccountTry(ctx, try.AccountID)
	if err != nil {
		return nil, "", werr.Wrapf(err, "locking the transfer try")
	}

	if !found || !sameTry(*own, try) {
		return nil, transfer.ReasonTryGone, nil
	}

	return own, "", nil
}

// putRestored stores, after the restore attestation, the key attestation,
// then the restored share, then their events: filed under the account in
// the vault when the node holds the account, under the vault otherwise. The
// share's event key holds the try's account, target, key epoch and seat and
// the hash of the copy the node verified; the key attestation's holds the
// try's values, its origin and the own public share the restore compared,
// none of them a value the node did not judge.
func (t *Transfers) putRestored(ctx context.Context, r restoring, restored restoredSeat) error {
	share := restored.share

	try := r.try

	attested, err := t.tries.AttestKey(ctx, try.AccountID, try.KeyEpoch, try.AttemptID, restored.key, share.StoredAt)
	if err != nil {
		return werr.Wrapf(err, "storing the key attestation")
	}

	if !attested {
		return werr.Wrapf(errorz.StorageFailure,
			"the key attestation of a try the unit holds unattested was not stored")
	}

	err = t.restores.PutRestored(ctx, share)
	if err != nil {
		return werr.Wrapf(err, "storing the restored share")
	}

	held, err := t.heldAccount(ctx, r.try.AccountID)
	if err != nil {
		return err
	}

	subject := audit.VaultSubject(r.try.VaultID)
	if held != nil {
		subject = audit.AccountInVault(r.try.VaultID, r.try.AccountID)
	}

	_, err = t.auditor.AppendIfAbsent(ctx, subject, audit.EventTypeShareRestored,
		ShareKey(r.try.AccountID, r.try.TargetHash, r.try.KeyEpoch, r.try.OwnSeat, r.backupHash), share.StoredAt)
	if err != nil {
		return werr.Wrapf(err, "recording the share restored")
	}

	_, err = t.auditor.AppendIfAbsent(ctx, subject, audit.EventTypeTransferKeyAttested, KeyAttestedKey(KeyAttested{
		AccountID: r.try.AccountID, TargetHash: r.try.TargetHash, KeyEpoch: r.try.KeyEpoch, Seat: r.try.OwnSeat,
		Origin: artifacts.KeyOriginRestored, OwnPublicShare: share.OwnPublicShare,
		BaseCertificateHash: r.try.BaseCertificateHash,
	}), share.StoredAt)
	if err != nil {
		return werr.Wrapf(err, "recording the key attestation")
	}

	return nil
}

// attestationBack is the try's attestation, read back from its row.
func (t *Transfers) attestationBack(ctx context.Context, try transfer.Try) (transfer.Outcome, error) {
	stored, found, err := t.tries.LockAccountTry(ctx, try.AccountID)
	if err != nil {
		return transfer.Outcome{}, werr.Wrapf(err, "reading the attestation back")
	}

	if !found || stored.Attestation == nil || !sameTry(*stored, try) {
		return transfer.Outcome{}, werr.Wrapf(errorz.StorageFailure, "the attestation stored is not read back")
	}

	return attestedWith(*stored.Attestation), nil
}
