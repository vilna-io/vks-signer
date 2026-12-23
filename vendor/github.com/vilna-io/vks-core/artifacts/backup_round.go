package artifacts

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/identity"
)

// AttributedBackupAttestation is a backup attestation together with the
// identity public key that is said to have signed it. ConfirmBackupRound
// trusts neither: it matches the key against the holder's recorded
// fingerprint before the signature counts.
type AttributedBackupAttestation struct {
	Attestation       *BackupAttestation
	IdentityPublicKey identity.PublicKey
}

// backupRound is the round every attestation and copy is checked against.
type backupRound struct {
	version    VaultManifest
	vaultHash  string
	accountID  uuid.UUID
	roundID    uuid.UUID
	keySetHash string
}

// ConfirmBackupRound reports whether every holder of version signed the same
// account of the round: the same list of copies, seat by seat and hash by
// hash, for version's vault and hash, accountID, roundID and keySetHash. It
// holds when version passes Validate and attestations carry exactly one
// attestation per participant of version (by SignerID, none from anyone
// else), where each attestation:
//
//   - is not nil;
//   - comes with an identity public key that is well formed (ErrInvalid
//     otherwise) and has the fingerprint version records for its signer,
//     checked before the signature is relied on;
//   - verifies under that key (BackupAttestation.Verify);
//   - names version's VaultID and Hash, accountID, roundID and keySetHash;
//   - lists only seats version contains;
//   - lists exactly the same copies as every other attestation.
//
// It returns that common list of copies, as a copy the caller owns. The
// order of attestations does not matter.
//
// It works on whatever vault version and key set it is given. The caller
// passes only its own current accepted version of the vault and a key set
// it built itself with NewRecoveryKeySet from announcements it verified,
// never a version or key set received with the request: otherwise whoever
// sends the request chooses who can decrypt the backup.
//
// A confirmed round is not a complete one. The list may leave seats out: a
// seat waiting to be restored publishes no copy, so only the seats the list
// names have a confirmed copy, and which seats must be covered before the
// vault counts as restorable is the caller's decision. The listed hashes
// are the holders' signed claims; this function sees no copies. Before
// relying on a listed (seat, hash), the caller must itself hold a copy with
// that Hash that passed CheckBackupForRound.
//
// Errors wrap ErrInvalid, ErrUnsupported for a version or attestation
// layout this package does not know, and ErrSignatureInvalid for a
// signature that does not verify. A well-formed identity key that is not
// the one version records for the attestation's signer is also reported as
// ErrSignatureInvalid, although it may come from whoever paired the key
// with the attestation rather than from the holder: callers must not assign
// blame by error class alone. The function reads no clock: whether the
// round is still current is the caller's question.
func ConfirmBackupRound(version VaultManifest, accountID, roundID uuid.UUID, keySetHash string,
	attestations []AttributedBackupAttestation,
) ([]BackupRef, error) {
	err := version.Validate()
	if err != nil {
		return nil, err
	}

	round := backupRound{
		version: version, vaultHash: version.Hash(), accountID: accountID, roundID: roundID, keySetHash: keySetHash,
	}
	seen := make(map[uuid.UUID]struct{}, len(version.Participants))

	var common []BackupRef

	for _, attributed := range attestations {
		att, attErr := round.confirmAttestation(attributed, seen)
		if attErr != nil {
			return nil, attErr
		}

		if common == nil {
			common = att.Backups
		} else if !slices.Equal(common, att.Backups) {
			return nil, fmt.Errorf("%w: holder %s attests other copies than another holder of the round",
				ErrInvalid, att.SignerID)
		}
	}

	if len(seen) != len(version.Participants) {
		return nil, fmt.Errorf("%w: %d of %d holders confirmed the backup round",
			ErrInvalid, len(seen), len(version.Participants))
	}

	return slices.Clone(common), nil
}

// confirmAttestation authenticates one attestation against the round's
// version, checks that it names the round and lists only the version's
// seats, and records its signer in seen. It refuses a signer already in
// seen.
func (r backupRound) confirmAttestation(
	attributed AttributedBackupAttestation, seen map[uuid.UUID]struct{},
) (*BackupAttestation, error) {
	att := attributed.Attestation
	if att == nil {
		return nil, fmt.Errorf("%w: a backup attestation is missing", ErrInvalid)
	}

	participant, ok := participantByID(r.version, att.SignerID)
	if !ok {
		return nil, fmt.Errorf("%w: signer %s is not a holder of the vault version", ErrInvalid, att.SignerID)
	}

	if _, repeated := seen[att.SignerID]; repeated {
		return nil, fmt.Errorf("%w: holder %s attests the round more than once", ErrInvalid, att.SignerID)
	}

	err := checkHolderIdentityKey(participant, attributed.IdentityPublicKey)
	if err != nil {
		return nil, err
	}

	err = att.Verify(attributed.IdentityPublicKey)
	if err != nil {
		return nil, err
	}

	err = r.checkNamed(att.VaultID, att.VaultHash, att.RoundID, att.KeySetHash)
	if err != nil {
		return nil, fmt.Errorf("holder %s's attestation: %w", att.SignerID, err)
	}

	if att.AccountID != r.accountID {
		return nil, fmt.Errorf("%w: holder %s attests a round of another account", ErrInvalid, att.SignerID)
	}

	for _, ref := range att.Backups {
		if _, held := r.version.HolderOf(ref.Seat); !held {
			return nil, fmt.Errorf("%w: holder %s attests a copy for seat %q, which the vault version lacks",
				ErrInvalid, att.SignerID, ref.Seat)
		}
	}

	seen[att.SignerID] = struct{}{}

	return att, nil
}

// checkNamed refuses a vault id, vault hash, round id or key set hash that
// is not the round's.
func (r backupRound) checkNamed(vaultID uuid.UUID, vaultHash string, roundID uuid.UUID, keySetHash string) error {
	switch {
	case vaultID != r.version.VaultID:
		return fmt.Errorf("%w: it names another vault", ErrInvalid)
	case vaultHash != r.vaultHash:
		return fmt.Errorf("%w: it names another vault version", ErrInvalid)
	case roundID != r.roundID:
		return fmt.Errorf("%w: it names another backup round", ErrInvalid)
	case keySetHash != r.keySetHash:
		return fmt.Errorf("%w: it names another recovery key set", ErrInvalid)
	}

	return nil
}

// checkHolderIdentityKey refuses pub unless it is a well-formed identity
// key (ErrInvalid otherwise) whose fingerprint is the one the version
// records for participant. A well-formed key that is not the holder's makes
// whatever it verifies not the holder's signature, so that refusal wraps
// ErrSignatureInvalid.
func checkHolderIdentityKey(participant Participant, pub identity.PublicKey) error {
	err := pub.Valid()
	if err != nil {
		return fmt.Errorf("%w: holder %s identity public key: %w", ErrInvalid, participant.SignerID, err)
	}

	if pub.Fingerprint() != participant.IdentityKeyFingerprint {
		return fmt.Errorf("%w: the identity public key is not the one the vault version records for holder %s",
			ErrSignatureInvalid, participant.SignerID)
	}

	return nil
}

// CheckBackupForRound checks one received copy against its round. It
// passes when b is not nil, version passes Validate, and:
//
//   - version.HolderOf(b.Seat) is b.SignerID;
//   - pub is a well-formed identity key (ErrInvalid otherwise) with the
//     fingerprint version records for b.SignerID, checked before the
//     signature is relied on, and b verifies under it (ShareBackup.Verify);
//   - b.VaultID, b.VaultHash, b.RoundID and b.KeySetHash equal
//     version.VaultID, version.Hash(), roundID and keySetHash;
//   - cert is not nil, names b.AccountID, its vault version
//     (cert.VaultManifest) belongs to b.VaultID, and
//     cert.VaultManifest.HolderOf(b.Seat) is b.SignerID, so the copy comes
//     from the holder the account's key was certified to on that seat;
//   - when cert records an own public share for b.Seat, b.OwnPublicShare
//     equals it byte for byte. A layout-2 certificate records one in the
//     key attestation of each seat and must have one for b.Seat. A
//     layout-1 certificate records none, so this function has nothing to
//     compare the copy's own public share with.
//
// The copy's own public share is its holder's signed claim. A holder
// compares its own seat's own public share with the share it holds. For
// another seat, the caller compares b.OwnPublicShare with every copy of that
// seat it already stores, and the comparison with a layout-2 certificate's
// record is the one this function makes itself; the caller also verifies
// the ciphertext against the copy's own public share with the encryption
// scheme. Where the caller stores no copy of the seat and the certificate
// records no share for it, as with a layout-1 certificate before the first
// stored copy, there is nothing to compare with: the own public share then
// stays its holder's signed claim, and neither a verified copy nor a
// confirmed round shows that the seat can be restored to the account's key.
//
// It works on whatever vault version and key set it is given. A holder
// taking part in the round the copy belongs to passes only its own current
// accepted version of the vault and a key set it built itself with
// NewRecoveryKeySet from announcements it verified, never a version or key
// set received with the request: otherwise whoever sends the request
// chooses who can decrypt the backup. A new holder checking the copy it is
// about to restore passes instead the vault version the copy names, taken
// from its own verified lineage and never one handed over with the bundle,
// and the key set hash the copy names. It did not build that key set, so
// the check then shows only that the copy was made for that version by that
// seat's holder at the time.
//
// The certificate's vault version need not be the round's version: a round
// may be made for a later version of the vault than the one the account
// was last certified under, and the holder check above then requires the
// seat's holder to be unchanged between the two. Nothing else about the two
// versions is compared, in particular not their order in the lineage. A
// copy carries no account public key or key epoch, so neither is compared;
// they are bound through the certificate the caller chooses.
//
// It does not choose or verify cert: which certificate is current for the
// account, its verification and its place in the account's chain are the
// caller's, and the answer means something only for a certificate the
// caller verified. It reads no clock.
//
// Errors wrap ErrInvalid, ErrUnsupported for a layout this package does not
// know, and ErrSignatureInvalid for a signature that does not verify. A
// well-formed identity key that is not the holder's is also reported as
// ErrSignatureInvalid, although it may come from whoever paired the key
// with the copy rather than from the holder: callers must not assign blame
// by error class alone.
func CheckBackupForRound(b *ShareBackup, pub identity.PublicKey, version VaultManifest,
	cert *AccountCertificate, roundID uuid.UUID, keySetHash string,
) error {
	if b == nil {
		return fmt.Errorf("%w: no share backup", ErrInvalid)
	}

	err := version.Validate()
	if err != nil {
		return err
	}

	holder, ok := version.HolderOf(b.Seat)
	if !ok || holder.SignerID != b.SignerID {
		return fmt.Errorf("%w: signer %s does not hold seat %q in the vault version", ErrInvalid, b.SignerID, b.Seat)
	}

	err = checkHolderIdentityKey(holder, pub)
	if err != nil {
		return err
	}

	err = b.Verify(pub)
	if err != nil {
		return err
	}

	round := backupRound{
		version: version, vaultHash: version.Hash(), accountID: uuid.Nil, roundID: roundID, keySetHash: keySetHash,
	}

	err = round.checkNamed(b.VaultID, b.VaultHash, b.RoundID, b.KeySetHash)
	if err != nil {
		return fmt.Errorf("share backup of seat %q: %w", b.Seat, err)
	}

	return checkBackupCertificate(b, cert)
}

// checkBackupCertificate refuses a nil cert, a cert of another account or
// another vault, a cert whose vault version does not give b's seat to b's
// signer, and a cert that records another own public share for b's seat.
func checkBackupCertificate(b *ShareBackup, cert *AccountCertificate) error {
	if cert == nil {
		return fmt.Errorf("%w: no account certificate", ErrInvalid)
	}

	if cert.AccountID != b.AccountID {
		return fmt.Errorf("%w: the account certificate is for another account", ErrInvalid)
	}

	if cert.VaultManifest.VaultID != b.VaultID {
		return fmt.Errorf("%w: the account certificate is for another vault", ErrInvalid)
	}

	holder, ok := cert.VaultManifest.HolderOf(b.Seat)
	if !ok || holder.SignerID != b.SignerID {
		return fmt.Errorf("%w: the account certificate does not name signer %s on seat %q",
			ErrInvalid, b.SignerID, b.Seat)
	}

	return checkRecordedOwnShare(b, cert)
}

// checkRecordedOwnShare compares b's own public share with the one cert
// records for b's seat. A layout-1 certificate records none, so there is
// nothing to compare. A layout-2 certificate records one in the key
// attestation of each seat, looked up by seat; a missing record, or any
// record for the seat with other bytes, is refused. Nil attestations are
// skipped. Any other layout is refused with ErrUnsupported.
//
// The record's signer is not compared with the seat's holder here: the
// certificate's own verification binds each key attestation to the seat its
// signer holds, and verifying the certificate is the caller's duty.
func checkRecordedOwnShare(b *ShareBackup, cert *AccountCertificate) error {
	switch cert.Version {
	case AccountCertificateVersion1:
		return nil
	case AccountCertificateVersion2:
	default:
		return fmt.Errorf("%w: account certificate layout %d", ErrUnsupported, cert.Version)
	}

	recorded := false

	for _, attestation := range cert.KeyAttestations {
		if attestation == nil || attestation.Seat != b.Seat {
			continue
		}

		if !bytes.Equal(attestation.OwnPublicShare, b.OwnPublicShare) {
			return fmt.Errorf("%w: the copy's own public share is not the one the certificate records for seat %q",
				ErrInvalid, b.Seat)
		}

		recorded = true
	}

	if !recorded {
		return fmt.Errorf("%w: the account certificate records no own public share for seat %q", ErrInvalid, b.Seat)
	}

	return nil
}
