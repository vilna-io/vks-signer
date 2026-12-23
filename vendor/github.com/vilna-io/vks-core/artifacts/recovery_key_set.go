package artifacts

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// recoveryKeySetLayout is the layout RecoveryKeySet.Canonical encodes first.
const recoveryKeySetLayout uint64 = 1

// AttributedRecoveryKey is a recovery key together with the identity public
// key that is said to have signed it. NewRecoveryKeySet trusts neither: it
// matches the key against the participant's recorded fingerprint before the
// signature counts.
type AttributedRecoveryKey struct {
	Key               *RecoveryKey
	IdentityPublicKey identity.PublicKey
}

// RecoveryKeySetEntry is one seat's recovery key in a RecoveryKeySet.
type RecoveryKeySetEntry struct {
	// Seat is the seat the key's signer holds in the vault version.
	Seat     string
	SignerID uuid.UUID
	// Issue is the number of the recovery key, as its signer announced it.
	Issue uint64
	// PublicKey is the opaque recovery public key.
	PublicKey []byte
}

// RecoveryKeySet is the set of recovery keys of one vault version: one key
// per seat, each announced and signed by the seat's holder. A backup names
// the set by Hash, so every party agrees on exactly which keys the backup
// was encrypted to.
//
// The entries are the leaves of the backup's access structure: each leaf is
// named by its Seat and encrypted to its PublicKey.
//
// Only a set returned by NewRecoveryKeySet has been checked against a vault
// version and its keys' signatures. A value built by hand, or read from
// elsewhere, has not: its Hash is the hash of whatever it holds.
type RecoveryKeySet struct {
	VaultID   uuid.UUID
	VaultHash string
	// Entries hold one entry per seat, ascending by the bytes of Seat.
	Entries []RecoveryKeySetEntry
}

// NewRecoveryKeySet builds the set of recovery keys for version. It refuses
// the set unless version passes Validate and keys hold exactly one key per
// participant of version, where each key:
//
//   - is not nil and names the version's vault;
//   - comes with an identity public key that is well formed and has the
//     fingerprint the version records for the key's signer, checked before
//     the signature is relied on;
//   - verifies under that identity public key (RecoveryKey.Verify).
//
// No two keys may carry the same public key bytes. The order of keys does
// not matter: the entries are sorted by seat, so one version and one set of
// keys give one set and one hash, in either vault layout.
//
// A recovery key names its vault, not a version of it, so a key announced
// while an earlier version of the same vault was current is accepted, as
// long as its signer is a participant of this version and signed it with
// the identity key whose fingerprint this version records for that signer.
//
// It works on whatever vault version and keys it is given. The caller
// passes only its own current accepted version of the vault and recovery
// keys from announcements it verified, never a version or keys received
// with a backup request: otherwise whoever sends the request chooses who
// can decrypt the backups made to the set.
//
// NewRecoveryKeySet does not judge freshness. Each key only has to be well
// formed and signed; a replayed announcement whose issue is older than the
// newest one the caller has seen from that signer passes here. Refusing it
// is the caller's job: a backup made to a key its holder has since
// discarded cannot be opened for that seat.
//
// Errors wrap ErrInvalid, ErrUnsupported for a version or key layout this
// package does not know, and ErrSignatureInvalid for a key whose signature
// does not verify. A well-formed identity key that is not the one version
// records for the key's signer is also ErrSignatureInvalid; a malformed or
// missing identity key is ErrInvalid.
func NewRecoveryKeySet(version VaultManifest, keys []AttributedRecoveryKey) (*RecoveryKeySet, error) {
	err := version.Validate()
	if err != nil {
		return nil, err
	}

	entries := make([]RecoveryKeySetEntry, 0, len(version.Participants))
	seen := make(map[uuid.UUID]struct{}, len(version.Participants))

	for _, attributedKey := range keys {
		entry, entryErr := recoveryKeySetEntry(version, attributedKey, seen)
		if entryErr != nil {
			return nil, entryErr
		}

		entries = append(entries, entry)
	}

	if len(seen) != len(version.Participants) {
		return nil, fmt.Errorf("%w: %d of %d participants have a recovery key",
			ErrInvalid, len(seen), len(version.Participants))
	}

	slices.SortFunc(entries, func(a, b RecoveryKeySetEntry) int { return strings.Compare(a.Seat, b.Seat) })

	err = checkDistinctRecoveryPublicKeys(entries)
	if err != nil {
		return nil, err
	}

	return &RecoveryKeySet{VaultID: version.VaultID, VaultHash: version.Hash(), Entries: entries}, nil
}

// recoveryKeySetEntry authenticates one key against version and returns its
// entry, recording its signer in seen. It refuses a signer already in seen.
func recoveryKeySetEntry(
	version VaultManifest, attributedKey AttributedRecoveryKey, seen map[uuid.UUID]struct{},
) (RecoveryKeySetEntry, error) {
	var none RecoveryKeySetEntry

	key := attributedKey.Key
	if key == nil {
		return none, fmt.Errorf("%w: a recovery key is missing", ErrInvalid)
	}

	participant, ok := participantByID(version, key.SignerID)
	if !ok {
		return none, fmt.Errorf("%w: signer %s is not a participant of the vault version", ErrInvalid, key.SignerID)
	}

	if _, repeated := seen[key.SignerID]; repeated {
		return none, fmt.Errorf("%w: signer %s has more than one recovery key", ErrInvalid, key.SignerID)
	}

	if key.VaultID != version.VaultID {
		return none, fmt.Errorf("%w: signer %s's recovery key is for another vault", ErrInvalid, key.SignerID)
	}

	err := checkRecordedIdentityKey(participant, attributedKey.IdentityPublicKey)
	if err != nil {
		return none, err
	}

	err = key.Verify(attributedKey.IdentityPublicKey)
	if err != nil {
		return none, err
	}

	seat, ok := version.SeatOf(key.SignerID)
	if !ok {
		return none, fmt.Errorf("%w: participant %s holds no seat", ErrInvalid, key.SignerID)
	}

	seen[key.SignerID] = struct{}{}

	return RecoveryKeySetEntry{
		Seat: seat, SignerID: key.SignerID, Issue: key.Issue, PublicKey: bytes.Clone(key.PublicKey),
	}, nil
}

// checkRecordedIdentityKey refuses pub unless it is a well-formed identity
// key (ErrInvalid otherwise) whose fingerprint is the one the version
// records for participant. A well-formed key that is not the participant's
// makes whatever it verifies not the participant's signature, so that
// refusal wraps ErrSignatureInvalid.
func checkRecordedIdentityKey(participant Participant, pub identity.PublicKey) error {
	err := pub.Valid()
	if err != nil {
		return fmt.Errorf("%w: signer %s identity public key: %w", ErrInvalid, participant.SignerID, err)
	}

	if pub.Fingerprint() != participant.IdentityKeyFingerprint {
		return fmt.Errorf("%w: signer %s identity public key is not the one the vault version records",
			ErrSignatureInvalid, participant.SignerID)
	}

	return nil
}

// checkDistinctRecoveryPublicKeys refuses two entries with equal public key
// bytes.
func checkDistinctRecoveryPublicKeys(entries []RecoveryKeySetEntry) error {
	keys := make(map[string]uuid.UUID, len(entries))

	for _, entry := range entries {
		if other, taken := keys[string(entry.PublicKey)]; taken {
			return fmt.Errorf("%w: signers %s and %s announced the same recovery public key",
				ErrInvalid, other, entry.SignerID)
		}

		keys[string(entry.PublicKey)] = entry.SignerID
	}

	return nil
}

// Canonical returns the set's canonical encoding: the layout, VaultID,
// VaultHash, and the entries in their order, each Seat, SignerID, Issue and
// PublicKey. It must not be called on a nil s.
func (s *RecoveryKeySet) Canonical() []byte {
	return canonical.New().
		Uint64(recoveryKeySetLayout).
		Bytes(s.VaultID[:]).
		String(s.VaultHash).
		Repeated(len(s.Entries), func(i int, sub *canonical.Encoder) {
			entry := s.Entries[i]
			sub.Nested(canonical.New().
				String(entry.Seat).
				Bytes(entry.SignerID[:]).
				Uint64(entry.Issue).
				Bytes(entry.PublicKey).
				Finish())
		}).
		Finish()
}

// Hash is the set's hash: domain-separated SHA-256 over Canonical,
// formatted as sha256:<lowercase hex>. It must not be called on a nil s.
func (s *RecoveryKeySet) Hash() string {
	return canonical.HashString(canonical.DomainRecoveryKeySet, s.Canonical())
}
