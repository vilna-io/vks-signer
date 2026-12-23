package artifacts

import (
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/identity"
)

// RestoreContext is the restore a new seat holder is running: the values
// every part it receives must name.
type RestoreContext struct {
	VaultID uuid.UUID
	// VaultHash is the hash of the new holder's current final vault version.
	VaultHash           string
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	// Seat is the seat being restored, the new holder's own.
	Seat       string
	AttemptID  uuid.UUID
	BackupHash string
	// RecipientSignerID is the new holder.
	RecipientSignerID uuid.UUID
}

// RestoreLeafPart is one checked part together with its issuer's seat in
// the version: the leaf of the backup's access structure the part belongs
// to.
type RestoreLeafPart struct {
	Seat string
	Part *ShareRestorePart
}

// CheckParts checks a bundle of restore parts against c and version, the
// new holder's current final vault version. It passes when version passes
// Validate, version.VaultID is c.VaultID, version.Hash() is c.VaultHash,
// the holder of c.Seat in version is c.RecipientSignerID, parts is not
// empty, and every part:
//
//   - is not nil;
//   - comes from an issuer that holds a seat of version other than c.Seat;
//   - has a key in issuerKeys under its issuer id that is well formed
//     (ErrInvalid otherwise) and has the identity fingerprint version
//     records for the issuer, checked before the signature is relied on;
//   - verifies under that key (ShareRestorePart.Verify);
//   - is not a refusal;
//   - names c's vault, account, account manifest hash, key epoch, seat,
//     attempt, backup hash and recipient;
//   - comes from an issuer no other part comes from.
//
// It returns the parts with their issuers' seats, ascending by the bytes of
// the seat, in a slice the caller owns; the parts themselves are not
// copied.
//
// It does not open the parts (ShareRestorePart.Open does, with the same
// keys), does not decide whether the parts are enough to decrypt the backup
// (the backup's access structure does), and does not establish that the
// backup or the account manifest are the right ones for the restore: the
// caller chooses c from the restore request it verified. It reads no clock
// and does not check the expiry or message identifiers of the envelopes: a
// part delivered twice within one attempt is the same part. The caller must
// confirm that the account manifest the parts name belongs to the vault
// version c.VaultHash names.
//
// Errors wrap ErrInvalid, ErrUnsupported for a layout this package does not
// know, and ErrSignatureInvalid for a signature that does not verify. An
// issuer with no key in issuerKeys, and a well-formed key that is not the
// one version records for the issuer, are also reported as
// ErrSignatureInvalid, although the key may come from whoever paired it
// with the part rather than from the issuer: callers must not assign blame
// by error class alone.
func (c RestoreContext) CheckParts(version VaultManifest, parts []*ShareRestorePart,
	issuerKeys map[uuid.UUID]identity.PublicKey,
) ([]RestoreLeafPart, error) {
	err := c.checkVersion(version)
	if err != nil {
		return nil, err
	}

	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: no restore parts", ErrInvalid)
	}

	seen := make(map[uuid.UUID]struct{}, len(parts))
	leaves := make([]RestoreLeafPart, 0, len(parts))

	for i, part := range parts {
		leaf, partErr := c.checkPart(version, part, issuerKeys, seen)
		if partErr != nil {
			return nil, fmt.Errorf("restore part %d: %w", i, partErr)
		}

		leaves = append(leaves, leaf)
	}

	slices.SortFunc(leaves, func(a, b RestoreLeafPart) int { return strings.Compare(a.Seat, b.Seat) })

	return leaves, nil
}

// checkVersion refuses a version that fails Validate, is of another vault,
// has another hash than c names, or does not give c.Seat to c's recipient.
func (c RestoreContext) checkVersion(version VaultManifest) error {
	err := version.Validate()
	if err != nil {
		return err
	}

	if version.VaultID != c.VaultID {
		return fmt.Errorf("%w: the vault version belongs to another vault than the restore", ErrInvalid)
	}

	if version.Hash() != c.VaultHash {
		return fmt.Errorf("%w: the vault version is not the one the restore names", ErrInvalid)
	}

	holder, ok := version.HolderOf(c.Seat)
	if !ok || holder.SignerID != c.RecipientSignerID {
		return fmt.Errorf("%w: seat %q is not the recipient's seat in the vault version", ErrInvalid, c.Seat)
	}

	return nil
}

// checkPart authenticates one part against version, checks that it names
// c, and records its issuer in seen. It refuses an issuer already in seen.
func (c RestoreContext) checkPart(version VaultManifest, part *ShareRestorePart,
	issuerKeys map[uuid.UUID]identity.PublicKey, seen map[uuid.UUID]struct{},
) (RestoreLeafPart, error) {
	var none RestoreLeafPart

	seat, err := c.authenticatePart(version, part, issuerKeys, seen)
	if err != nil {
		return none, err
	}

	if part.Refusal != "" {
		return none, fmt.Errorf("%w: issuer %s refused: %s", ErrInvalid, part.IssuerSignerID, part.Refusal)
	}

	err = c.checkNamed(part)
	if err != nil {
		return none, fmt.Errorf("issuer %s's part: %w", part.IssuerSignerID, err)
	}

	seen[part.IssuerSignerID] = struct{}{}

	return RestoreLeafPart{Seat: seat, Part: part}, nil
}

// authenticatePart refuses a nil part, an issuer that holds no seat of
// version, holds c.Seat or is already in seen, and a part that does not
// verify under the issuer's key whose fingerprint version records. It
// returns the issuer's seat.
func (c RestoreContext) authenticatePart(version VaultManifest, part *ShareRestorePart,
	issuerKeys map[uuid.UUID]identity.PublicKey, seen map[uuid.UUID]struct{},
) (string, error) {
	if part == nil {
		return "", fmt.Errorf("%w: a restore part is missing", ErrInvalid)
	}

	issuer, ok := participantByID(version, part.IssuerSignerID)
	if !ok {
		return "", fmt.Errorf("%w: issuer %s holds no seat of the vault version", ErrInvalid, part.IssuerSignerID)
	}

	seat, ok := version.SeatOf(issuer.SignerID)
	if !ok || seat == c.Seat {
		return "", fmt.Errorf("%w: issuer %s holds the seat being restored", ErrInvalid, issuer.SignerID)
	}

	if _, repeated := seen[issuer.SignerID]; repeated {
		return "", fmt.Errorf("%w: issuer %s sent more than one part", ErrInvalid, issuer.SignerID)
	}

	pub, ok := issuerKeys[issuer.SignerID]
	if !ok {
		return "", fmt.Errorf("%w: no identity public key for issuer %s", ErrSignatureInvalid, issuer.SignerID)
	}

	err := checkHolderIdentityKey(issuer, pub)
	if err != nil {
		return "", err
	}

	err = part.Verify(pub)
	if err != nil {
		return "", err
	}

	return seat, nil
}

// checkNamed refuses a part that names another vault, account, account
// manifest, key epoch, seat, attempt, backup or recipient than c.
func (c RestoreContext) checkNamed(part *ShareRestorePart) error {
	switch {
	case part.VaultID != c.VaultID:
		return fmt.Errorf("%w: it names another vault", ErrInvalid)
	case part.AccountID != c.AccountID:
		return fmt.Errorf("%w: it names another account", ErrInvalid)
	case part.AccountManifestHash != c.AccountManifestHash:
		return fmt.Errorf("%w: it names another account manifest", ErrInvalid)
	case part.KeyEpoch != c.KeyEpoch:
		return fmt.Errorf("%w: it names another key epoch", ErrInvalid)
	case part.Seat != c.Seat:
		return fmt.Errorf("%w: it names another seat", ErrInvalid)
	case part.AttemptID != c.AttemptID:
		return fmt.Errorf("%w: it names another attempt", ErrInvalid)
	case part.BackupHash != c.BackupHash:
		return fmt.Errorf("%w: it names another backup", ErrInvalid)
	case part.RecipientSignerID != c.RecipientSignerID:
		return fmt.Errorf("%w: it is sealed to another recipient", ErrInvalid)
	}

	return nil
}
