package fakevault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// demoRosterSize is the roster every factory manifest carries: the demo access
// structure's own shape — one required signer and a threshold of one over two
// more, which is also the smallest roster the len(required)+K >= 2 rule the
// hub and signer both enforce will admit.
const demoRosterSize = 3

// manifestTTL is the window every factory manifest carries. The artifact's
// validation compares its own ends, and every consumer judges expiry against
// wall-clock time, so a window that starts now is valid now.
const manifestTTL = 24 * time.Hour

// Manifest builds one valid VaultManifest, a created first version: freshly
// minted vault and signer ids, ascending participant ids (Canonical's own
// roster order), each participant on the seat its id names, fingerprints
// derived from those ids so a roster of fresh ids is automatically a roster of
// distinct well-formed fingerprints, and a window that starts now.
func Manifest() *artifacts.VaultManifest {
	vaultID := uuid.Must(uuid.NewV7())

	participants := make([]artifacts.Participant, demoRosterSize)
	for i := range participants {
		participants[i] = participant()
	}

	slices.SortFunc(participants, func(a, b artifacts.Participant) int {
		// The same comparison Validate enforces and Canonical encodes by.
		return bytes.Compare(a.SignerID[:], b.SignerID[:])
	})

	createdAt := time.Now()

	manifest := &artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           vaultID,
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            artifacts.ChangeCreated,
		Participants:      participants,
		AccessRule: accessrule.Rule{
			Required:  []accessrule.SignerID{participants[0].SignerID},
			Optional:  []accessrule.SignerID{participants[1].SignerID, participants[2].SignerID},
			Threshold: 1,
		},
		CreatedAtUnixMs: createdAt.UnixMilli(),
		ExpiresAtUnixMs: createdAt.Add(manifestTTL).UnixMilli(),
	}

	validateErr := manifest.Validate()
	if validateErr != nil {
		panic(validateErr)
	}

	return manifest
}

// Vault builds one invited vault row over a fresh manifest: the domain's own
// constructor does the adopting, so the state, the hash and the timestamps
// are what vault.NewVault stores, never a second opinion. The row's expiry is the
// window the manifest itself committed, not a second clock's opinion of it,
// so the row and its manifest can never disagree.
func Vault() *vault.Vault {
	manifest := Manifest()
	receivedAt := time.Now()

	return New(ids.VaultID(manifest.VaultID), *manifest, receivedAt, time.UnixMilli(manifest.ExpiresAtUnixMs))
}

// New adopts a manifest through the domain constructor. A window that does not
// close after receivedAt is the test's own mistake, so it panics like the rest
// of this factory.
func New(id ids.VaultID, manifest artifacts.VaultManifest, receivedAt, expiresAt time.Time) *vault.Vault {
	built, err := vault.NewVault(vault.Params{VaultID: id, Manifest: manifest, ExpiresAt: expiresAt}, receivedAt)
	if err != nil {
		panic(err)
	}

	return built
}

// participant mints one roster entry: a fresh signer id on the seat it
// names, with the two well-formed "sha256:<64 hex>" fingerprints manifest
// validation demands, derived from the id so a roster of fresh ids never
// collides.
func participant() artifacts.Participant {
	signerID := ids.NewSignerID()

	return artifacts.Participant{
		SignerID:                 signerID.UUID(),
		Seat:                     artifacts.NewSeat(signerID.UUID()),
		IdentityKeyFingerprint:   fingerprint(signerID.UUID(), "identity"),
		EncryptionKeyFingerprint: fingerprint(signerID.UUID(), "encryption"),
	}
}

// fingerprint answers a well-formed sha256 fingerprint over id, namespaced by
// role so the two keys of one participant never collide.
func fingerprint(id uuid.UUID, role string) identity.Fingerprint {
	digest := sha256.Sum256(append(id[:], role...))

	return identity.Fingerprint("sha256:" + hex.EncodeToString(digest[:]))
}
