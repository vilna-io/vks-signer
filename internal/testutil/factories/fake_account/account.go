package fake_account

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// manifestTTL is the window every factory manifest carries: valid now, judged
// against wall-clock time by every consumer.
const manifestTTL = 24 * time.Hour

// Account builds one provisioning EVM account: a fresh account id, a valid
// AccountManifest, and every projection beside it adopted through the domain's
// own constructor (account.New), so the hash, the family, the suite and the
// epoch are what the domain stores, never a second opinion. The vault
// reference is a fresh, standalone id — this factory has no database and
// cannot promise the vault exists.
func Account() *account.Account {
	manifest := Manifest()

	vaultID := uuid.Must(uuid.NewV7())

	now := time.Now()

	adopted, adoptErr := account.New(ids.VaultIDFromUUID(vaultID), *manifest, now)
	if adoptErr != nil {
		// account.New refuses only a manifest whose family the vocabulary
		// does not declare -- unreachable for a manifest that passed
		// Validate, and a factory bug if it ever happens.
		panic(adoptErr)
	}

	return adopted
}

// Manifest builds one valid AccountManifest: a fresh account id, an EVM
// address format under the cb-mpc ECDSA-MPA suite the product runs, key epoch
// zero, and a window that starts now. The vault hash is a well-formed
// sha256-derived value naming a vault that is not stored anywhere -- the
// artifact's validation checks its shape, and nothing here can promise a real
// vault row answers it.
func Manifest() *artifacts.AccountManifest {
	accountID := uuid.Must(uuid.NewV7())

	createdAt := time.Now()

	manifest := &artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     accountID,
		VaultHash:     shapeHash(accountID),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
			Scheme:         protocol.SchemeECDSAMPC,
			Curve:          protocol.CurveSecp256k1,
			Backend:        "cb-mpc-go",
			BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		},
		KeyEpoch:        0,
		CreatedAtUnixMs: createdAt.UnixMilli(),
		ExpiresAtUnixMs: createdAt.Add(manifestTTL).UnixMilli(),
	}

	validateErr := manifest.Validate()
	if validateErr != nil {
		panic(validateErr)
	}

	return manifest
}

// shapeHash derives the well-formed vault-hash stand-in from the account's
// own id, so two accounts never share one.
func shapeHash(id uuid.UUID) string {
	digest := sha256.Sum256(id[:])

	return "sha256:" + hex.EncodeToString(digest[:])
}
