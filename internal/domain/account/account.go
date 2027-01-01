package account

import (
	"bytes"
	"strings"
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// State is an account's lifecycle. The values are lowercase, like every enum
// in the new canon, and they match accounts_state_check in the baseline
// migration. An account is born provisioning, becomes active when a
// certificate activates its first key epoch or the account switches to a
// later certificate, and failed is terminal with a reason for every command
// but that switch.
//
// ENUM(provisioning, active, failed)
//
//go:generate go tool go-enum --values
type State string

// hashPrefix is what artifacts.Hash() values carry in front of the digest.
// The accounts table stores the bare digest half (its CHECK pins exactly 64
// lowercase hex characters), so this is the only place the seam is named.
const hashPrefix = "sha256:"

// sha256HexLength is the length of a hexadecimal SHA-256 digest.
const sha256HexLength = 64

// ManifestHash is the account manifest hash as this signer stores it: the
// bare 64-hex digest of artifacts.AccountManifest.Hash(), which itself
// returns "sha256:<digest>". The two forms are one value in two spellings;
// this function and PrefixedHash below are the whole seam.
func ManifestHash(manifest artifacts.AccountManifest) string {
	return strings.TrimPrefix(manifest.Hash(), hashPrefix)
}

// wellFormedHash reports whether a stored digest has the shape the digest
// columns enforce: the sha256 prefix and the digest length.
func wellFormedHash(digest string) bool {
	return len(digest) == len(hashPrefix)+sha256HexLength && strings.HasPrefix(digest, hashPrefix)
}

// PrefixedHash is ManifestHash's inverse: the artifact-spelled form of a
// stored digest, for comparison against values vks-core artifacts carry.
func PrefixedHash(storedDigest string) string {
	if strings.HasPrefix(storedDigest, hashPrefix) {
		return storedDigest
	}

	return hashPrefix + storedDigest
}

// Account is one key in one address format inside one accepted vault, and
// this signer's projection of its lifecycle. The active projection (public
// key, address, active certificate) is denormalized onto this row exactly
// the way the predecessor entity denormalized it: the manager and worker
// read paths stay on one stable row, and foreign keys in the baseline bind
// every pointer to its source.
type Account struct {
	AccountID             ids.AccountID
	VaultID               ids.VaultID
	AddressFormat         protocol.AddressFormat
	Family                protocol.Family
	Suite                 protocol.Suite
	KeyEpoch              int64
	State                 State
	Manifest              artifacts.AccountManifest
	AccountManifestHash   string
	PublicKey             []byte
	Address               null.Null[string]
	ActiveCertificateHash null.Null[string]
	FailureCode           null.Null[string]
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// NewAccount adopts an account manifest as a fresh account: state provisioning,
// no projection. Suite and family are read off the manifest -- the
// manifest's own Validate keeps the two in agreement with the address
// format, so the row cannot disagree with the artifact it stores. The vault
// id is the row-level name of the vault whose hash the manifest carries:
// the caller resolved that hash to an accepted vault before admitting, and
// hands the id in because the manifest itself deliberately carries only the
// hash.
func NewAccount(vaultID ids.VaultID, manifest artifacts.AccountManifest, now time.Time) (*Account, error) {
	family, ok := manifest.Family()
	if !ok {
		// Unreachable for a manifest that passed Validate; NewAccount refuses
		// rather than stores a family the vocabulary does not declare.
		return nil, ErrManifestFamilyUnknown
	}

	return &Account{
		AccountID:             ids.AccountID(manifest.AccountID),
		VaultID:               vaultID,
		AddressFormat:         manifest.AddressFormat,
		Family:                family,
		Suite:                 manifest.Suite,
		KeyEpoch:              int64(manifest.KeyEpoch),
		State:                 StateProvisioning,
		Manifest:              manifest,
		AccountManifestHash:   ManifestHash(manifest),
		PublicKey:             nil,
		Address:               null.Null[string]{},
		ActiveCertificateHash: null.Null[string]{},
		FailureCode:           null.Null[string]{},
		CreatedAt:             now,
		UpdatedAt:             now,
	}, nil
}

// NewMoving adopts a change manifest as the row of an account the node
// becomes a holder of: provisioning at the manifest's key epoch, in the
// vault of the base certificate the change starts from, with the base's
// public key and address, which a change keeps. It is not active until the
// node switches to the change's final certificate, so it holds no active
// certificate. The vault binding, suite and family are the base's, which the
// manifest keeps; the caller judged that before.
func NewMoving(
	manifest artifacts.AccountManifest,
	base *artifacts.AccountCertificate,
	now time.Time,
) (*Account, error) {
	if base == nil {
		return nil, ErrNoBaseCertificate
	}

	moving, err := NewAccount(ids.VaultID(base.VaultManifest.VaultID), manifest, now)
	if err != nil {
		return nil, err
	}

	moving.PublicKey = bytes.Clone(base.PublicKey)
	moving.Address = null.From(base.Address)

	return moving, nil
}

// Terminated reports whether the account has finished for good. Active is a
// usable state, not a terminal one; failed is the only state no ceremony may
// move out of.
func (a Account) Terminated() bool { return a.State == StateFailed }

// Clone returns a deep copy, safe to hand to a path that mutates the
// projection without exposing the caller's copy to the change. The manifest
// is value-shaped throughout, so the struct copy is already deep for it.
func (a *Account) Clone() *Account {
	if a == nil {
		return nil
	}
	result := *a
	result.PublicKey = bytes.Clone(a.PublicKey)

	return &result
}

// SameImmutableInput reports whether two account rows describe the same
// admission rather than a conflicting reuse of one identity: same id, same
// manifest hash and same canonical manifest bytes.
func (a *Account) SameImmutableInput(other *Account) bool {
	if a == nil || other == nil {
		return false
	}

	return a.AccountID == other.AccountID &&
		a.AccountManifestHash == other.AccountManifestHash &&
		bytes.Equal(a.Manifest.Canonical(), other.Manifest.Canonical())
}
