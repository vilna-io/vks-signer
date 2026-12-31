package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/protocol"
)

// AccountManifestVersion is the only AccountManifest.Version this package
// accepts.
const AccountManifestVersion uint64 = 1

// AccountManifest starts a session of one account in an accepted vault: the
// key generation at key epoch 0, or a change of access at a later key epoch.
// It requires no further vault acceptance and is identified by its hash; at
// most one manifest becomes final per account and key epoch. AddressFormat
// fixes the family and the network set; Suite is the suite that format
// requires. The manifest names no library build.
type AccountManifest struct {
	Version         uint64
	AccountID       uuid.UUID
	VaultHash       string
	AddressFormat   protocol.AddressFormat
	Suite           protocol.Suite
	KeyEpoch        uint64
	CreatedAtUnixMs int64
	ExpiresAtUnixMs int64
}

// Canonical returns the manifest's exact domain-independent encoding. Field
// order below is the wire format, and matches the field declaration order
// above.
func (m AccountManifest) Canonical() []byte {
	return canonical.New().
		Uint64(m.Version).
		Bytes(m.AccountID[:]).
		String(m.VaultHash).
		String(string(m.AddressFormat)).
		String(string(m.Suite)).
		Uint64(m.KeyEpoch).
		Int64(m.CreatedAtUnixMs).
		Int64(m.ExpiresAtUnixMs).
		Finish()
}

// Hash is the sole AccountManifestHash: domain-separated SHA-256 over
// Canonical, formatted as sha256:<lowercase hex>.
func (m AccountManifest) Hash() string {
	return canonical.HashString(canonical.DomainAccountManifest, m.Canonical())
}

// Family reports the chain family the address format belongs to. The second
// return is false for a format this vocabulary does not declare.
func (m AccountManifest) Family() (protocol.Family, bool) {
	return protocol.FamilyOf(m.AddressFormat)
}

// Validate checks the manifest version, the vault it points at, and the exact
// agreement between the address format and the suite.
//
// The suite is checked against the format rather than merely read, because
// the format is the authority: it decides the family, and with it which
// scheme the account's signatures are made under. A manifest that named a
// suite the format does not use would produce a key nothing could derive
// that format's address from. The scheme and the curve are not stored:
// protocol.SchemeOf and protocol.CurveOf answer them from the suite.
func (m AccountManifest) Validate() error {
	if m.Version != AccountManifestVersion {
		return fmt.Errorf(
			"%w: account manifest version %d, want %d", ErrUnsupported, m.Version, AccountManifestVersion)
	}

	if m.AccountID == uuid.Nil {
		return fmt.Errorf("%w: account_id is nil", ErrInvalid)
	}

	if !validCanonicalHash(m.VaultHash) {
		return fmt.Errorf("%w: vault_hash is malformed", ErrInvalid)
	}

	err := validateManifestAddressFormat(m.AddressFormat, m.Suite)
	if err != nil {
		return err
	}

	if m.ExpiresAtUnixMs <= m.CreatedAtUnixMs {
		return fmt.Errorf(
			"%w: expires_at_unix_ms %d does not come after created_at_unix_ms %d", ErrInvalid,
			m.ExpiresAtUnixMs, m.CreatedAtUnixMs)
	}

	return nil
}

// validateManifestAddressFormat checks that the format is one this
// vocabulary declares, that a single key can derive it at all, and that the
// suite the manifest states is the one the format requires.
func validateManifestAddressFormat(format protocol.AddressFormat, suite protocol.Suite) error {
	_, ok := protocol.FamilyOf(format)
	if !ok {
		return fmt.Errorf(
			"%w: address format %q belongs to no chain family this module knows", ErrUnsupported, format)
	}

	want, ok := protocol.SuiteOf(format)
	if !ok {
		return fmt.Errorf(
			"%w: address format %q is not derivable from a single key", ErrUnsupported, format)
	}

	if want != suite {
		return fmt.Errorf(
			"%w: address format %q requires suite %q, manifest declares %q", ErrUnsupported,
			format, want, suite)
	}

	return nil
}

// DecodeAccountManifest reverses AccountManifest.Canonical and explicitly
// rejects every unsupported version.
//
// It validates nothing beyond the shape of the encoding: a decoded manifest
// is untrusted input that has been parsed, not one anyone has accepted.
// Validate is the caller's next call.
func DecodeAccountManifest(canonicalBytes []byte) (*AccountManifest, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding an account manifest: %w", ErrInvalid, err)
	}

	manifest, err := decodeAccountManifestHeader(dec)
	if err != nil {
		return nil, err
	}

	err = decodeAccountManifestBody(dec, &manifest)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf(
			"%w: finishing the account manifest decode: %w", ErrInvalid, err)
	}

	return &manifest, nil
}

func decodeAccountManifestHeader(dec *canonical.Decoder) (AccountManifest, error) {
	var manifest AccountManifest

	version, err := dec.Uint64()
	if err != nil {
		return manifest, fmt.Errorf("%w: reading the account manifest version: %w", ErrInvalid, err)
	}
	if version != AccountManifestVersion {
		return manifest, fmt.Errorf(
			"%w: account manifest version %d, want %d", ErrUnsupported, version, AccountManifestVersion)
	}
	manifest.Version = AccountManifestVersion

	manifest.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return manifest, err
	}

	manifest.VaultHash, err = dec.String()
	if err != nil {
		return manifest, fmt.Errorf("%w: reading vault_hash: %w", ErrInvalid, err)
	}

	return manifest, nil
}

func decodeAccountManifestBody(dec *canonical.Decoder, manifest *AccountManifest) error {
	format, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading address_format: %w", ErrInvalid, err)
	}
	manifest.AddressFormat = protocol.AddressFormat(format)

	suite, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading suite: %w", ErrInvalid, err)
	}
	manifest.Suite = protocol.Suite(suite)

	manifest.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading key_epoch: %w", ErrInvalid, err)
	}
	manifest.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading created_at_unix_ms: %w", ErrInvalid, err)
	}
	manifest.ExpiresAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading expires_at_unix_ms: %w", ErrInvalid, err)
	}

	return nil
}
