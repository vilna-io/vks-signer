package secret

import (
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// MaterialFormatVersion identifies the blob framing this build seals.
// It belongs to the producer implementation, not caller-supplied metadata.
const MaterialFormatVersion uint64 = 1

// RecoveryKeyFormatVersion identifies the framing of a sealed recovery
// private key this build produces. Like MaterialFormatVersion it belongs to
// the producer, not to the caller.
const RecoveryKeyFormatVersion uint64 = 1

// Binding is the associated data a sealed object is authenticated under. Each
// implementation renders its own field set; the field count the canonical
// encoding opens with keeps the encodings of different field sets disjoint.
type Binding interface {
	Canonical() []byte
}

// AAD binds sealed bytes to their secret kind and identity fields through
// canonical encoding, avoiding ambiguous concatenation. Account material is
// bound to one account/key epoch rather than a separate configuration axis.
type AAD struct {
	Kind                  Kind
	SignerID              ids.SignerID
	AccountID             ids.AccountID
	KeyEpoch              uint64
	ProtocolSuite         protocol.Suite
	BackendVersion        string
	MaterialFormatVersion uint64
}

// Canonical renders the AAD as the one byte string this field set may
// produce. The field order here is the encoding: changing it changes every
// AAD, and every object sealed under the old order becomes unopenable.
func (a AAD) Canonical() []byte {
	return canonical.New().
		String(string(a.Kind)).
		Bytes(a.SignerID[:]).
		Bytes(a.AccountID[:]).
		Uint64(a.KeyEpoch).
		String(string(a.ProtocolSuite)).
		String(a.BackendVersion).
		Uint64(a.MaterialFormatVersion).
		Finish()
}

// KeyAAD builds the AAD for a signer's own long-lived key: no account exists
// for it, and the zero values of the account fields are part of the binding
// rather than placeholders.
func KeyAAD(k Kind, signerID ids.SignerID) AAD {
	return AAD{
		Kind:                  k,
		SignerID:              signerID,
		AccountID:             ids.AccountID{},
		KeyEpoch:              0,
		ProtocolSuite:         "",
		BackendVersion:        "",
		MaterialFormatVersion: 0,
	}
}

// MaterialAAD builds the AAD for one key-material object.
func MaterialAAD(signerID ids.SignerID, accountID ids.AccountID, keyEpoch uint64,
	suite protocol.Suite, backendVersion string,
) AAD {
	return AAD{
		Kind:                  KindMaterial,
		SignerID:              signerID,
		AccountID:             accountID,
		KeyEpoch:              keyEpoch,
		ProtocolSuite:         suite,
		BackendVersion:        backendVersion,
		MaterialFormatVersion: MaterialFormatVersion,
	}
}

// RecoveryKeyAAD binds a sealed recovery private key to the signer that
// issued it, the vault it was issued for and its issue number in that vault.
// Its kind is always KindRecoveryKey and its format version always
// RecoveryKeyFormatVersion, so a caller names only the three identity fields.
type RecoveryKeyAAD struct {
	SignerID ids.SignerID
	VaultID  ids.VaultID
	Issue    uint64
}

// Canonical renders the five fields in their fixed order: kind, signer id,
// vault id, issue and format version. Five fields against AAD's seven make
// the two encodings disjoint whatever the field values.
func (a RecoveryKeyAAD) Canonical() []byte {
	return canonical.New().
		String(string(KindRecoveryKey)).
		Bytes(a.SignerID[:]).
		Bytes(a.VaultID[:]).
		Uint64(a.Issue).
		Uint64(RecoveryKeyFormatVersion).
		Finish()
}
