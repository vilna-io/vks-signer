package signer

import (
	"context"
	"errors"
	"slices"

	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// ErrIdentityNotInitialized reports that API started before signer completed
// the one-time root-key and identity initialization.
var ErrIdentityNotInitialized = errors.New("signer identity is not initialized")

// IdentityReader is the load-only encrypted identity storage capability used
// by the API process. Absence is represented by (nil, nil).
type IdentityReader interface {
	Get(ctx context.Context) (*Bundle, error)
}

// IdentityStore adds the signer's one-time singleton insert. Insert returns
// false when another signer process installed the identity first.
type IdentityStore interface {
	IdentityReader
	Insert(ctx context.Context, bundle *Bundle) (bool, error)
}

// Bundle is the signer's own identity as stored: public halves in the clear,
// private halves sealed.
//
// It lives in domain/ rather than in the postgres package for a reason the
// architecture lint enforces: identity custody declares the repository
// interface that carries this type, and domain code may not import infrastructure/.
// A Bundle defined beside the SQL would make the interface unexpressible
// without breaking the layer direction.
//
// The two Sealed fields depend only on domain/secret's stable storage value,
// not on the KeyProtector adapter that creates and opens it. Nothing here is a
// plaintext secret — a Sealed carries ciphertext and redacts itself under
// every fmt verb.
type Bundle struct {
	SignerID            ids.SignerID
	PartyName           string
	IdentityPublicKey   identity.PublicKey
	EncryptionPublicKey envelope.EncryptionPublicKey
	SealedIdentityKey   secret.Sealed
	SealedEncryptionKey secret.Sealed
	CreatedAtUnixMs     int64
}

// Clone returns a deep copy of the encrypted identity storage value.
func (b *Bundle) Clone() *Bundle {
	if b == nil {
		return nil
	}

	result := *b
	result.IdentityPublicKey = slices.Clone(b.IdentityPublicKey)
	result.EncryptionPublicKey = slices.Clone(b.EncryptionPublicKey)
	result.SealedIdentityKey = cloneSealed(b.SealedIdentityKey)
	result.SealedEncryptionKey = cloneSealed(b.SealedEncryptionKey)

	return &result
}

func cloneSealed(value secret.Sealed) secret.Sealed {
	value.WrappedDEK = slices.Clone(value.WrappedDEK)
	value.DEKNonce = slices.Clone(value.DEKNonce)
	value.Nonce = slices.Clone(value.Nonce)
	value.Ciphertext = slices.Clone(value.Ciphertext)

	return value
}
