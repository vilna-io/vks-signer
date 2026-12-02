package account

import (
	"bytes"
	"time"

	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// MaterialState is one epoch's sealed key material lifecycle. The values are
// lowercase and match key_material_state_check in the baseline migration.
// Material never flows between states on its own: pending marks what DKG
// produced and sealed, active what a certificate activated, retired what a
// later epoch superseded, quarantined what could not be trusted (R-10g -- the
// quarantine is a state of its own, not a failure code). abandoned marks a
// sealed share whose account was retired before any certificate activated it.
// It is not quarantined -- nothing about it is untrusted -- and it is not
// deleted, because the no-recovery policy deletes nothing; it is simply a
// share no epoch will ever activate, and saying so is what keeps a retired
// account's material from looking like a share still waiting for its
// certificate.
//
// ENUM(pending, active, retired, quarantined, abandoned)
//
//go:generate go tool go-enum --values --template ../../../configs/go-enum-header.tmpl
type MaterialState string

// Material is one account epoch's sealed key material: the sealed bytes and
// the public key they answer to, on the (account, key epoch) axis. The public
// key's encoding is the suite's business -- the column stores exactly what
// the suite's artifacts carry, which is why there is no SEC1 in the field
// name any more.
type Material struct {
	AccountID      ids.AccountID
	KeyEpoch       int64
	State          MaterialState
	SealedBytes    []byte
	SealedHash     string
	PublicKey      []byte
	Suite          protocol.Suite
	BackendVersion string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Clone returns a deep copy, safe to hand to a path that mutates the state or
// the bytes without exposing the caller's copy to the change.
func (m *Material) Clone() *Material {
	if m == nil {
		return nil
	}
	result := *m
	result.SealedBytes = bytes.Clone(m.SealedBytes)
	result.PublicKey = bytes.Clone(m.PublicKey)

	return &result
}

// SameImmutableInput reports whether two material rows are two readings of
// one epoch's material rather than a conflicting reuse of the axis: same
// account, same epoch, same suite, same backend, same sealed hash, and
// byte-identical sealed and public material.
func (m *Material) SameImmutableInput(other *Material) bool {
	if m == nil || other == nil {
		return false
	}

	return m.BackendVersion == other.BackendVersion && m.SealedHash == other.SealedHash &&
		m.Suite == other.Suite && m.AccountID == other.AccountID && m.KeyEpoch == other.KeyEpoch &&
		bytes.Equal(m.SealedBytes, other.SealedBytes) && bytes.Equal(m.PublicKey, other.PublicKey)
}
