package account

import (
	"bytes"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// MaterialState is the lifecycle of one key share the node holds. The values
// are lowercase and match key_material_state_check in the baseline migration.
// pending marks a share a run produced and sealed that the node has not
// accepted yet, accepted a share above the active one the node signed an
// acceptance of, active the share the node signs with and quarantined a
// share that cannot be trusted (the quarantine is a state of its own, not a
// failure code). A share the node lets go of is erased: its row is
// deleted.
//
// ENUM(pending, accepted, active, quarantined)
//
//go:generate go tool go-enum --values
type MaterialState string

// Material is one key share the node holds of an account at a key epoch:
// the sealed bytes, the public key they answer to, the run that produced them
// and the public part of the share itself. The encodings of the public key
// and of the own public share are the suite's business: the columns store
// exactly what the suite's artifacts carry.
type Material struct {
	AccountID      ids.AccountID
	KeyEpoch       int64
	State          MaterialState
	AttemptID      ids.AttemptID
	SealedBytes    []byte
	SealedHash     string
	PublicKey      []byte
	OwnPublicShare []byte
	Suite          protocol.Suite
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// MaterialParams is what a share is stored from: the epoch it belongs to, the
// run that produced it, the public key it answers, the public part of the
// share and the sealed envelope that holds the private part.
type MaterialParams struct {
	AccountID      ids.AccountID
	KeyEpoch       int64
	AttemptID      ids.AttemptID
	PublicKey      []byte
	OwnPublicShare []byte
	Suite          protocol.Suite
	SealedBytes    []byte
	SealedHash     string
}

// NewMaterial stores a freshly sealed share as pending, never active: a share
// becomes usable only when the account certificate activates it, and one
// marked active here would be a share the quarantine sweeps must then refuse
// to touch. The input is held to what the key_material table already
// enforces.
func NewMaterial(params MaterialParams, now time.Time) (*Material, error) {
	switch {
	case params.KeyEpoch < 0:
		return nil, werr.Wrapf(ErrInvalidMaterial, "key epoch %d is negative", params.KeyEpoch)
	case len(params.PublicKey) == 0:
		return nil, werr.Wrapf(ErrInvalidMaterial, "the public key is empty")
	case len(params.OwnPublicShare) == 0:
		return nil, werr.Wrapf(ErrInvalidMaterial, "the own public share is empty")
	case params.Suite == "":
		return nil, werr.Wrapf(ErrInvalidMaterial, "the suite is empty")
	case len(params.SealedBytes) == 0:
		return nil, werr.Wrapf(ErrInvalidMaterial, "the sealed share carries no bytes")
	case !wellFormedHash(params.SealedHash):
		return nil, werr.Wrapf(ErrInvalidMaterial, "the sealed digest is not a prefixed sha256 digest")
	}

	return &Material{
		AccountID:      params.AccountID,
		KeyEpoch:       params.KeyEpoch,
		State:          MaterialStatePending,
		AttemptID:      params.AttemptID,
		SealedBytes:    params.SealedBytes,
		SealedHash:     params.SealedHash,
		PublicKey:      params.PublicKey,
		OwnPublicShare: params.OwnPublicShare,
		Suite:          params.Suite,
		CreatedAt:      now,
		UpdatedAt:      now,
	}, nil
}

// Persisted stamps the instant the share is written. The sealing path builds
// the row before the transaction that stores it, so the storing service's own
// instant is the one the row carries.
func (m *Material) Persisted(now time.Time) {
	m.CreatedAt = now
	m.UpdatedAt = now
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
	result.OwnPublicShare = bytes.Clone(m.OwnPublicShare)

	return &result
}

// SameImmutableInput reports whether two material rows are two readings of
// one epoch's material rather than a conflicting reuse of the axis: same
// account, epoch, run, suite and sealed hash, and byte-identical sealed
// bytes, public key and own public share. The suite and the material format
// the sealing binds carry the share's compatibility.
func (m *Material) SameImmutableInput(other *Material) bool {
	if m == nil || other == nil {
		return false
	}

	return m.SealedHash == other.SealedHash && m.Suite == other.Suite &&
		m.AccountID == other.AccountID && m.KeyEpoch == other.KeyEpoch && m.AttemptID == other.AttemptID &&
		bytes.Equal(m.SealedBytes, other.SealedBytes) && bytes.Equal(m.PublicKey, other.PublicKey) &&
		bytes.Equal(m.OwnPublicShare, other.OwnPublicShare)
}
