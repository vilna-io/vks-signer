package vault

import (
	"bytes"
	"time"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// State is a vault invitation's lifecycle and matches vaults_state_check.
//
// ENUM(invited, accepted, rejected, expired)
//
//go:generate go tool go-enum --values --template ../../../configs/go-enum-header.tmpl
type State string

// Decision is a manager's verdict on a vault. The values deliberately match
// artifacts.Decision exactly: the signed VaultAcceptance carries the same
// word, and the storage row records what was signed.
//
// ENUM(accepted, rejected)
type Decision string

// DecisionSource names who decided. Only the manager decides:
// every decision on a vault or a transaction is an explicit
// manager action, never an automatic one.
type DecisionSource string

const DecisionSourceManager DecisionSource = "manager"

// DecisionSources lists every declared DecisionSource; enum_check_test.go's
// TestEnumCheckConstraints consumes it to pin vaults_decision_source_check in
// both directions.
func DecisionSources() []DecisionSource {
	return []DecisionSource{DecisionSourceManager}
}

// StoredAcceptance is the decision artifact as this signer stores it: the
// canonical VaultAcceptance bytes (the artifact this domain builds is
// re-decodable from them), their hash, and when the decision was taken. The
// manager's decision lives in the vault row itself -- the signer process
// reads it there, because Postgres is the only api-to-signer boundary.
type StoredAcceptance struct {
	Source        DecisionSource
	ArtifactBytes []byte
	ArtifactHash  string
	DecidedAt     time.Time
}

// Vault is one vault manifest this signer was invited to, and this signer's
// decision on it. The vault id and hash are the manifest's own identity
// (vks-core artifacts.VaultManifest): a revised vault arrives as a new row,
// never as a new version of an old one.
type Vault struct {
	VaultID    ids.VaultID
	State      State
	VaultHash  string
	Manifest   artifacts.VaultManifest
	ReceivedAt time.Time
	ExpiresAt  time.Time
	DecidedAt  *time.Time
	Acceptance *StoredAcceptance
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// New adopts a vault manifest as a fresh invitation: state invited, no
// decision. The manifest's own window is carried beside it so the sweep and
// the decide path can judge staleness against wall-clock time (the R-11c
// rule, unchanged from the invitation era).
func New(id ids.VaultID, manifest artifacts.VaultManifest, receivedAt, expiresAt time.Time) *Vault {
	now := receivedAt

	return &Vault{
		VaultID:    id,
		State:      StateInvited,
		VaultHash:  manifest.Hash(),
		Manifest:   manifest,
		ReceivedAt: receivedAt,
		ExpiresAt:  expiresAt,
		DecidedAt:  nil,
		Acceptance: nil,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
}

// Clone returns a deep copy, safe to hand to a path that mutates decision
// fields without exposing the caller's copy to the change.
func (v *Vault) Clone() *Vault {
	if v == nil {
		return nil
	}
	result := *v
	// The manifest is value-shaped, but its Participants slice is shared by
	// the copy, so the roster is cloned by hand: a caller appending to one
	// copy's roster must not rewrite the other's.
	result.Manifest.Participants = append([]artifacts.Participant(nil), v.Manifest.Participants...)
	result.DecidedAt = cloneTime(v.DecidedAt)
	if v.Acceptance != nil {
		acceptance := *v.Acceptance
		acceptance.ArtifactBytes = bytes.Clone(v.Acceptance.ArtifactBytes)
		result.Acceptance = &acceptance
	}

	return &result
}

// SameManifest reports whether two vaults carry byte-identical manifests.
// Canonical bytes are the manifest's whole identity, so this is the equality
// the upsert conflict resolution judges by.
func (v *Vault) SameManifest(other *Vault) bool {
	if v == nil || other == nil {
		return false
	}

	return bytes.Equal(v.Manifest.Canonical(), other.Manifest.Canonical())
}

// SameImmutableInput reports whether two vault rows describe the same
// invitation rather than a conflicting reuse of one identity: same id, same
// hash, same manifest and same window. Rows that pass are two readings of
// one Hub announcement; rows that fail are a hub disagreeing with itself,
// which is a conflict to surface, not a duplicate to swallow.
func (v *Vault) SameImmutableInput(other *Vault) bool {
	if v == nil || other == nil {
		return false
	}

	return v.VaultID == other.VaultID &&
		v.VaultHash == other.VaultHash &&
		v.SameManifest(other) &&
		v.ReceivedAt.Equal(other.ReceivedAt) &&
		v.ExpiresAt.Equal(other.ExpiresAt)
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	result := *value

	return &result
}
