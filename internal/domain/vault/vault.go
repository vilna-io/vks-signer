package vault

import (
	"bytes"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// State is a vault's lifecycle on this node and matches vaults_state_check.
// invited, accepted, rejected and expired are the life of an invitation to
// the vault's first version. joining is a vault this node takes part in only
// from a later version on: the row holds the first version of the lineage
// that leads to the proposal, and no decision of this node on it. joined is
// such a vault once the proposal became final.
//
// ENUM(invited, accepted, rejected, expired, joining, joined)
//
//go:generate go tool go-enum --values
type State string

// Membership says whether this node still holds a seat in the vault and
// matches vaults_membership_check. A node holds its seat (member) until a
// version that leaves it out becomes final (replaced); a seat given up is not
// taken back.
//
// ENUM(member, replaced)
type Membership string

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

// Vault is one vault this signer takes part in, and the record of its first
// version: the manifest, its hash, its window and the managers' decision on
// it. The vault id and hash are the manifest's own identity (vks-core
// artifacts.VaultManifest). A later version of the vault is a Version beside
// this row, never a rewrite of it; FinalSequence says how far the node's
// chain of final versions reaches (0 while the first version is the current
// final one), Membership whether the node still holds a seat, and
// RestoredFromBackup whether the vault was marked as restored from a backup.
//
// RootEntry is the first version with the acceptances of every participant,
// as a verified lineage brought them. Only a first version that names seats
// (the second manifest layout) carries acceptances; for one of the first
// layout RootEntry is always nil, and for one of the second it is nil until a
// verified lineage brought them. Whoever rebuilds a lineage from the row
// takes its root from here.
type Vault struct {
	VaultID    ids.VaultID
	State      State
	VaultHash  string
	Manifest   artifacts.VaultManifest
	ReceivedAt time.Time
	ExpiresAt  time.Time
	DecidedAt  null.Null[time.Time]
	Acceptance *StoredAcceptance
	CreatedAt  time.Time
	UpdatedAt  time.Time

	FinalSequence      uint64
	Membership         Membership
	RestoredFromBackup bool
	RootEntry          *artifacts.LineageEntry
}

// Params is what an announced vault is adopted from: the identifier the
// manifest names, the manifest itself, and the instant its window closes.
type Params struct {
	VaultID   ids.VaultID
	Manifest  artifacts.VaultManifest
	ExpiresAt time.Time
}

// NewVault adopts a vault manifest as a fresh invitation: state invited, no
// decision, received now, a member whose chain is the first version alone.
// The manifest's own window is carried beside it so the sweep and the decide
// path can judge staleness against wall-clock time.
// The window must close after the instant the manifest was received (the
// vaults table holds the same rule): a row that expired before it arrived
// would be an invitation nobody could answer.
func NewVault(params Params, now time.Time) (*Vault, error) {
	if !params.ExpiresAt.After(now) {
		return nil, werr.Wrapf(ErrInvalidVault, "the window closes at %s, not after %s", params.ExpiresAt, now)
	}

	return &Vault{
		VaultID:    params.VaultID,
		State:      StateInvited,
		VaultHash:  params.Manifest.Hash(),
		Manifest:   params.Manifest,
		ReceivedAt: now,
		ExpiresAt:  params.ExpiresAt,
		DecidedAt:  null.Null[time.Time]{},
		Acceptance: nil,
		CreatedAt:  now,
		UpdatedAt:  now,

		FinalSequence:      0,
		Membership:         MembershipMember,
		RestoredFromBackup: false,
		RootEntry:          nil,
	}, nil
}

// NewJoining is the row of a vault this node takes part in only from a later
// version on: state joining, holding root -- the first entry of the verified
// lineage that leads it to a proposal -- received now, with no decision, a
// member whose chain reaches nothing yet. The row keeps the entry's
// acceptances as its RootEntry when its first version names seats, and only
// the manifest otherwise. The first version's own window may have closed long
// ago; the row keeps it as it is.
func NewJoining(root artifacts.LineageEntry, now time.Time) *Vault {
	manifest := root.Manifest

	return &Vault{
		VaultID:    ids.VaultID(manifest.VaultID),
		State:      StateJoining,
		VaultHash:  manifest.Hash(),
		Manifest:   manifest,
		ReceivedAt: now,
		ExpiresAt:  time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(),
		DecidedAt:  null.Null[time.Time]{},
		Acceptance: nil,
		CreatedAt:  now,
		UpdatedAt:  now,

		FinalSequence:      0,
		Membership:         MembershipMember,
		RestoredFromBackup: false,
		RootEntry:          RootEntryOf(root),
	}
}

// RootEntryOf is what a row keeps of a first version's lineage entry: a copy
// of the entry when its manifest names seats, which is when it carries
// acceptances, and nil for a first version of the first layout.
//
// An entry that names seats is kept even without acceptances. A verified
// lineage never carries such a root (the core requires every participant's
// acceptance of it), so it reaches here only from a caller that skipped
// verification; the storage refuses it then, rather than store a joining
// root that no lineage rebuilt from the row could verify.
func RootEntryOf(root artifacts.LineageEntry) *artifacts.LineageEntry {
	if !namesSeats(root.Manifest) {
		return nil
	}

	return cloneEntry(&root)
}

// AwaitsRootEntry reports whether the row's first version names seats while
// the row holds none of that version's acceptances: a lineage rebuilt from
// the row does not verify then, and only a verified lineage brings them. A
// first version of the first layout carries no acceptances and awaits
// nothing; neither does a nil row.
func (v *Vault) AwaitsRootEntry() bool {
	return v != nil && v.RootEntry == nil && namesSeats(v.Manifest)
}

// namesSeats reports whether a version is of the second manifest layout,
// whose participants hold named seats and whose first version carries every
// participant's acceptance in a lineage.
func namesSeats(manifest artifacts.VaultManifest) bool {
	return manifest.Version == artifacts.VaultManifestVersion2
}

// cloneEntry copies an entry with its own participant and acceptance
// slices. The acceptances themselves are pointers to artifacts nothing
// mutates once signed, and are shared.
func cloneEntry(entry *artifacts.LineageEntry) *artifacts.LineageEntry {
	if entry == nil {
		return nil
	}

	result := *entry
	result.Manifest.Participants = append([]artifacts.Participant(nil), entry.Manifest.Participants...)
	result.Acceptances = append([]artifacts.SignedVaultDecision(nil), entry.Acceptances...)

	return &result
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
	if v.Acceptance != nil {
		acceptance := *v.Acceptance
		acceptance.ArtifactBytes = bytes.Clone(v.Acceptance.ArtifactBytes)
		result.Acceptance = &acceptance
	}
	result.RootEntry = cloneEntry(v.RootEntry)

	return &result
}

// SameManifest reports whether two vaults carry byte-identical manifests.
// Canonical bytes are the manifest's whole identity, so this is the equality
// the upsert conflict resolution judges by.
func (v *Vault) SameManifest(other *Vault) bool {
	if v == nil || other == nil {
		return false
	}

	return v.HoldsManifest(other.Manifest)
}

// HoldsManifest reports whether the vault stores exactly this manifest, byte
// for byte in canonical form.
func (v *Vault) HoldsManifest(manifest artifacts.VaultManifest) bool {
	return v != nil && bytes.Equal(v.Manifest.Canonical(), manifest.Canonical())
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
