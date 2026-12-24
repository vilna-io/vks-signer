package encode

import (
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// laterSequence carries the sequence of a later version, refusing one the
// node does not store.
func laterSequence(sequence uint64) (int64, error) {
	if sequence < 1 || sequence > vault.MaxSequence {
		return 0, werr.Wrapf(errorz.StorageFailure, "sequence %d is not one of a later version", sequence)
	}

	return int64(sequence), nil
}

// Sequence carries the depth of a later version.
func (*Encoder) Sequence(sequence uint64) (int64, error) {
	return laterSequence(sequence)
}

// entryFor encodes the lineage entry stored with a version, refusing one that
// is not that version's.
func entryFor(entry *artifacts.LineageEntry, vaultHash string) ([]byte, error) {
	if entry == nil {
		return nil, nil
	}

	if entry.Manifest.Hash() != vaultHash {
		return nil, werr.Wrapf(errorz.StorageFailure, "the lineage entry is not the version it is stored with")
	}

	return entry.Canonical(), nil
}

func boundTo(hash string) pgtype.Text {
	if hash == "" {
		return pgconv.TextNullable(null.Null[string]{})
	}

	return pgconv.Text(hash)
}

// VersionInsert stores a later version. The version must be its manifest:
// the same hash, vault and position.
func (*Encoder) VersionInsert(value vault.Version) (sqlc.VaultVersionInsertParams, error) {
	var none sqlc.VaultVersionInsertParams

	sequence, err := laterSequence(value.Sequence)
	if err != nil {
		return none, err
	}

	if value.Manifest.Sequence != value.Sequence || value.Manifest.PreviousVaultHash != value.PreviousVaultHash ||
		value.Manifest.VaultID != value.VaultID.UUID() || value.Manifest.Hash() != value.VaultHash {
		return none, werr.Wrapf(errorz.StorageFailure, "the version is not its manifest")
	}

	entry, err := entryFor(value.Entry, value.VaultHash)
	if err != nil {
		return none, err
	}

	return sqlc.VaultVersionInsertParams{
		VaultHash: value.VaultHash, VaultID: value.VaultID.UUID(), Sequence: sequence,
		PreviousVaultHash: value.PreviousVaultHash, ManifestCanonical: value.Manifest.Canonical(),
		Status: string(value.Status), BoundToHash: boundTo(value.BoundTo), EntryCanonical: entry,
		WithdrawalCause: pgconv.TextNullable(value.WithdrawalCause), ExpiresAt: pgconv.Timestamptz(value.ExpiresAt),
		ReceivedAt: pgconv.Timestamptz(value.ReceivedAt), StatusAt: pgconv.Timestamptz(value.StatusAt),
	}, nil
}

// VersionStatus moves a stored version. A version becomes provisional only
// when it is stored as a lineage entry, never by a move; the statement leaves
// a final or a withdrawn version where it is.
func (*Encoder) VersionStatus(
	vaultID ids.VaultID,
	vaultHash string,
	status vault.VersionStatus,
	cause null.Null[vault.WithdrawalCause],
	entry *artifacts.LineageEntry,
	changedAt time.Time,
) (sqlc.VaultVersionUpdateStatusParams, error) {
	var none sqlc.VaultVersionUpdateStatusParams

	if status == vault.VersionStatusProvisional || !status.IsValid() {
		return none, werr.Wrapf(errorz.StorageFailure, "a version cannot be moved to status %q", status)
	}

	encoded, err := entryFor(entry, vaultHash)
	if err != nil {
		return none, err
	}

	return sqlc.VaultVersionUpdateStatusParams{
		Status: string(status), WithdrawalCause: pgconv.TextNullable(cause), EntryCanonical: encoded,
		StatusAt: pgconv.Timestamptz(changedAt), VaultHash: vaultHash, VaultID: vaultID.UUID(),
	}, nil
}

// ProvisionalUpsert stores one later entry of a lineage that leads a joining
// node to proposalHash.
func (*Encoder) ProvisionalUpsert(
	vaultID ids.VaultID,
	entry artifacts.LineageEntry,
	proposalHash string,
	changedAt time.Time,
) (sqlc.VaultVersionUpsertProvisionalParams, error) {
	var none sqlc.VaultVersionUpsertProvisionalParams

	manifest := entry.Manifest

	sequence, err := laterSequence(manifest.Sequence)
	if err != nil {
		return none, err
	}

	if proposalHash == "" || manifest.VaultID != vaultID.UUID() {
		return none, werr.Wrapf(errorz.StorageFailure, "the lineage entry is not one of this vault's proposals")
	}

	return sqlc.VaultVersionUpsertProvisionalParams{
		VaultHash: manifest.Hash(), VaultID: vaultID.UUID(), Sequence: sequence,
		PreviousVaultHash: manifest.PreviousVaultHash, ManifestCanonical: manifest.Canonical(),
		BoundToHash: pgconv.Text(proposalHash), EntryCanonical: entry.Canonical(),
		ExpiresAt:  pgconv.Timestamptz(time.UnixMilli(manifest.ExpiresAtUnixMs).UTC()),
		ReceivedAt: pgconv.Timestamptz(changedAt),
	}, nil
}

// InvitationInsert stores the invitation to a later version as the signer
// process writes it: undecided and open. An invitation that carries a
// decision of any kind, or an expiry, is refused rather than stored without
// it. One received at or after its deadline is stored open all the same: the
// deadline sweep rejects it on the node's behalf, or records that it expired
// with nothing signed. The expiry notice is refused here too: it is the
// notice as a hub sent it, recorded on its own by RecordExpiryNotice.
func (*Encoder) InvitationInsert(value vault.Invitation) (sqlc.VaultInvitationInsertParams, error) {
	var none sqlc.VaultInvitationInsertParams

	if value.Kind != vault.InvitationKindReplacement || value.Manager != nil || value.NodeRejection != nil ||
		value.Revocation != nil || value.ExpiryNotice != nil || value.ExpiredAt.Valid {
		return none, werr.Wrapf(errorz.StorageFailure, "an invitation is stored undecided, as a later version's")
	}

	return sqlc.VaultInvitationInsertParams{
		InvitationID: value.InvitationID.UUID(), VaultHash: value.VaultHash, VaultID: value.VaultID.UUID(),
		ExpiresAt: pgconv.Timestamptz(value.ExpiresAt), ReceivedAt: pgconv.Timestamptz(value.ReceivedAt),
		CreatedAt: pgconv.Timestamptz(value.CreatedAt), UpdatedAt: pgconv.Timestamptz(value.UpdatedAt),
	}, nil
}

// ManagerDecision writes the managers' acceptance or rejection: the decision
// word is the invitation's state.
func (*Encoder) ManagerDecision(value vault.Invitation) (sqlc.VaultInvitationSetManagerDecisionParams, error) {
	var none sqlc.VaultInvitationSetManagerDecisionParams

	decided := value.State == vault.InvitationStateAccepted || value.State == vault.InvitationStateRejected
	if !decided || value.Manager == nil || value.Manager.Source != vault.DecisionSourceManager {
		return none, werr.Wrapf(errorz.StorageFailure, "the invitation carries no manager decision")
	}

	return sqlc.VaultInvitationSetManagerDecisionParams{
		ManagerDecision: pgconv.Text(string(value.State)), ManagerArtifactBytes: value.Manager.ArtifactBytes,
		ManagerArtifactHash: pgconv.Text(value.Manager.ArtifactHash),
		ManagerDecidedAt:    pgconv.Timestamptz(value.Manager.DecidedAt),
		UpdatedAt:           pgconv.Timestamptz(value.UpdatedAt), InvitationID: value.InvitationID.UUID(),
		VaultID: value.VaultID.UUID(),
	}, nil
}

// Revocation writes the managers' revocation of their acceptance.
func (*Encoder) Revocation(value vault.Invitation) (sqlc.VaultInvitationSetRevocationParams, error) {
	var none sqlc.VaultInvitationSetRevocationParams

	if value.Revocation == nil || value.Revocation.Source != vault.DecisionSourceManager {
		return none, werr.Wrapf(errorz.StorageFailure, "the invitation carries no revocation")
	}

	return sqlc.VaultInvitationSetRevocationParams{
		RevocationArtifactBytes: value.Revocation.ArtifactBytes,
		RevocationArtifactHash:  pgconv.Text(value.Revocation.ArtifactHash),
		RevokedAt:               pgconv.Timestamptz(value.Revocation.DecidedAt),
		UpdatedAt:               pgconv.Timestamptz(value.UpdatedAt), InvitationID: value.InvitationID.UUID(),
		VaultID: value.VaultID.UUID(),
	}, nil
}

// NodeRejection writes the node's own rejection.
func (*Encoder) NodeRejection(value vault.Invitation) (sqlc.VaultInvitationSetNodeRejectionParams, error) {
	var none sqlc.VaultInvitationSetNodeRejectionParams

	if value.NodeRejection == nil {
		return none, werr.Wrapf(errorz.StorageFailure, "the invitation carries no rejection by the node")
	}

	return sqlc.VaultInvitationSetNodeRejectionParams{
		NodeRejectionBytes: value.NodeRejection.ArtifactBytes,
		NodeRejectionHash:  pgconv.Text(value.NodeRejection.ArtifactHash),
		NodeRejectedAt:     pgconv.Timestamptz(value.NodeRejection.DecidedAt),
		UpdatedAt:          pgconv.Timestamptz(value.UpdatedAt), InvitationID: value.InvitationID.UUID(),
		VaultID: value.VaultID.UUID(),
	}, nil
}

// ExpiryNotice keeps the notice that a version expired as its lineage entry,
// refusing a notice about another version.
func (*Encoder) ExpiryNotice(
	vaultID ids.VaultID,
	vaultHash string,
	notice vault.ExpiryNotice,
) (sqlc.VaultInvitationRecordExpiryNoticeParams, error) {
	var none sqlc.VaultInvitationRecordExpiryNoticeParams

	encoded, err := entryFor(&notice.Entry, vaultHash)
	if err != nil {
		return none, err
	}

	return sqlc.VaultInvitationRecordExpiryNoticeParams{
		ExpiryNoticeCanonical: encoded, ExpiryNoticeAt: pgconv.Timestamptz(notice.ReceivedAt),
		VaultID: vaultID.UUID(), VaultHash: vaultHash,
	}, nil
}

// KnownParticipant records a participant the node knows in a vault.
func (*Encoder) KnownParticipant(
	vaultID ids.VaultID,
	value vault.KnownParticipant,
	changedAt time.Time,
) (sqlc.VaultKnownParticipantInsertParams, error) {
	var none sqlc.VaultKnownParticipantInsertParams

	if !value.Origin.IsValid() {
		return none, werr.Wrapf(errorz.StorageFailure, "known participant origin %q is not declared", value.Origin)
	}

	previous := pgconv.TextNullable(null.Null[string]{})
	if value.PreviousVaultHash != "" {
		previous = pgconv.Text(value.PreviousVaultHash)
	}

	return sqlc.VaultKnownParticipantInsertParams{
		VaultID: vaultID.UUID(), SignerID: value.SignerID.UUID(),
		IdentityFingerprint:   string(value.IdentityFingerprint),
		EncryptionFingerprint: string(value.EncryptionFingerprint),
		Seat:                  value.Seat, Origin: string(value.Origin), SourceVaultHash: value.SourceVaultHash,
		PreviousVaultHash: previous, RecordedAt: pgconv.Timestamptz(changedAt),
	}, nil
}

// RemovedParticipant records a participant the node knows was removed.
func (*Encoder) RemovedParticipant(
	vaultID ids.VaultID,
	value vault.RemovedParticipant,
	changedAt time.Time,
) sqlc.VaultRemovedParticipantInsertParams {
	return sqlc.VaultRemovedParticipantInsertParams{
		VaultID: vaultID.UUID(), SignerID: value.SignerID.UUID(),
		IdentityFingerprint:   string(value.IdentityFingerprint),
		EncryptionFingerprint: string(value.EncryptionFingerprint),
		RemovedByVaultHash:    value.RemovedByVaultHash, RecordedAt: pgconv.Timestamptz(changedAt),
	}
}

// ConflictInsert records a conflict, refusing entries that are not the two
// versions it names.
func (*Encoder) ConflictInsert(
	vaultID ids.VaultID,
	value vault.Conflict,
	bound int64,
) (sqlc.VaultConflictInsertParams, error) {
	var none sqlc.VaultConflictInsertParams

	if value.Own.Manifest.VaultID != vaultID.UUID() || value.Conflicting.Manifest.VaultID != vaultID.UUID() {
		return none, werr.Wrapf(errorz.StorageFailure, "a conflict holds versions of another vault")
	}

	own, err := entryFor(&value.Own, value.OwnVaultHash)
	if err != nil {
		return none, err
	}

	conflicting, err := entryFor(&value.Conflicting, value.ConflictingVaultHash)
	if err != nil {
		return none, err
	}

	return sqlc.VaultConflictInsertParams{
		VaultID: vaultID.UUID(), OwnVaultHash: value.OwnVaultHash, ConflictingVaultHash: value.ConflictingVaultHash,
		OwnEntryCanonical: own, ConflictingEntryCanonical: conflicting,
		RecordedAt: pgconv.Timestamptz(value.RecordedAt), Bound: bound,
	}, nil
}

// HashOnlyInsert records an acceptance of a version known only by hash.
func (*Encoder) HashOnlyInsert(
	vaultID ids.VaultID,
	value vault.HashOnly,
	acceptance []byte,
	changedAt time.Time,
) (sqlc.VaultHashOnlyInsertParams, error) {
	var none sqlc.VaultHashOnlyInsertParams

	sequence := pgconv.Int8Nullable(null.Null[int64]{})

	if value.Sequence.Valid {
		known, err := laterSequence(value.Sequence.Val)
		if err != nil {
			return none, err
		}

		sequence = pgconv.Int8(known)
	}

	return sqlc.VaultHashOnlyInsertParams{
		VaultID: vaultID.UUID(), VaultHash: value.VaultHash, Sequence: sequence,
		AcceptanceBytes: acceptance, RecordedAt: pgconv.Timestamptz(changedAt),
	}, nil
}

// HeldLineage encodes a held lineage as a list of entries, each in its own
// canonical form.
func (*Encoder) HeldLineage(
	vaultID ids.VaultID,
	entries []artifacts.LineageEntry,
	changedAt time.Time,
) (sqlc.VaultPendingLineageUpsertParams, error) {
	var none sqlc.VaultPendingLineageUpsertParams

	if len(entries) == 0 || len(entries) > artifacts.MaxLineageLength {
		return none, werr.Wrapf(errorz.StorageFailure,
			"a held lineage holds 1 to %d entries", artifacts.MaxLineageLength)
	}

	for _, entry := range entries {
		if entry.Manifest.VaultID != vaultID.UUID() {
			return none, werr.Wrapf(errorz.StorageFailure, "a held lineage holds a version of another vault")
		}
	}

	encoded := canonical.New().Repeated(len(entries), func(i int, sub *canonical.Encoder) {
		sub.Nested(entries[i].Canonical())
	}).Finish()

	return sqlc.VaultPendingLineageUpsertParams{
		VaultID: vaultID.UUID(), LastVaultHash: entries[len(entries)-1].Manifest.Hash(),
		LineageCanonical: encoded, ReceivedAt: pgconv.Timestamptz(changedAt),
	}, nil
}

// rootEntryFor encodes the root entry a vault row keeps, refusing one that
// is not the first version of the vault with the given hash, or that carries
// no acceptances: only a first version that names seats has a root entry. A
// nil entry is stored as none.
func rootEntryFor(entry *artifacts.LineageEntry, vaultID ids.VaultID, vaultHash string) ([]byte, error) {
	if entry == nil {
		return nil, nil
	}

	manifest := entry.Manifest

	switch {
	case manifest.Version != artifacts.VaultManifestVersion2 || len(entry.Acceptances) == 0:
		return nil, werr.Wrapf(errorz.StorageFailure,
			"a root entry is a first version that names seats, with its acceptances")
	case manifest.Sequence != 0 || manifest.VaultID != vaultID.UUID():
		return nil, werr.Wrapf(errorz.StorageFailure, "the root entry is not a first version of this vault")
	case manifest.Hash() != vaultHash:
		return nil, werr.Wrapf(errorz.StorageFailure, "the root entry is not the first version it is stored with")
	default:
		return entry.Canonical(), nil
	}
}

// JoiningRoot replaces the first version of a joining vault with the
// manifest of root, and its root entry with root when the manifest names
// seats; a first version of the first layout leaves the row none.
func (*Encoder) JoiningRoot(
	vaultID ids.VaultID,
	root artifacts.LineageEntry,
	changedAt time.Time,
) (sqlc.VaultReplaceJoiningRootParams, error) {
	var none sqlc.VaultReplaceJoiningRootParams

	manifest := root.Manifest

	if manifest.Sequence != 0 || manifest.VaultID != vaultID.UUID() {
		return none, werr.Wrapf(errorz.StorageFailure, "the manifest is not a first version of this vault")
	}

	rootEntry, err := rootEntryFor(vault.RootEntryOf(root), vaultID, manifest.Hash())
	if err != nil {
		return none, err
	}

	return sqlc.VaultReplaceJoiningRootParams{
		VaultHash: manifest.Hash(), ManifestCanonical: manifest.Canonical(), RootEntryCanonical: rootEntry,
		UpdatedAt: pgconv.Timestamptz(changedAt),
		ExpiresAt: pgconv.Timestamptz(time.UnixMilli(manifest.ExpiresAtUnixMs).UTC()), VaultID: vaultID.UUID(),
		Cutoff: pgconv.Timestamptz(vault.RetentionCutoff(changedAt)),
	}, nil
}

// RootEntry writes the root entry of a vault's first version, if the row
// holds none yet. The statement compares the entry's hash with the row's.
func (*Encoder) RootEntry(
	vaultID ids.VaultID,
	entry artifacts.LineageEntry,
	changedAt time.Time,
) (sqlc.VaultSetRootEntryParams, error) {
	var none sqlc.VaultSetRootEntryParams

	hash := entry.Manifest.Hash()

	encoded, err := rootEntryFor(&entry, vaultID, hash)
	if err != nil {
		return none, err
	}

	return sqlc.VaultSetRootEntryParams{
		VaultID: vaultID.UUID(), RootEntryCanonical: encoded, UpdatedAt: pgconv.Timestamptz(changedAt),
		VaultHash: hash,
	}, nil
}
