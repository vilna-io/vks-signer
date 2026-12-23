package decode

import (
	"bytes"
	"errors"
	"regexp"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// What the decoders below read was written by this node from what a hub it
// does not trust sent, so each one refuses a row it does not fully understand
// (an unknown status, a malformed hash, a sequence out of range, a manifest
// whose hash, vault or position is not the row's) as a storage failure,
// rather than handing on a zero value the domain could read as an answer.

// hashPattern is the form of every stored hash: sha256 and 32 bytes of
// lowercase hex.
var hashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// shownStates are the states the managers' invitation list shows.
var shownStates = map[string]bool{
	string(vault.InvitationStatePending): true, string(vault.InvitationStateAccepted): true,
	string(vault.InvitationStateRejected): true, string(vault.InvitationStateExpired): true,
	"final": true, "withdrawn": true,
}

func storedHash(value, what string) error {
	if !hashPattern.MatchString(value) {
		return werr.Wrapf(errorz.StorageFailure, "stored %s is not a hash", what)
	}

	return nil
}

func storedSequence(value int64, lowest uint64) (uint64, error) {
	if value < 0 || uint64(value) < lowest || uint64(value) > vault.MaxSequence {
		return 0, werr.Wrapf(errorz.StorageFailure, "stored sequence %d is out of range", value)
	}

	return uint64(value), nil
}

func storedEntry(raw []byte, vaultHash string) (*artifacts.LineageEntry, error) {
	entry, err := artifacts.DecodeLineageEntry(bytes.Clone(raw))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored lineage entry")
	}
	if entry.Manifest.Hash() != vaultHash {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored lineage entry is not the version it is stored for")
	}

	return entry, nil
}

// Version decodes a later version of a vault.
func (*Decoder) Version(row sqlc.VaultVersion) (vault.Version, error) {
	var none vault.Version

	err := errors.Join(storedHash(row.VaultHash, "vault hash"), storedHash(row.PreviousVaultHash, "previous hash"))
	if err != nil {
		return none, werr.Wrapf(err, "decoding stored version")
	}

	sequence, err := storedSequence(row.Sequence, 1)
	if err != nil {
		return none, err
	}

	manifest, err := artifacts.DecodeVaultManifest(bytes.Clone(row.ManifestCanonical))
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored version manifest")
	}
	if manifest.Sequence != sequence || manifest.VaultID != row.VaultID ||
		manifest.PreviousVaultHash != row.PreviousVaultHash || manifest.Hash() != row.VaultHash {
		return none, werr.Wrapf(errorz.StorageFailure, "stored version manifest is not the row's version")
	}

	status, err := vault.ParseVersionStatus(row.Status)
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored version status")
	}

	version := vault.Version{
		VaultID: ids.VaultID(row.VaultID), VaultHash: row.VaultHash, Sequence: sequence,
		PreviousVaultHash: row.PreviousVaultHash, Manifest: *manifest, Status: status,
		BoundTo: row.BoundToHash.String, Entry: nil, WithdrawalCause: null.Null[vault.WithdrawalCause]{},
		ExpiresAt: pgconv.UTC(row.ExpiresAt), ReceivedAt: pgconv.UTC(row.ReceivedAt),
		StatusAt: pgconv.UTC(row.StatusAt),
	}

	return versionDetails(row, version)
}

// versionDetails decodes what only some statuses carry: the proposal a
// provisional row leads to, the lineage entry and the withdrawal cause.
func versionDetails(row sqlc.VaultVersion, version vault.Version) (vault.Version, error) {
	var none vault.Version

	if row.BoundToHash.Valid {
		err := storedHash(row.BoundToHash.String, "proposal hash")
		if err != nil {
			return none, err
		}
	}

	if row.EntryCanonical != nil {
		entry, err := storedEntry(row.EntryCanonical, row.VaultHash)
		if err != nil {
			return none, err
		}

		version.Entry = entry
	}

	if row.WithdrawalCause.Valid {
		cause, err := vault.ParseWithdrawalCause(row.WithdrawalCause.String)
		if err != nil {
			return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored withdrawal cause")
		}

		version.WithdrawalCause = null.From(cause)
	}

	return version, nil
}

// Versions decodes every row or none.
func (d *Decoder) Versions(rows []sqlc.VaultVersion) ([]vault.Version, error) {
	result := make([]vault.Version, 0, len(rows))
	for _, row := range rows {
		value, err := d.Version(row)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}

	return result, nil
}

func storedDecision(raw []byte, hash pgtype.Text, decidedAt pgtype.Timestamptz) (*vault.StoredAcceptance, error) {
	if !decidedAt.Valid {
		return nil, nil //nolint:nilnil // no decision of this kind is an answer, not an error.
	}

	if len(raw) == 0 || !hash.Valid {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored decision is incomplete")
	}

	err := storedHash(hash.String, "decision hash")
	if err != nil {
		return nil, err
	}

	return &vault.StoredAcceptance{
		Source: "", ArtifactBytes: bytes.Clone(raw), ArtifactHash: hash.String, DecidedAt: pgconv.UTC(decidedAt),
	}, nil
}

// Invitation decodes the invitation to a later version. The managers'
// decision and revocation carry the manager source; the node's own rejection
// carries none, since no manager took it.
func (*Decoder) Invitation(row sqlc.VaultInvitation) (vault.Invitation, error) {
	var none vault.Invitation

	err := storedHash(row.VaultHash, "vault hash")
	if err != nil {
		return none, err
	}

	state, err := vault.ParseInvitationState(row.State.String)
	if err != nil || !row.State.Valid {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored invitation state")
	}

	manager, err := storedDecision(row.ManagerArtifactBytes, row.ManagerArtifactHash, row.ManagerDecidedAt)
	if err != nil {
		return none, err
	}
	if manager != nil {
		_, err = vault.ParseDecision(row.ManagerDecision.String)
		if err != nil {
			return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding stored manager decision")
		}

		manager.Source = vault.DecisionSourceManager
	}

	invitation := vault.Invitation{
		InvitationID: ids.InvitationID(row.InvitationID), VaultID: ids.VaultID(row.VaultID),
		VaultHash: row.VaultHash, Kind: vault.InvitationKindReplacement, State: state, Manager: manager,
		NodeRejection: nil, Revocation: nil, ExpiredAt: pgconv.UTCNullable(row.ExpiredAt), ExpiryNotice: nil,
		ExpiresAt: pgconv.UTC(row.ExpiresAt), ReceivedAt: pgconv.UTC(row.ReceivedAt),
		CreatedAt: pgconv.UTC(row.CreatedAt), UpdatedAt: pgconv.UTC(row.UpdatedAt),
	}

	return invitationDetails(row, invitation)
}

func invitationDetails(row sqlc.VaultInvitation, invitation vault.Invitation) (vault.Invitation, error) {
	var none vault.Invitation

	nodeRejection, err := storedDecision(row.NodeRejectionBytes, row.NodeRejectionHash, row.NodeRejectedAt)
	if err != nil {
		return none, err
	}

	revocation, err := storedDecision(row.RevocationArtifactBytes, row.RevocationArtifactHash, row.RevokedAt)
	if err != nil {
		return none, err
	}
	if revocation != nil {
		revocation.Source = vault.DecisionSourceManager
	}

	invitation.NodeRejection = nodeRejection
	invitation.Revocation = revocation

	if row.ExpiryNoticeCanonical != nil {
		entry, entryErr := storedEntry(row.ExpiryNoticeCanonical, row.VaultHash)
		if entryErr != nil {
			return none, entryErr
		}

		invitation.ExpiryNotice = &vault.ExpiryNotice{Entry: *entry, ReceivedAt: pgconv.UTC(row.ExpiryNoticeAt)}
	}

	return invitation, nil
}

// Invitations decodes every row or none.
func (d *Decoder) Invitations(rows []sqlc.VaultInvitation) ([]vault.Invitation, error) {
	result := make([]vault.Invitation, 0, len(rows))
	for _, row := range rows {
		value, err := d.Invitation(row)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}

	return result, nil
}

// FirstVersionInvitation reads the invitation to a vault's first version from
// the vault row: its id is the vault id, and its state follows the row's.
// A row in a state that is not an invitation (joining, joined) has none.
func (*Decoder) FirstVersionInvitation(value *vault.Vault) (vault.Invitation, bool) {
	var none vault.Invitation

	if value == nil {
		return none, false
	}

	state, ok := firstVersionState(value.State)
	if !ok {
		return none, false
	}

	return vault.Invitation{
		InvitationID: ids.InvitationID(value.VaultID), VaultID: value.VaultID, VaultHash: value.VaultHash,
		Kind: vault.InvitationKindVault, State: state, Manager: value.Acceptance,
		NodeRejection: nil, Revocation: nil, ExpiredAt: null.Null[time.Time]{}, ExpiryNotice: nil,
		ExpiresAt: value.ExpiresAt, ReceivedAt: value.ReceivedAt,
		CreatedAt: value.CreatedAt, UpdatedAt: value.UpdatedAt,
	}, true
}

// firstVersionState is the state of the invitation a vault row is: none for a
// vault the node joins through a later version, or one in a state the
// package does not declare.
func firstVersionState(state vault.State) (vault.InvitationState, bool) {
	switch state {
	case vault.StateInvited:
		return vault.InvitationStatePending, true
	case vault.StateAccepted:
		return vault.InvitationStateAccepted, true
	case vault.StateRejected:
		return vault.InvitationStateRejected, true
	case vault.StateExpired:
		return vault.InvitationStateExpired, true
	case vault.StateJoining, vault.StateJoined:
		// A vault the node joins through a later version was never an
		// invitation to its first version.
		fallthrough
	default:
		return "", false
	}
}

// InvitationRows decodes a page of the managers' invitation list.
func (*Decoder) InvitationRows(rows []sqlc.InvitationSelectShownRow) ([]vault.InvitationRow, error) {
	result := make([]vault.InvitationRow, 0, len(rows))

	for _, row := range rows {
		value, err := invitationRow(row)
		if err != nil {
			return nil, err
		}

		result = append(result, value)
	}

	return result, nil
}

func invitationRow(row sqlc.InvitationSelectShownRow) (vault.InvitationRow, error) {
	var none vault.InvitationRow

	kind, err := vault.ParseInvitationKind(row.Kind)
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding listed invitation kind")
	}

	// A first version is at depth 0, a later version at 1 or deeper.
	lowest := uint64(1)
	if kind == vault.InvitationKindVault {
		lowest = 0
	}

	sequence, err := storedSequence(row.Sequence, lowest)
	if err != nil || (kind == vault.InvitationKindVault && sequence != 0) {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding listed invitation sequence")
	}

	err = storedHash(row.VaultHash, "vault hash")
	if err != nil {
		return none, err
	}

	if !shownStates[row.ShownState] {
		return none, werr.Wrapf(errorz.StorageFailure, "listed invitation state is not one the list shows")
	}

	return vault.InvitationRow{
		InvitationID: ids.InvitationID(row.InvitationID), Kind: kind, VaultID: ids.VaultID(row.VaultID),
		VaultHash: row.VaultHash, Sequence: sequence, ShownState: row.ShownState,
		ReceivedAt: pgconv.UTC(row.ReceivedAt), ExpiresAt: pgconv.UTC(row.ExpiresAt),
	}, nil
}

func storedFingerprint(value string) (identity.Fingerprint, error) {
	err := storedHash(value, "key fingerprint")
	if err != nil {
		return "", err
	}

	return identity.Fingerprint(value), nil
}

// KnownParticipants decodes the participants the node knows in a vault.
func (*Decoder) KnownParticipants(rows []sqlc.VaultKnownParticipant) ([]vault.KnownParticipant, error) {
	result := make([]vault.KnownParticipant, 0, len(rows))

	for _, row := range rows {
		origin, err := vault.ParseKnownOrigin(row.Origin)
		if err != nil {
			return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding known participant origin")
		}

		identityFingerprint, identityErr := storedFingerprint(row.IdentityFingerprint)
		encryptionFingerprint, encryptionErr := storedFingerprint(row.EncryptionFingerprint)

		err = errors.Join(identityErr, encryptionErr, storedHash(row.SourceVaultHash, "source hash"))
		if err != nil {
			return nil, werr.Wrapf(err, "decoding known participant")
		}

		if row.PreviousVaultHash.Valid {
			err = storedHash(row.PreviousVaultHash.String, "previous hash")
			if err != nil {
				return nil, err
			}
		}

		result = append(result, vault.KnownParticipant{
			SignerID: ids.SignerID(row.SignerID), IdentityFingerprint: identityFingerprint,
			EncryptionFingerprint: encryptionFingerprint, Seat: row.Seat, Origin: origin,
			SourceVaultHash: row.SourceVaultHash, PreviousVaultHash: row.PreviousVaultHash.String,
		})
	}

	return result, nil
}

// RemovedParticipants decodes the participants the node knows were removed.
func (*Decoder) RemovedParticipants(rows []sqlc.VaultRemovedParticipant) ([]vault.RemovedParticipant, error) {
	result := make([]vault.RemovedParticipant, 0, len(rows))

	for _, row := range rows {
		identityFingerprint, identityErr := storedFingerprint(row.IdentityFingerprint)
		encryptionFingerprint, encryptionErr := storedFingerprint(row.EncryptionFingerprint)

		err := errors.Join(identityErr, encryptionErr, storedHash(row.RemovedByVaultHash, "removing hash"))
		if err != nil {
			return nil, werr.Wrapf(err, "decoding removed participant")
		}

		result = append(result, vault.RemovedParticipant{
			SignerID: ids.SignerID(row.SignerID), IdentityFingerprint: identityFingerprint,
			EncryptionFingerprint: encryptionFingerprint, RemovedByVaultHash: row.RemovedByVaultHash,
		})
	}

	return result, nil
}

// Conflict decodes one recorded conflict with the two entries as signed.
func (*Decoder) Conflict(row sqlc.VaultConflict) (vault.VaultConflict, error) {
	var none vault.VaultConflict

	own, err := storedEntry(row.OwnEntryCanonical, row.OwnVaultHash)
	if err != nil {
		return none, err
	}

	conflicting, err := storedEntry(row.ConflictingEntryCanonical, row.ConflictingVaultHash)
	if err != nil {
		return none, err
	}

	if own.Manifest.VaultID != row.VaultID || conflicting.Manifest.VaultID != row.VaultID {
		return none, werr.Wrapf(errorz.StorageFailure, "stored conflict holds versions of another vault")
	}

	return vault.VaultConflict{VaultID: ids.VaultID(row.VaultID), Conflict: vault.Conflict{
		OwnVaultHash: row.OwnVaultHash, ConflictingVaultHash: row.ConflictingVaultHash,
		Own: *own, Conflicting: *conflicting, RecordedAt: pgconv.UTC(row.RecordedAt),
	}}, nil
}

// Conflicts decodes every row or none.
func (d *Decoder) Conflicts(rows []sqlc.VaultConflict) ([]vault.VaultConflict, error) {
	result := make([]vault.VaultConflict, 0, len(rows))
	for _, row := range rows {
		value, err := d.Conflict(row)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}

	return result, nil
}

// VaultConflicts decodes the conflicts of one vault, without the vault.
func (d *Decoder) VaultConflicts(rows []sqlc.VaultConflict) ([]vault.Conflict, error) {
	result := make([]vault.Conflict, 0, len(rows))
	for _, row := range rows {
		value, err := d.Conflict(row)
		if err != nil {
			return nil, err
		}
		result = append(result, value.Conflict)
	}

	return result, nil
}

// RemovalRecords decodes the managers' removal records of a vault.
func (*Decoder) RemovalRecords(rows []sqlc.VaultRemovalRecord) ([]vault.RemovalRecord, error) {
	result := make([]vault.RemovalRecord, 0, len(rows))

	for _, row := range rows {
		err := errors.Join(storedHash(row.PreviousVaultHash, "previous hash"),
			storedHash(row.RemovingVaultHash, "removing hash"))
		if err != nil {
			return nil, werr.Wrapf(err, "decoding removal record")
		}

		result = append(result, vault.RemovalRecord{
			PreviousVaultHash: row.PreviousVaultHash, RemovingVaultHash: row.RemovingVaultHash,
			RecordedAt: pgconv.UTC(row.RecordedAt),
		})
	}

	return result, nil
}

// HashOnly decodes the node's acceptances of versions known only by hash.
func (*Decoder) HashOnly(rows []sqlc.VaultHashOnlyAcceptance) ([]vault.HashOnly, error) {
	result := make([]vault.HashOnly, 0, len(rows))

	for _, row := range rows {
		err := storedHash(row.VaultHash, "vault hash")
		if err != nil {
			return nil, err
		}

		value := vault.HashOnly{VaultHash: row.VaultHash, Sequence: null.Null[uint64]{}}

		if row.Sequence.Valid {
			sequence, sequenceErr := storedSequence(row.Sequence.Int64, 1)
			if sequenceErr != nil {
				return nil, sequenceErr
			}

			value.Sequence = null.From(sequence)
		}

		result = append(result, value)
	}

	return result, nil
}

// heldEntries decodes the entries of a held lineage, each a version of the
// vault the lineage is held for.
func heldEntries(elems [][]byte, row sqlc.VaultPendingLineage) ([]artifacts.LineageEntry, error) {
	entries := make([]artifacts.LineageEntry, 0, len(elems))

	for _, raw := range elems {
		entry, err := artifacts.DecodeLineageEntry(raw)
		if err != nil {
			return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding held lineage entry")
		}

		if entry.Manifest.VaultID != row.VaultID {
			return nil, werr.Wrapf(errorz.StorageFailure, "held lineage holds a version of another vault")
		}

		entries = append(entries, *entry)
	}

	return entries, nil
}

// HeldLineage decodes a held lineage: a non-empty list of entries whose last
// one is the version the row names.
func (*Decoder) HeldLineage(row sqlc.VaultPendingLineage) ([]artifacts.LineageEntry, error) {
	dec, err := canonical.NewDecoder(bytes.Clone(row.LineageCanonical))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding held lineage")
	}

	elems, err := dec.Repeated()
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding held lineage entries")
	}

	err = dec.Finish()
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "finishing held lineage")
	}

	if len(elems) == 0 || len(elems) > artifacts.MaxLineageLength {
		return nil, werr.Wrapf(errorz.StorageFailure, "held lineage holds %d entries", len(elems))
	}

	entries, err := heldEntries(elems, row)
	if err != nil {
		return nil, err
	}

	if entries[len(entries)-1].Manifest.Hash() != row.LastVaultHash {
		return nil, werr.Wrapf(errorz.StorageFailure, "held lineage does not end at the version it is held for")
	}

	return entries, nil
}
