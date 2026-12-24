package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// VaultVersionRepo keeps the later versions of vaults, their invitations and
// what the node remembers about each vault.
//
// A hub this node does not trust decides what arrives, so every table it
// feeds is bounded, and the bound is kept by the transaction that inserts:
// the caller makes room (MakeRoomOnPredecessor, MakeRoomForOwnRejection,
// MakeRoomForNewcomerRejection, VaultRepo.MakeRoomForJoining) before it
// stores. Eviction only ever removes a row no decision protects.
//
// Every method that writes runs inside the caller's unit, after the caller
// locked the vault row (VaultRepo.GetLockByVaultID); the methods that make
// room across vaults lock the vault they evict from themselves, and the held
// lineages lock nothing beyond their own rows. Statements run under the role
// that holds the privilege: the managers' decisions, revocations, removal
// records and the participants of a version the managers accepted under the
// API's role, everything else under the signer process's.
type VaultVersionRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder

	// victimLocked runs once a vault chosen for eviction is locked, before
	// the eviction checks it again. Nil outside the tests that need to
	// commit a decision in that interval.
	victimLocked func(vaultID ids.VaultID)
}

// ErrHeldLineageBusy is returned, wrapped, by HoldLineage when another unit
// holds the lineage already held for the vault, which it is deleting. Nothing
// is held; the lineage may be held again once that unit has ended. It is the
// domain's sentinel, so the application layer recognises it.
var ErrHeldLineageBusy = vault.ErrHeldLineageBusy

// ErrUndecodableMemory is returned, wrapped, by LoadMemory for a row it read
// and could not decode. It is the domain's sentinel.
var ErrUndecodableMemory = vault.ErrUndecodableMemory

// ErrLineageEntryAlreadyStored is returned, wrapped, by UpsertProvisional
// when an entry of the lineage is already stored as a version of its own (a
// proposal, a final version, anything but a lineage entry of this vault).
// Nothing is stored then: an entry is never written over such a row. It is
// the domain's sentinel, so the application layer recognises it.
var ErrLineageEntryAlreadyStored = vault.ErrLineageEntryStored

func NewVaultVersionRepo(handle Handle) *VaultVersionRepo {
	return &VaultVersionRepo{
		Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New(), victimLocked: nil,
	}
}

// LoadMemory reads everything the node knows about one vault. It reads
// several tables, so it runs inside a unit: after the vault lock for a
// writer, in a consistent read for a reader. No vault row is a Memory with a
// nil Vault. A row it read and cannot decode is ErrUndecodableMemory; a
// statement that failed is not.
func (r *VaultVersionRepo) LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error) {
	client := r.TxClient(ctx)

	var memory vault.Memory

	row, found, err := lookup(r.sql.VaultFindByVaultID(ctx, client, vaultID.UUID()))
	if err != nil {
		return memory, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading vault for its memory")
	}

	if found {
		memory.Vault, err = r.decoder.Vault(row)
		if err != nil {
			return memory, werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableMemory, err),
				"decoding vault for its memory")
		}
	}

	versions, err := r.sql.VaultVersionSelectByVault(ctx, client, vaultID.UUID())
	if err != nil {
		return memory, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading vault versions")
	}

	memory.Versions, err = r.decoder.Versions(versions)
	if err != nil {
		return memory, werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableMemory, err),
			"decoding vault versions")
	}

	memory.Chain = chainOf(memory.Vault, memory.Versions)

	invitations, err := r.sql.VaultInvitationSelectByVault(ctx, client, vaultID.UUID())
	if err != nil {
		return memory, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading vault invitations")
	}

	memory.Invitations, err = r.decoder.Invitations(invitations)
	if err != nil {
		return memory, werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableMemory, err),
			"decoding vault invitations")
	}

	err = r.loadRemembered(ctx, client, vaultID, &memory)
	if err != nil {
		return memory, err
	}

	return memory, nil
}

// chainOf lists the node's chain as storage holds it: the first version and
// every final version by depth. Memory.CurrentFinal judges whether it is
// unbroken; nothing here repairs it.
func chainOf(row *vault.Vault, versions []vault.Version) []vault.Version {
	zero, onChain := vault.VersionZero(row)
	if !onChain {
		return nil
	}

	chain := []vault.Version{zero}

	for _, version := range versions {
		if version.Status == vault.VersionStatusFinal {
			chain = append(chain, version)
		}
	}

	return chain
}

// Chain reads the node's chain of final versions of a vault as storage holds
// it (chainOf): its first version at index 0, every later final version by
// depth. A vault the node holds no row of, or one not on its chain, has
// none. It reads outside a unit: a version that became final stays final, so
// two statements read apart never show the node a version it did not make
// final.
func (r *VaultVersionRepo) Chain(ctx context.Context, vaultID ids.VaultID) ([]vault.Version, error) {
	row, found, err := lookup(r.sql.VaultFindByVaultID(ctx, r.Client(ctx), vaultID.UUID()))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault for its chain")
	}

	if !found {
		return nil, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault for its chain")
	}

	rows, err := r.sql.VaultVersionSelectByVault(ctx, r.Client(ctx), vaultID.UUID())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading vault versions for the chain")
	}

	versions, err := r.decoder.Versions(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault versions for the chain")
	}

	return chainOf(stored, versions), nil
}

// VersionByHash reads one version: a later version from its own row, the
// first version from the vault row.
func (r *VaultVersionRepo) VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error) {
	var none vault.Version

	row, found, err := lookup(r.sql.VaultVersionFindByHash(ctx, r.Client(ctx), vaultHash))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault version")
	}

	if found {
		version, decodeErr := r.decoder.Version(row)
		if decodeErr != nil {
			return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, decodeErr), "decoding vault version")
		}

		return version, true, nil
	}

	first, found, err := lookup(r.sql.VaultFindByVaultHash(ctx, r.Client(ctx), vaultHash))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting first vault version")
	}
	if !found {
		return none, false, nil
	}

	stored, err := r.decoder.Vault(first)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding first vault version")
	}

	zero, _ := vault.VersionZero(stored)

	return zero, true, nil
}

// CurrentFinal reads the node's current final version of a vault: the first
// version while the chain reaches no further, the final version at the depth
// the vault row records otherwise. False when the vault is not on the node's
// chain, or its row names a depth with no final version stored.
func (r *VaultVersionRepo) CurrentFinal(ctx context.Context, vaultID ids.VaultID) (vault.Version, bool, error) {
	var none vault.Version

	row, found, err := lookup(r.sql.VaultFindByVaultID(ctx, r.Client(ctx), vaultID.UUID()))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault")
	}
	if !found {
		return none, false, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	zero, onChain := vault.VersionZero(stored)
	if !onChain {
		return none, false, nil
	}
	if stored.FinalSequence == 0 {
		return zero, stored.State == vault.StateAccepted, nil
	}

	final, found, err := lookup(r.sql.VaultVersionFindFinalAt(ctx, r.Client(ctx), sqlc.VaultVersionFindFinalAtParams{
		VaultID: vaultID.UUID(), Sequence: postgresInt64(stored.FinalSequence),
	}))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting current final version")
	}
	if !found {
		return none, false, nil
	}

	version, err := r.decoder.Version(final)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding current final version")
	}

	return version, true, nil
}

// InsertVersion stores a later version. A hash already stored is a storage
// failure: the caller reads the version before it stores one.
func (r *VaultVersionRepo) InsertVersion(ctx context.Context, v vault.Version) error {
	client := r.TxClient(ctx)

	params, err := r.encoder.VersionInsert(v)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding vault version")
	}

	err = r.sql.VaultVersionInsert(ctx, client, params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting vault version")
	}

	return nil
}

// SetVersionStatus moves a stored version of vaultID and reports whether it
// moved. A final version and a withdrawn version never move; a provisional
// row loses the proposal it named. A version of another vault never moves.
func (r *VaultVersionRepo) SetVersionStatus(
	ctx context.Context,
	vaultID ids.VaultID,
	vaultHash string,
	status vault.VersionStatus,
	cause null.Null[vault.WithdrawalCause],
	entry *artifacts.LineageEntry,
	changedAt time.Time,
) (int64, error) {
	client := r.TxClient(ctx)

	params, err := r.encoder.VersionStatus(vaultID, vaultHash, status, cause, entry, changedAt)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding vault version status")
	}

	affected, err := r.sql.VaultVersionUpdateStatus(ctx, client, params)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating vault version status")
	}

	return affected, nil
}

// HashesOfOtherVaults reports which of the hashes name a version of another
// vault than vaultID: one stored as a later version of it, or its first
// version. One read for every hash, locking nothing of the other vaults.
func (r *VaultVersionRepo) HashesOfOtherVaults(
	ctx context.Context, vaultID ids.VaultID, hashes []string,
) ([]string, error) {
	if len(hashes) == 0 {
		return nil, nil
	}

	others, err := r.sql.VaultVersionHashesOfOtherVaults(ctx, r.Client(ctx),
		sqlc.VaultVersionHashesOfOtherVaultsParams{VaultHashes: hashes, VaultID: vaultID.UUID()})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the hashes of other vaults")
	}

	return others, nil
}

// MakeRoomOnPredecessor keeps the versions of one previous version that carry
// no decision of either kind below vault.MaxUndecidedPerPredecessor: while at
// or above the bound it evicts the oldest received one, with its invitation,
// that no removal record names. It reports whether there is room for one more.
func (r *VaultVersionRepo) MakeRoomOnPredecessor(
	ctx context.Context,
	vaultID ids.VaultID,
	previous string,
) (bool, error) {
	client := r.TxClient(ctx)

	// Each pass deletes one row or ends the loop, so the loop ends.
	for {
		evicted, err := r.sql.VaultVersionEvictOldestUndecided(ctx, client, sqlc.VaultVersionEvictOldestUndecidedParams{
			VaultID: vaultID.UUID(), Previous: previous, Bound: vault.MaxUndecidedPerPredecessor,
		})
		if err != nil {
			return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "evicting undecided vault version")
		}
		if evicted == 0 {
			break
		}
	}

	count, err := r.sql.VaultVersionCountUndecided(ctx, client, sqlc.VaultVersionCountUndecidedParams{
		VaultID: vaultID.UUID(), Previous: previous,
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting undecided vault versions")
	}

	return count < vault.MaxUndecidedPerPredecessor, nil
}

// MakeRoomForOwnRejection keeps the versions of one previous version that
// the node itself rejected below vault.MaxOwnRejectionsPerPredecessor: while
// at or above the bound it evicts the oldest received one whose deadline and
// rejection both lie at least vault.OwnRejectionRetention before now, with
// its invitation.
// It reports whether the node may sign one more rejection there.
func (r *VaultVersionRepo) MakeRoomForOwnRejection(
	ctx context.Context,
	vaultID ids.VaultID,
	previous string,
	now time.Time,
) (bool, error) {
	client := r.TxClient(ctx)

	// Each pass deletes one row or ends the loop, so the loop ends.
	for {
		evicted, err := r.sql.VaultVersionEvictOldestOwnRejection(ctx, client,
			sqlc.VaultVersionEvictOldestOwnRejectionParams{
				VaultID: vaultID.UUID(), Previous: previous, Cutoff: pgconv.Timestamptz(retentionCutoff(now)),
				Bound: vault.MaxOwnRejectionsPerPredecessor,
			})
		if err != nil {
			return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "evicting own vault rejection")
		}
		if evicted == 0 {
			break
		}
	}

	count, err := r.sql.VaultVersionCountOwnRejections(ctx, client, sqlc.VaultVersionCountOwnRejectionsParams{
		VaultID: vaultID.UUID(), Previous: previous,
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting own vault rejections")
	}

	return count < vault.MaxOwnRejectionsPerPredecessor, nil
}

// retentionCutoff is the latest instant at which both a version's deadline
// and the node's rejection of it must lie for the rejection to be evictable.
func retentionCutoff(now time.Time) time.Time {
	return vault.RetentionCutoff(now)
}

// OwnRejectionSlot reports, without locking or deleting anything, whether
// MakeRoomForOwnRejection would find room for one more rejection of a version
// of previous in the vault. It is read before the node signs; the unit that
// stores the rejection makes the room under the vault lock and may still find
// none.
func (r *VaultVersionRepo) OwnRejectionSlot(
	ctx context.Context, vaultID ids.VaultID, previous string, now time.Time,
) (bool, error) {
	free, err := r.sql.VaultVersionOwnRejectionSlot(ctx, r.Client(ctx), sqlc.VaultVersionOwnRejectionSlotParams{
		VaultID: vaultID.UUID(), Previous: previous, Bound: vault.MaxOwnRejectionsPerPredecessor,
		Cutoff: pgconv.Timestamptz(retentionCutoff(now)),
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the own vault rejection budget")
	}

	return free, nil
}

// NewcomerRejectionSlot reports, without locking or deleting anything,
// whether MakeRoomForNewcomerRejection would find room for one more rejection
// of a proposal in a joining vault whose managers decided nothing, for the
// vault being rejected. Read before the node signs, like OwnRejectionSlot.
func (r *VaultVersionRepo) NewcomerRejectionSlot(
	ctx context.Context, rejecting ids.VaultID, now time.Time,
) (bool, error) {
	free, err := r.sql.VaultVersionNewcomerRejectionSlot(ctx, r.Client(ctx),
		sqlc.VaultVersionNewcomerRejectionSlotParams{
			Bound: vault.MaxRejectedNewcomerProposals, Rejecting: rejecting.UUID(),
			Cutoff: pgconv.Timestamptz(retentionCutoff(now)),
		})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the newcomer rejection budget")
	}

	return free, nil
}

// MakeRoomForNewcomerRejection keeps the proposals the node rejected on its
// own in joining vaults whose managers decided nothing below
// vault.MaxRejectedNewcomerProposals, counted per proposal across all such
// vaults. At the bound it evicts the oldest received one whose deadline and
// rejection both lie at least vault.OwnRejectionRetention before now, never
// one in the vault being rejected and never one in a vault another
// transaction holds; a vault left without a proposal is deleted whole. A
// proposal that may no longer go once its vault is locked is kept, and the
// next one is tried. It reports whether the node may sign one more such
// rejection. Writers of this bound are ordered by its own lock.
func (r *VaultVersionRepo) MakeRoomForNewcomerRejection(
	ctx context.Context,
	rejecting ids.VaultID,
	now time.Time,
) (bool, error) {
	client := r.TxClient(ctx)
	cutoff := pgconv.Timestamptz(retentionCutoff(now))

	err := lockBound(ctx, r.sql, client, newcomerRejectionBoundLockKey)
	if err != nil {
		return false, err
	}

	return r.evictNewcomerRejectionsBelowBound(ctx, client, rejecting, cutoff)
}

// DropProposal deletes an undecided proposal with its invitation: one with no
// decision of either kind that no removal record names. The lineage entries it
// used belong to the vault and stay until PruneProvisional.
func (r *VaultVersionRepo) DropProposal(ctx context.Context, vaultID ids.VaultID, proposalHash string) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultVersionDropProposal(ctx, client, sqlc.VaultVersionDropProposalParams{
		VaultID: vaultID.UUID(), VaultHash: proposalHash,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "dropping undecided proposal")
	}

	return affected, nil
}

// UpsertProvisional stores the later entries of the lineage that leads a
// joining node to proposalHash: an entry not stored yet is inserted, and one
// stored already as a lineage entry of this vault is reused and now names
// proposalHash as the newest proposal that uses it. An entry stored as
// anything else stores nothing at all: ErrLineageEntryAlreadyStored.
func (r *VaultVersionRepo) UpsertProvisional(
	ctx context.Context,
	vaultID ids.VaultID,
	entries []artifacts.LineageEntry,
	proposalHash string,
	changedAt time.Time,
) error {
	client := r.TxClient(ctx)

	hashes := make([]string, 0, len(entries))
	for _, entry := range entries {
		hashes = append(hashes, entry.Manifest.Hash())
	}

	stored, err := r.sql.VaultVersionCountStoredOtherwise(ctx, client, sqlc.VaultVersionCountStoredOtherwiseParams{
		VaultHashes: hashes, VaultID: vaultID.UUID(),
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "checking lineage entries")
	}
	if stored > 0 {
		return werr.Wrapf(ErrLineageEntryAlreadyStored, "storing lineage entries")
	}

	for _, entry := range entries {
		var params sqlc.VaultVersionUpsertProvisionalParams

		params, err = r.encoder.ProvisionalUpsert(vaultID, entry, proposalHash, changedAt)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding lineage entry")
		}

		err = r.sql.VaultVersionUpsertProvisional(ctx, client, params)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing lineage entry")
		}
	}

	return nil
}

// PruneProvisional deletes the lineage entries of a vault that no stored
// proposal reaches any more, and reports how many it deleted.
func (r *VaultVersionRepo) PruneProvisional(ctx context.Context, vaultID ids.VaultID) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultVersionPruneProvisional(ctx, client, vaultID.UUID())
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "pruning lineage entries")
	}

	return affected, nil
}

// InsertInvitation stores the invitation to a later version, undecided.
func (r *VaultVersionRepo) InsertInvitation(ctx context.Context, inv vault.Invitation) error {
	client := r.TxClient(ctx)

	params, err := r.encoder.InvitationInsert(inv)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding vault invitation")
	}

	err = r.sql.VaultInvitationInsert(ctx, client, params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting vault invitation")
	}

	return nil
}

// GetInvitation reads an invitation by its id: the invitation to a later
// version first, then the invitation to a vault's first version, whose id is
// the vault id. A vault row that is no invitation (joining, joined) is not
// found.
func (r *VaultVersionRepo) GetInvitation(ctx context.Context, id ids.InvitationID) (vault.Invitation, bool, error) {
	var none vault.Invitation

	row, found, err := lookup(r.sql.VaultInvitationFindByID(ctx, r.Client(ctx), id.UUID()))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault invitation")
	}

	if found {
		invitation, decodeErr := r.decoder.Invitation(row)
		if decodeErr != nil {
			return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, decodeErr), "decoding vault invitation")
		}

		return invitation, true, nil
	}

	first, found, err := lookup(r.sql.VaultFindByVaultID(ctx, r.Client(ctx), id.UUID()))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting first version invitation")
	}
	if !found {
		return none, false, nil
	}

	stored, err := r.decoder.Vault(first)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding first version invitation")
	}

	invitation, isInvitation := r.decoder.FirstVersionInvitation(stored)

	return invitation, isInvitation, nil
}

// InvitationByHash reads the invitation to a later version by the version's
// hash. The first version's invitation is the vault row, read through
// GetInvitation.
func (r *VaultVersionRepo) InvitationByHash(ctx context.Context, vaultHash string) (vault.Invitation, bool, error) {
	var none vault.Invitation

	row, found, err := lookup(r.sql.VaultInvitationFindByHash(ctx, r.Client(ctx), vaultHash))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault invitation by hash")
	}
	if !found {
		return none, false, nil
	}

	invitation, err := r.decoder.Invitation(row)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault invitation")
	}

	return invitation, true, nil
}

// SetManagerDecision records the managers' acceptance or rejection, once, on
// an invitation nobody decided whose deadline was not recorded as passed. Zero
// rows: the invitation was decided, rejected by the node or expired first.
func (r *VaultVersionRepo) SetManagerDecision(ctx context.Context, inv vault.Invitation) (int64, error) {
	client := r.TxClient(ctx)

	params, err := r.encoder.ManagerDecision(inv)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding manager decision")
	}

	affected, err := r.sql.VaultInvitationSetManagerDecision(ctx, client, params)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording manager decision")
	}

	return affected, nil
}

// SetRevocation records the managers' revocation of their acceptance, once.
// Zero rows: the invitation is not accepted, or was revoked already.
func (r *VaultVersionRepo) SetRevocation(ctx context.Context, inv vault.Invitation) (int64, error) {
	client := r.TxClient(ctx)

	params, err := r.encoder.Revocation(inv)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding revocation")
	}

	affected, err := r.sql.VaultInvitationSetRevocation(ctx, client, params)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording revocation")
	}

	return affected, nil
}

// SetNodeRejection records the node's own rejection, once, on an invitation
// of the invitation's vault nobody decided whose deadline was not recorded as
// passed.
func (r *VaultVersionRepo) SetNodeRejection(ctx context.Context, inv vault.Invitation) (int64, error) {
	client := r.TxClient(ctx)

	params, err := r.encoder.NodeRejection(inv)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding node rejection")
	}

	affected, err := r.sql.VaultInvitationSetNodeRejection(ctx, client, params)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording node rejection")
	}

	return affected, nil
}

// MarkExpired records that the deadline of a version of the vault passed
// with no decision. Zero rows: the invitation was decided or expired first.
func (r *VaultVersionRepo) MarkExpired(
	ctx context.Context, vaultID ids.VaultID, vaultHash string, changedAt time.Time,
) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultInvitationMarkExpired(ctx, client, sqlc.VaultInvitationMarkExpiredParams{
		At: pgconv.Timestamptz(changedAt), VaultID: vaultID.UUID(), VaultHash: vaultHash,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "marking vault invitation expired")
	}

	return affected, nil
}

// RecordExpiryNotice keeps the first notice that a version of the vault
// expired.
func (r *VaultVersionRepo) RecordExpiryNotice(
	ctx context.Context,
	vaultID ids.VaultID,
	vaultHash string,
	n vault.ExpiryNotice,
) (int64, error) {
	client := r.TxClient(ctx)

	params, err := r.encoder.ExpiryNotice(vaultID, vaultHash, n)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding expiry notice")
	}

	affected, err := r.sql.VaultInvitationRecordExpiryNotice(ctx, client, params)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording expiry notice")
	}

	return affected, nil
}

// DueInvitations lists up to limit invitations still pending whose deadline
// has come, received before it, outside the vaults marked as restored and the
// vaults this node gave up its seat in, the longest overdue first. A joining
// vault's invitation is due like any other.
func (r *VaultVersionRepo) DueInvitations(ctx context.Context, now time.Time, limit int32) ([]vault.Invitation, error) {
	rows, err := r.sql.VaultInvitationSelectDue(ctx, r.Client(ctx), sqlc.VaultInvitationSelectDueParams{
		Now: pgconv.Timestamptz(now), BatchLimit: int64(limit),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing due vault invitations")
	}

	invitations, err := r.decoder.Invitations(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding due vault invitations")
	}

	return invitations, nil
}

// ExpireUnsignable records as expired, with no decision, up to limit
// invitations still pending past their deadline in the vaults marked as
// restored and the vaults this node gave up its seat in, where the node signs
// nothing, and reports how many: a full batch means more may be due.
func (r *VaultVersionRepo) ExpireUnsignable(ctx context.Context, now time.Time, limit int32) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultInvitationExpireUnsignable(ctx, client,
		sqlc.VaultInvitationExpireUnsignableParams{Now: pgconv.Timestamptz(now), BatchLimit: int64(limit)})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "expiring unsignable vault invitations")
	}

	return affected, nil
}

// invitationOrder is the sort set of the managers' invitation list.
//
//nolint:gochecknoglobals // a closed vocabulary of one statement, read-only.
var invitationOrder = map[string]bool{"received_at": true, "expires_at": true}

// SelectInvitations pages the managers' invitation list across the first
// versions of vaults and the later versions' invitations, narrowed by query
// (the shown states, an invitation id, a vault, a kind) and ordered by
// received_at or expires_at, either way, with the invitation id and then the
// kind breaking ties. One statement holds both kinds, so a page boundary
// falls in one place for both.
func (r *VaultVersionRepo) SelectInvitations(
	ctx context.Context,
	pager paging.PagerSQL,
	query vault.InvitationQuery,
) ([]vault.InvitationRow, error) {
	if !invitationOrder[pager.Field()] {
		return nil, werr.Wrapf(errorz.StorageFailure, "invitations cannot be ordered by %q", pager.Field())
	}

	narrowing := narrowingOf(query)

	rows, err := r.sql.InvitationSelectShown(ctx, r.Client(ctx), sqlc.InvitationSelectShownParams{
		States: stateNames(query.Shown), InvitationIds: narrowing.invitationIDs, VaultIds: narrowing.vaultIDs,
		Kinds: narrowing.kinds, Now: pgconv.Timestamptz(query.Now),
		OrderBy: pager.Field(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing invitations")
	}

	invitations, err := r.decoder.InvitationRows(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding invitations")
	}

	return invitations, nil
}

// CountInvitations counts the managers' invitation list under the same query.
func (r *VaultVersionRepo) CountInvitations(ctx context.Context, query vault.InvitationQuery) (int64, error) {
	narrowing := narrowingOf(query)

	count, err := r.sql.InvitationCountShown(ctx, r.Client(ctx), sqlc.InvitationCountShownParams{
		States: stateNames(query.Shown), InvitationIds: narrowing.invitationIDs, VaultIds: narrowing.vaultIDs,
		Kinds: narrowing.kinds, Now: pgconv.Timestamptz(query.Now),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting invitations")
	}

	return count, nil
}

// invitationNarrowing is the optional parts of a query as the arrays the
// statements bind, identifiers as text the statements cast back: an empty
// array narrows nothing.
type invitationNarrowing struct {
	invitationIDs, vaultIDs, kinds []string
}

func narrowingOf(query vault.InvitationQuery) invitationNarrowing {
	narrowing := invitationNarrowing{invitationIDs: []string{}, vaultIDs: []string{}, kinds: []string{}}

	if id, ok := query.InvitationID.Get(); ok {
		narrowing.invitationIDs = append(narrowing.invitationIDs, id.UUID().String())
	}

	if id, ok := query.VaultID.Get(); ok {
		narrowing.vaultIDs = append(narrowing.vaultIDs, id.UUID().String())
	}

	if kind, ok := query.Kind.Get(); ok {
		narrowing.kinds = append(narrowing.kinds, string(kind))
	}

	return narrowing
}

// RemovalOffers lists the stored versions of a vault that remove this node
// and are offered for its managers to confirm.
func (r *VaultVersionRepo) RemovalOffers(ctx context.Context, vaultID ids.VaultID) ([]vault.Version, error) {
	rows, err := r.sql.VaultVersionSelectRemovalOffers(ctx, r.Client(ctx), vaultID.UUID())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing removal offers")
	}

	versions, err := r.decoder.Versions(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding removal offers")
	}

	return versions, nil
}

// evictNewcomerRejectionsBelowBound evicts newcomer rejections until fewer
// than the bound remain, and reports whether that was reached. Each pass
// deletes a proposal or adds one to the kept ones, which are not chosen
// again, so the loop ends.
func (r *VaultVersionRepo) evictNewcomerRejectionsBelowBound(
	ctx context.Context,
	client sqlc.DBTX,
	rejecting ids.VaultID,
	cutoff pgtype.Timestamptz,
) (bool, error) {
	tried := []string{}

	for {
		count, err := r.sql.VaultVersionCountNewcomerRejections(ctx, client)
		if err != nil {
			return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting newcomer rejections")
		}
		if count < vault.MaxRejectedNewcomerProposals {
			return true, nil
		}

		chosen, evicted, err := r.evictNewcomerRejection(ctx, client, rejecting, tried, cutoff)
		if err != nil || chosen == "" {
			return false, err
		}
		if !evicted {
			// A candidate tried and kept stays row-locked until the unit ends.
			tried = append(tried, chosen)
		}
	}
}

// evictNewcomerRejection chooses the oldest evictable proposal outside the
// vault being rejected and not among tried, and locks its vault. It deletes
// the proposal with its invitation after checking again under that lock that
// it may still go, prunes the vault's lineage entries and deletes the vault
// whole once it holds no proposal. It returns the chosen proposal ("" when
// none could be chosen) and whether it was deleted.
func (r *VaultVersionRepo) evictNewcomerRejection(
	ctx context.Context,
	client sqlc.DBTX,
	rejecting ids.VaultID,
	tried []string,
	cutoff pgtype.Timestamptz,
) (string, bool, error) {
	victim, found, err := lookup(r.sql.VaultVersionNewcomerRejectionVictim(ctx, client,
		sqlc.VaultVersionNewcomerRejectionVictimParams{Rejecting: rejecting.UUID(), Tried: tried, Cutoff: cutoff}))
	if err != nil {
		return "", false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "choosing newcomer rejection to evict")
	}
	if !found {
		return "", false, nil
	}

	if r.victimLocked != nil {
		r.victimLocked(ids.VaultID(victim.VaultID))
	}

	deleted, err := r.sql.VaultVersionEvictNewcomerRejection(ctx, client, sqlc.VaultVersionEvictNewcomerRejectionParams{
		VaultID: victim.VaultID, VaultHash: victim.VaultHash, Cutoff: cutoff,
	})
	if err != nil {
		return "", false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "evicting newcomer rejection")
	}
	if deleted == 0 {
		return victim.VaultHash, false, nil
	}

	return victim.VaultHash, true, r.dropEmptiedJoining(ctx, client, ids.VaultID(victim.VaultID))
}

// dropEmptiedJoining prunes the lineage entries of a joining vault an
// eviction took a proposal from, and deletes the vault whole once it holds no
// proposal.
func (r *VaultVersionRepo) dropEmptiedJoining(ctx context.Context, client sqlc.DBTX, vaultID ids.VaultID) error {
	_, err := r.sql.VaultVersionPruneProvisional(ctx, client, vaultID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "pruning lineage entries after eviction")
	}

	proposals, err := r.sql.VaultVersionCountProposals(ctx, client, vaultID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting proposals after eviction")
	}

	if proposals == 0 {
		_, err = r.sql.VaultDeleteUndecidedJoining(ctx, client, vaultID.UUID())
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting joining vault left empty")
		}
	}

	return nil
}
