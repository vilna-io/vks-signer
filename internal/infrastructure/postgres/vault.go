package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type VaultRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder

	// victimLocked runs once a joining vault chosen for eviction is locked,
	// before the eviction checks it again. Nil outside the tests that need to
	// commit a decision in that interval.
	victimLocked func(vaultID ids.VaultID)
}

func NewVaultRepo(handle Handle) *VaultRepo {
	return &VaultRepo{
		Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New(), victimLocked: nil,
	}
}

// Insert adopts a vault manifest as a fresh invitation and reports whether it
// inserted a row. False means a row already holds the vault id or the vault
// hash; a Hub re-announcing the very same manifest is an ordinary event, and
// the caller reads the row back to tell it from a reuse.
func (r *VaultRepo) Insert(ctx context.Context, value *vault.Vault) (bool, error) {
	params, err := r.encoder.VaultInsert(value)
	if err != nil {
		return false, werr.Wrapf(err, "encoding vault")
	}

	_, err = r.sql.VaultInsert(ctx, r.Client(ctx), params)

	created, err := inserted(err)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting vault")
	}

	return created, nil
}

func (r *VaultRepo) GetByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	row, found, err := lookup(r.sql.VaultFindByVaultID(ctx, r.Client(ctx), vaultID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, true, nil
}

func (r *VaultRepo) GetByVaultHash(ctx context.Context, vaultHash string) (*vault.Vault, bool, error) {
	row, found, err := lookup(r.sql.VaultFindByVaultHash(ctx, r.Client(ctx), vaultHash))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault by hash")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, true, nil
}

func (r *VaultRepo) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	client := r.TxClient(ctx)
	row, found, err := lookup(r.sql.VaultGetLockByVaultID(ctx, client, vaultID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking vault")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, true, nil
}

func (r *VaultRepo) UpdateDecision(ctx context.Context, value *vault.Vault) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.VaultUpdateDecision(ctx, client, r.encoder.VaultDecision(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating vault decision")
	}

	return affected, nil
}

// SelectAll pages the state-filtered collection.
func (r *VaultRepo) SelectAll(
	ctx context.Context,
	pager paging.PagerSQL,
	states ...vault.State,
) ([]*vault.Vault, error) {
	rows, err := r.sql.VaultSelectAll(ctx, r.Client(ctx), sqlc.VaultSelectAllParams{
		States:  stateNames(states),
		OrderBy: pager.Field(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing vaults")
	}

	stored, err := r.decoder.Vaults(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vaults")
	}

	return stored, nil
}

func (r *VaultRepo) Count(ctx context.Context, states ...vault.State) (int64, error) {
	count, err := r.sql.VaultCount(
		ctx,
		r.Client(ctx),
		stateNames(states),
	)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting vaults")
	}

	return count, nil
}

// ExpireSweep retires up to limit invitations whose window elapsed without a
// manager decision, the longest overdue first, and reports how many it retired:
// a full batch means more may be due. It runs on the plain client, not a
// caller's transaction: the sweep is a background repair, nothing downstream
// reads the rows it touched inside the same transaction, and rows another
// transaction holds are left for the next call.
func (r *VaultRepo) ExpireSweep(ctx context.Context, now time.Time, limit int32) (int64, error) {
	affected, err := r.sql.VaultExpireSweep(ctx, r.Client(ctx), sqlc.VaultExpireSweepParams{
		Now:        pgconv.Timestamptz(now),
		BatchLimit: int64(limit),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "expiring vault invitations")
	}

	return affected, nil
}

// RestoredVaults lists the vaults marked as restored from a backup, but those
// the node gave up its seat in.
func (r *VaultRepo) RestoredVaults(ctx context.Context) ([]ids.VaultID, error) {
	rows, err := r.sql.VaultSelectRestored(ctx, r.Client(ctx))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing restored vaults")
	}

	vaultIDs := make([]ids.VaultID, 0, len(rows))
	for _, row := range rows {
		vaultIDs = append(vaultIDs, ids.VaultID(row))
	}

	return vaultIDs, nil
}

// AdvanceFinal moves the node's chain of a vault one version deeper, onto the
// final version stored at sequence. Zero rows: the vault is not on the node's
// chain, its chain does not end one version short of sequence, or no final
// version is stored there.
func (r *VaultRepo) AdvanceFinal(
	ctx context.Context,
	vaultID ids.VaultID,
	sequence uint64,
	changedAt time.Time,
) (int64, error) {
	client := r.TxClient(ctx)

	depth, err := r.encoder.Sequence(sequence)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding vault depth")
	}

	affected, err := r.sql.VaultAdvanceFinal(ctx, client, sqlc.VaultAdvanceFinalParams{
		Sequence: depth, UpdatedAt: pgconv.Timestamptz(changedAt), VaultID: vaultID.UUID(),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "advancing vault chain")
	}

	return affected, nil
}

// JoinChain makes a joining vault joined at the depth of its proposal that
// became final, state and depth in one statement. Zero rows: the vault is not
// joining, already holds a depth, has no final version at sequence or no
// invitation carrying the managers' unrevoked acceptance.
func (r *VaultRepo) JoinChain(
	ctx context.Context,
	vaultID ids.VaultID,
	sequence uint64,
	changedAt time.Time,
) (int64, error) {
	client := r.TxClient(ctx)

	depth, err := r.encoder.Sequence(sequence)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding vault depth")
	}

	affected, err := r.sql.VaultJoinChain(ctx, client, sqlc.VaultJoinChainParams{
		Sequence: depth, UpdatedAt: pgconv.Timestamptz(changedAt), VaultID: vaultID.UUID(),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "joining vault chain")
	}

	return affected, nil
}

// InsertJoining creates the row of a vault this node joins through a later
// version, holding the first version of the lineage that leads to it and,
// when that version names seats, its root entry. False: a row holds the
// vault id or hash already; the caller locks and reloads it.
func (r *VaultRepo) InsertJoining(ctx context.Context, v *vault.Vault) (bool, error) {
	client := r.TxClient(ctx)

	if v == nil || v.State != vault.StateJoining {
		return false, werr.Wrapf(errorz.StorageFailure, "a vault is joined as a joining row")
	}

	params, err := r.encoder.VaultInsert(v)
	if err != nil {
		return false, werr.Wrapf(err, "encoding joining vault")
	}

	_, err = r.sql.VaultInsert(ctx, client, params)

	created, err := inserted(err)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting joining vault")
	}

	return created, nil
}

// MakeRoomForJoining keeps the joining vaults with no decision of either
// kind below vault.MaxUndecidedJoining: while at or above the bound it
// deletes the oldest created ones whole (invitations, versions, held lineage
// and row), passing over a vault another transaction holds and one that may
// no longer go once locked. It reports whether there is room for one more.
// Writers of this bound are ordered by its own lock.
func (r *VaultRepo) MakeRoomForJoining(ctx context.Context) (bool, error) {
	client := r.TxClient(ctx)

	err := lockBound(ctx, r.sql, client, joiningBoundLockKey)
	if err != nil {
		return false, err
	}

	return r.evictJoiningBelowBound(ctx, client)
}

// ReplaceJoiningRoot gives a joining vault whose managers decided nothing a
// different first version, the manifest of root, in one statement; the row's
// root entry becomes root when that version names seats and none otherwise.
// It deletes what rested on the
// one it held: every lineage entry, and every proposal the node rejected on
// its own with its invitation. It does so only once every such rejection may
// be forgotten at changedAt (vault.OwnRejectionForgettable, the cutoff the
// eviction statements use); the caller gives up the undecided proposals
// first. Zero rows: the vault is not joining, holds this root already, a
// manager decided on one of its invitations, or the node must still remember
// a rejection of its own there.
func (r *VaultRepo) ReplaceJoiningRoot(
	ctx context.Context,
	vaultID ids.VaultID,
	root artifacts.LineageEntry,
	changedAt time.Time,
) (int64, error) {
	client := r.TxClient(ctx)

	params, err := r.encoder.JoiningRoot(vaultID, root, changedAt)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding joining vault root")
	}

	affected, err := r.sql.VaultReplaceJoiningRoot(ctx, client, params)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "replacing joining vault root")
	}

	return affected, nil
}

// SetRootEntry stores entry, the vault's first version with the
// acceptances of every participant, when the row holds none yet and the
// vault is one the node takes part in: accepted by its managers, or joined
// through a later version. The caller passes an entry of a lineage it
// verified. In any other state (an invitation still open, rejected or
// expired, a joining row, which takes its entry with its first version) the
// call stores nothing and is no error, and so is a later entry of the same
// first version, whatever its bytes. A first version of the first layout
// carries no acceptances: such an entry is never stored, and the call is a
// no-op for it without reading the row. Otherwise an entry of another first
// version than the row's, or of a vault with no row, is a storage failure
// and writes nothing.
func (r *VaultRepo) SetRootEntry(
	ctx context.Context,
	vaultID ids.VaultID,
	entry artifacts.LineageEntry,
	changedAt time.Time,
) error {
	client := r.TxClient(ctx)

	if entry.Manifest.Version != artifacts.VaultManifestVersion2 {
		return nil
	}

	params, err := r.encoder.RootEntry(vaultID, entry, changedAt)
	if err != nil {
		return werr.Wrapf(err, "encoding vault root entry")
	}

	rowHash, found, err := lookup(r.sql.VaultSetRootEntry(ctx, client, params))
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing vault root entry")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "storing the root entry of a vault with no row")
	}

	if rowHash != params.VaultHash {
		return werr.Wrapf(errorz.StorageFailure, "the root entry is not the vault's first version")
	}

	return nil
}

// SetMembership records whether the node still holds a seat in the vault. A
// seat given up is not taken back: zero rows then, and when nothing changes.
func (r *VaultRepo) SetMembership(
	ctx context.Context,
	vaultID ids.VaultID,
	membership vault.Membership,
	changedAt time.Time,
) (int64, error) {
	client := r.TxClient(ctx)

	if !membership.IsValid() {
		return 0, werr.Wrapf(errorz.StorageFailure, "membership %q is not declared", membership)
	}

	affected, err := r.sql.VaultSetMembership(ctx, client, sqlc.VaultSetMembershipParams{
		Membership: string(membership), UpdatedAt: pgconv.Timestamptz(changedAt), VaultID: vaultID.UUID(),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording vault membership")
	}

	return affected, nil
}

// SetRestoredFromBackup marks or clears a vault as restored from a backup.
// Zero rows when nothing changes.
func (r *VaultRepo) SetRestoredFromBackup(
	ctx context.Context,
	vaultID ids.VaultID,
	marked bool,
	changedAt time.Time,
) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultSetRestoredFromBackup(ctx, client, sqlc.VaultSetRestoredFromBackupParams{
		RestoredFromBackup: marked, UpdatedAt: pgconv.Timestamptz(changedAt), VaultID: vaultID.UUID(),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording vault restore mark")
	}

	return affected, nil
}

// evictJoiningBelowBound deletes undecided joining vaults until fewer than
// the bound remain, and reports whether that was reached. Each pass deletes
// a vault or adds one to the kept ones, which are not chosen again, so the
// loop ends.
func (r *VaultRepo) evictJoiningBelowBound(ctx context.Context, client sqlc.DBTX) (bool, error) {
	tried := []string{}

	for {
		count, err := r.sql.VaultCountUndecidedJoining(ctx, client)
		if err != nil {
			return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting undecided joining vaults")
		}
		if count < vault.MaxUndecidedJoining {
			return true, nil
		}

		chosen, evicted, err := r.evictUndecidedJoining(ctx, client, tried)
		if err != nil || chosen == uuid.Nil {
			return false, err
		}
		if !evicted {
			// A candidate tried and kept stays row-locked until the unit ends.
			tried = append(tried, chosen.String())
		}
	}
}

// evictUndecidedJoining chooses the oldest created joining vault with no
// decision of either kind that no other transaction holds and that is not
// among tried, and deletes it whole after checking again under its lock that
// it may still go. It returns the chosen vault (uuid.Nil when none could be
// chosen) and whether it was deleted.
func (r *VaultRepo) evictUndecidedJoining(
	ctx context.Context,
	client sqlc.DBTX,
	tried []string,
) (uuid.UUID, bool, error) {
	victim, found, err := lookup(r.sql.VaultUndecidedJoiningVictim(ctx, client, tried))
	if err != nil {
		return uuid.Nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "choosing joining vault to evict")
	}
	if !found {
		return uuid.Nil, false, nil
	}

	if r.victimLocked != nil {
		r.victimLocked(ids.VaultID(victim))
	}

	deleted, err := r.sql.VaultDeleteUndecidedJoining(ctx, client, victim)
	if err != nil {
		return uuid.Nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "evicting joining vault")
	}

	return victim, deleted == 1, nil
}
