package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// SettingsRepo persists the manager-owned settings singleton. The row's two
// halves have different writers (the column grants on settings): this
// adapter exposes each half through its own method, so no caller can hold the
// privileges of the other process.
type SettingsRepo struct {
	Handle

	sql *sqlc.Queries
}

func NewSettingsRepo(handle Handle) *SettingsRepo {
	return &SettingsRepo{Handle: handle, sql: sqlc.New()}
}

// Get reports the settings singleton, or false while this signer has
// never been named — the state the pairing precondition refuses.
func (r *SettingsRepo) Get(ctx context.Context) (*domainsettings.Settings, bool, error) {
	row, found, err := lookup(r.sql.SettingsFind(ctx, r.Client(ctx)))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting signer settings")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := decodeSettings(row)
	if err != nil {
		return nil, false, err
	}

	return stored, true, nil
}

// GetLockBySingleton reports the settings singleton under its row lock, or false
// while this signer has never been named.
//
// It exists for account admission by key generation and for nothing else: the
// ceiling and the one-unfinished-account-per-vault rule are both read-then-insert
// decisions, and this lock is what makes them a serialization rather than
// snapshots that each said yes. A unit that takes the vault row lock takes it
// before this one. It must be called inside a transaction; calling it outside
// one panics.
func (r *SettingsRepo) GetLockBySingleton(ctx context.Context) (*domainsettings.Settings, bool, error) {
	client := r.TxClient(ctx)

	row, found, err := lookup(r.sql.SettingsLock(ctx, client))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking signer settings")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := decodeSettings(row)
	if err != nil {
		return nil, false, err
	}

	return stored, true, nil
}

// SetName upserts the name half: the first call creates the row with the
// account limit a fresh row carries, every later call renames in place and
// leaves the limit as it stands. name arrives as the parsed domain type, so a
// value the row's own CHECK would refuse cannot cross this seam.
func (r *SettingsRepo) SetName(ctx context.Context, name domainsettings.Name, now time.Time) error {
	err := r.sql.SettingsUpsertName(ctx, r.Client(ctx), sqlc.SettingsUpsertNameParams{
		Name:        string(name),
		MaxAccounts: domainsettings.DefaultMaxAccounts,
		Now:         pgconv.Timestamptz(now),
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "setting the signer name")
	}

	return nil
}

// SetMaxAccounts moves the manager-owned admission ceiling. Zero rows matched
// means the row was never created — the manager never named this signer — and
// that is refused rather than no-opped: this method's caller is the manager's
// own PUT, and a ceiling written nowhere must not read as success. The row
// cannot be minted here either: name is NOT NULL, and only the naming PUT
// carries one.
//
//lint:absent-is-error the one refusal of a write that names the singleton is "no such row", and the manager's PUT answers it as the signer being unnamed
func (r *SettingsRepo) SetMaxAccounts(ctx context.Context, maxAccounts int, now time.Time) error {
	rows, err := r.sql.SettingsSetMaxAccounts(ctx, r.Client(ctx), sqlc.SettingsSetMaxAccountsParams{
		MaxAccounts: int32(maxAccounts),
		Now:         pgconv.Timestamptz(now),
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "setting max_accounts")
	}

	if rows == 0 {
		return werr.Wrapf(errorz.SignerNotFound, "no settings row to set max_accounts on")
	}

	return nil
}

// SetHubName records what the Hub last answered about the name. With no row
// it touches nothing and still succeeds: the manager's name PUT is what
// creates the row, a paired session — the only caller of this method — cannot
// exist before that, and an orphan HubHello is dropped rather than minting a
// row this process's role holds no INSERT privilege for.
func (r *SettingsRepo) SetHubName(
	ctx context.Context,
	name string,
	status domainsettings.HubNameStatus,
	now time.Time,
) error {
	if !knownHubNameStatus(status) {
		// backend.failure, not a request code: the status arrives from the
		// relay session's own mapping of the Hub's answer, which only
		// produces known values, so an unknown one here is a programming
		// error rather than a client's argument.
		return werr.Wrapf(errorz.BackendFailure, "unknown Hub name status %q", string(status))
	}

	_, err := r.sql.SettingsSetHubName(ctx, r.Client(ctx), sqlc.SettingsSetHubNameParams{
		HubName:       name,
		HubNameStatus: string(status),
		Now:           pgconv.Timestamptz(now),
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording the Hub's name answer")
	}

	return nil
}

func decodeSettings(row sqlc.Setting) (*domainsettings.Settings, error) {
	if !row.UpdatedAt.Valid {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored signer settings have no update timestamp")
	}

	status, err := parseHubNameStatus(row.HubNameStatus)
	if err != nil {
		return nil, err
	}

	settings, err := domainsettings.NewSettings(
		domainsettings.Name(row.Name),
		row.HubName,
		status,
		int(row.MaxAccounts),
		pgconv.UTC(row.UpdatedAt),
	)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "stored signer settings are invalid")
	}

	return settings, nil
}

// parseHubNameStatus refuses a value outside the closed vocabulary. The
// row's CHECK keeps one from ever landing; this keeps a drifted row from
// being read as if it were a known state.
func parseHubNameStatus(value string) (domainsettings.HubNameStatus, error) {
	status := domainsettings.HubNameStatus(value)
	if !knownHubNameStatus(status) {
		return "", werr.Wrapf(errorz.StorageFailure, "stored Hub name status %q is not a known value", value)
	}

	return status, nil
}

func knownHubNameStatus(status domainsettings.HubNameStatus) bool {
	switch status {
	case domainsettings.HubNameStatusUnknown,
		domainsettings.HubNameStatusAccepted,
		domainsettings.HubNameStatusConflict:
		return true
	default:
		return false
	}
}
