package settingsservice_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The service's contract is narrower than the repository's: the parse happens
// before the write (a refused name must not create the row), and SetName
// answers with the stored row rather than the request echoed back. Both are
// what the pairing precondition and the manager's screen read, respectively.

// Get keeps its own verb rather than becoming Find, and this is what that
// means: the never-written row is a nil Item, not a sentinel error. Two
// callers read it differently -- the settings resource answers 404, beginning
// a Hub pairing answers signer.name_required -- so absence has to cross this
// boundary as a state.
func TestGetReportsAbsenceAsANilItemRatherThanAnError(t *testing.T) {
	t.Parallel()

	repo := &settingsTestRepository{}
	service := testNew(t, nil, repo, settingsservice.NewRespMapper(), testClock)

	found, err := service.Get(t.Context())
	require.NoError(t, err)
	require.Nil(t, found.Item)
}

func TestSetNameParsesBeforeWriting(t *testing.T) {
	t.Parallel()

	repo := &settingsTestRepository{}
	service := testNew(t, nil, repo, settingsservice.NewRespMapper(), testClock)

	_, err := service.SetName(t.Context(), "   ")
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.SignerNameInvalid)
	require.Zero(t, repo.setNameCalls, "a refused name must not create the row")
}

func TestSetNameReturnsTheStoredRow(t *testing.T) {
	t.Parallel()

	now := testClock()
	repo := &settingsTestRepository{
		stored: &domainsettings.Settings{
			Name:          "signer-01",
			HubName:       "signer-01",
			HubNameStatus: domainsettings.HubNameStatusAccepted,
		},
	}
	service := testNew(t, nil, repo, settingsservice.NewRespMapper(), func() time.Time { return now })

	found, err := service.SetName(t.Context(), "  signer-01  ")
	require.NoError(t, err)
	require.Equal(t, domainsettings.Name("signer-01"), repo.writtenName, "the stored name is the trimmed one")
	require.Equal(t, now, repo.writtenAt)
	// The Hub half comes from the row the write left behind, not from the
	// request — which carried no Hub half at all.
	require.Equal(t, string(domainsettings.HubNameStatusAccepted), found.Item.HubNameStatus)
	require.Equal(t, "signer-01", found.Item.HubName)
}

// A successful write followed by a missing row must fail, not return an empty item.
func TestSetNameFailsLoudlyIfTheRowVanishedAfterTheWrite(t *testing.T) {
	t.Parallel()

	repo := &settingsTestRepository{vanishAfterWrite: true}
	service := testNew(t, nil, repo, settingsservice.NewRespMapper(), testClock)

	found, err := service.SetName(t.Context(), "owner")
	require.Error(t, err)
	require.Zero(t, found)

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Equal(t, 1, repo.setNameCalls, "the write itself must have happened before the refusal")
}

func TestSetNameTrimsBeforeStoring(t *testing.T) {
	t.Parallel()

	repo := &settingsTestRepository{}
	service := testNew(t, nil, repo, settingsservice.NewRespMapper(), testClock)

	_, err := service.SetName(t.Context(), "  signer-01  ")
	require.NoError(t, err)
	require.Equal(t, domainsettings.Name("signer-01"), repo.writtenName)
}

// TestSetMaxAccountsBounds pins the seam the row's own CHECK will not make
// friendly: the bounds are refused BEFORE the write, so the manager hears a
// 400 with a reason and the row is left exactly as it was. Both edges of the
// accepted range cross the seam whole.
func TestSetMaxAccountsBounds(t *testing.T) {
	t.Parallel()

	now := testClock()

	for _, refused := range []int{0, -1, domainsettings.MaxMaxAccounts + 1} {
		repo := &settingsTestRepository{stored: &domainsettings.Settings{Name: "signer-01"}}
		service := testNew(t, nil, repo, settingsservice.NewRespMapper(), func() time.Time { return now })

		found, err := service.SetMaxAccounts(t.Context(), refused)
		require.Error(t, err)
		require.ErrorIs(t, err, errorz.SignerSettingsInvalid)
		require.Zero(t, found)
		require.Zero(t, repo.setMaxAccountsCalls, "a refused ceiling must not touch the row")
	}

	for _, accepted := range []int{domainsettings.MinMaxAccounts, domainsettings.MaxMaxAccounts} {
		repo := &settingsTestRepository{
			stored: &domainsettings.Settings{Name: "signer-01", MaxAccounts: domainsettings.DefaultMaxAccounts},
		}
		service := testNew(t, nil, repo, settingsservice.NewRespMapper(), func() time.Time { return now })

		found, err := service.SetMaxAccounts(t.Context(), accepted)
		require.NoError(t, err)
		require.Equal(t, int64(accepted), found.Item.MaxAccounts)
		require.Equal(t, now, repo.writtenMaxAccountsAt)
	}
}

// The ceiling is written to the named row only: a signer that was never named
// has no row, and the repository's refusal crosses the service unwrapped
// rather than being reclassified as a storage fault.
func TestSetMaxAccountsRefusesAnUnnamedSigner(t *testing.T) {
	t.Parallel()

	repo := &settingsTestRepository{refuseMaxAccounts: true}
	service := testNew(t, nil, repo, settingsservice.NewRespMapper(), testClock)

	found, err := service.SetMaxAccounts(t.Context(), 5)
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.SignerNotFound)
	require.Zero(t, found)
	require.Equal(t, 1, repo.setMaxAccountsCalls)
}

func testClock() time.Time {
	return time.Date(2026, time.September, 5, 12, 0, 0, 0, time.UTC)
}

type settingsTestRepository struct {
	stored *domainsettings.Settings

	// Simulate a successful write followed by a missing row.
	vanishAfterWrite bool

	setNameCalls         int
	writtenName          domainsettings.Name
	writtenAt            time.Time
	setMaxAccountsCalls  int
	writtenMaxAccounts   int
	writtenMaxAccountsAt time.Time

	// refuseMaxAccounts makes SetMaxAccounts answer the repository's own
	// unnamed-signer refusal instead of recording the write, so the service
	// test can exercise the error path without a database.
	refuseMaxAccounts bool
}

func (r *settingsTestRepository) Get(context.Context) (*domainsettings.Settings, bool, error) {
	return r.stored, r.stored != nil, nil
}

func (r *settingsTestRepository) SetName(_ context.Context, name domainsettings.Name, now time.Time) error {
	r.setNameCalls++
	r.writtenName = name
	r.writtenAt = now

	if r.vanishAfterWrite {
		return nil
	}

	if r.stored == nil {
		r.stored = &domainsettings.Settings{}
	}

	r.stored.Name = name

	return nil
}

func (r *settingsTestRepository) SetMaxAccounts(_ context.Context, maxAccounts int, now time.Time) error {
	r.setMaxAccountsCalls++

	if r.refuseMaxAccounts {
		return werr.Wrapf(errorz.SignerNotFound, "no settings row to set max_accounts on")
	}

	r.writtenMaxAccounts = maxAccounts
	r.writtenMaxAccountsAt = now

	if r.stored == nil {
		r.stored = &domainsettings.Settings{}
	}

	r.stored.MaxAccounts = maxAccounts

	return nil
}

func businessPrincipal(
	t *testing.T,
	handle postgres.Handle,
	manager *postgres.Manager,
	login string,
) (*authservice.Service, auth.Principal) {
	t.Helper()
	repo := postgres.NewAuthRepo(handle)
	now := testClock()
	uid := ids.UserID(uuid.New())
	sid := ids.SessionID(uuid.New())
	role := auth.RoleOwner
	if login == "Second" {
		role = auth.RoleOperator
	}
	user := auth.User{
		ID:                 uid,
		Login:              login,
		Role:               role,
		State:              auth.UserStateActive,
		PasswordPHC:        "fixture",
		CredentialsVersion: 1,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	session := auth.Session{
		ID:                 sid,
		UserID:             uid,
		TokenVerifier:      [32]byte{},
		State:              auth.SessionStateAuthenticated,
		CredentialsVersion: 1,
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Hour),
		IdleExpiresAt:      now.Add(time.Hour),
	}
	// Token hashes are unique, though these tests use verified principals directly.
	tokenID := sid.UUID()
	copy(session.TokenVerifier[:], tokenID[:])
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		insertUserErr := repo.InsertUser(ctx, user)
		if insertUserErr != nil {
			return insertUserErr
		}
		settings, err := repo.LockSettings(ctx, true)
		if err != nil {
			return err
		}
		settings.Policy = auth.PolicyOptional
		updateSettingsErr := repo.UpdateSettings(ctx, settings)
		if updateSettingsErr != nil {
			return updateSettingsErr
		}

		return repo.InsertSession(ctx, session)
	}))
	principal, err := auth.NewPrincipal(session, user)
	require.NoError(t, err)

	return authtest.NewAuthorizer(repo, manager, testClock), principal
}

func resetBusinessUser(
	ctx context.Context,
	handle postgres.Handle,
	manager *postgres.Manager,
	principal auth.Principal,
) error {
	repo := postgres.NewAuthRepo(handle)

	return manager.Do(ctx, func(ctx context.Context) error {
		_, lockSettingsErr := repo.LockSettings(ctx, false)
		if lockSettingsErr != nil {
			return lockSettingsErr
		}
		users, err := repo.LockUsers(ctx, []auth.UserID{principal.UserID()})
		if err != nil {
			return err
		}
		user := users[0]
		user.CredentialsVersion++
		updateUserErr := repo.UpdateUser(ctx, user)
		if updateUserErr != nil {
			return updateUserErr
		}

		return repo.DeleteUserSessions(ctx, user.ID)
	})
}

func TestAuthenticatedSettingsAuthorizeBeforeWriting(t *testing.T) {
	t.Parallel()
	db := pgtest.New(t, "../../../database/postgres/migrations")
	handle := postgres.NewHandle(db.Pool(t))
	manager := postgres.NewManager(handle)
	authorizer, principal := businessPrincipal(t, handle, manager, "Owner")
	baseline := testNew(t,
		manager,
		postgres.NewSettingsRepo(handle),
		settingsservice.NewRespMapper(),
		testClock,
	)
	secured, err := baseline.withAuthorizer(authorizer)
	require.NoError(t, err)
	_, err = secured.Update(t.Context(), principal, settingsservice.UpdateDTO{
		Name: null.From("Signer"), MaxAccounts: null.From(17),
	})
	require.NoError(t, err)
	require.NoError(t, resetBusinessUser(t.Context(), handle, manager, principal))
	_, err = secured.Update(t.Context(), principal, settingsservice.UpdateDTO{
		Name: null.From("Revoked"), MaxAccounts: null.Null[int]{},
	})
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, err = secured.Update(t.Context(), principal, settingsservice.UpdateDTO{
		Name: null.Null[string]{}, MaxAccounts: null.From(18),
	})
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	stored, err := baseline.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, "Signer", stored.Item.Name)
	require.Equal(t, int64(17), stored.Item.MaxAccounts)
}

// failingMaxAccountsRepo fails the ceiling's write the way a lost connection
// would, after the name's write already went through.
type failingMaxAccountsRepo struct {
	settingsservice.SettingsRepository
}

var errCeilingWrite = errors.New("the ceiling write failed")

func (failingMaxAccountsRepo) SetMaxAccounts(context.Context, int, time.Time) error {
	return errCeilingWrite
}

// TestUpdateIsOneUnit pins that a failed second write leaves nothing of the
// first: the name and the ceiling are stored together or not at all.
func TestUpdateIsOneUnit(t *testing.T) {
	t.Parallel()

	db := pgtest.New(t, "../../../database/postgres/migrations")
	handle := postgres.NewHandle(db.Pool(t))
	manager := postgres.NewManager(handle)
	authorizer, principal := businessPrincipal(t, handle, manager, "Owner")
	repo := postgres.NewSettingsRepo(handle)

	failing, err := testNew(t, manager, failingMaxAccountsRepo{SettingsRepository: repo},
		settingsservice.NewRespMapper(), testClock).withAuthorizer(authorizer)
	require.NoError(t, err)

	_, err = failing.Update(t.Context(), principal, settingsservice.UpdateDTO{
		Name: null.From("Signer"), MaxAccounts: null.From(17),
	})
	require.ErrorIs(t, err, errCeilingWrite)

	reader := testNew(t, manager, repo, settingsservice.NewRespMapper(), testClock)

	stored, err := reader.Get(t.Context())
	require.NoError(t, err)
	require.Nil(t, stored.Item, "the name written before the failure was rolled back with it")
}
