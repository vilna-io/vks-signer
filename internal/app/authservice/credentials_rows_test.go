package authservice_test

import (
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Every credential operation leaves the stored user in one exact shape. A
// version that did not move would leave old sessions valid; a temporary expiry
// that stayed would let a deleted or activated user be treated as pending.
func TestStoredUserRowAfterEachCredentialOperation(t *testing.T) {
	t.Parallel()

	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	owner := fixture.principal(t, fixture.login(t).Token)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}

	issued, err := fixture.service.CreateUser(
		t.Context(), owner, authservice.CreateUserDTO{Login: "Alice", Confirmation: confirmation})
	require.NoError(t, err)

	id := ids.UserID(issued.User.UserID)
	created, _, err := fixture.repo.GetUser(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, auth.UserStatePending, created.State)
	require.Equal(t, auth.RoleOperator, created.Role)
	require.Equal(t, "Alice", created.Login)
	require.Equal(t, int64(1), created.CredentialsVersion)
	require.Equal(t, null.From(fixture.now.Add(24*time.Hour)), created.TemporaryExpiresAt)
	require.NotEmpty(t, created.PasswordPHC)
	require.Equal(t, fixture.now, created.CreatedAt)
	require.Equal(t, fixture.now, created.UpdatedAt)

	fixture.now = fixture.now.Add(time.Minute)
	reset, err := fixture.service.ResetUser(t.Context(), owner, id, confirmation)
	require.NoError(t, err)

	afterReset, _, err := fixture.repo.GetUser(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, auth.UserStatePending, afterReset.State)
	require.Equal(t, int64(2), afterReset.CredentialsVersion)
	require.Equal(t, null.From(fixture.now.Add(24*time.Hour)), afterReset.TemporaryExpiresAt)
	require.NotEqual(t, created.PasswordPHC, afterReset.PasswordPHC)
	require.Equal(t, fixture.now, afterReset.UpdatedAt)
	require.Equal(t, created.CreatedAt, afterReset.CreatedAt)

	login, err := fixture.service.CreateSession(
		t.Context(), authservice.CreateSessionDTO{Login: "alice", Password: []byte(reset.TemporaryPassword)})
	require.NoError(t, err)

	limited := fixture.principal(t, login.Token)
	fixture.now = fixture.now.Add(time.Minute)

	_, err = fixture.service.Activate(
		t.Context(), limited, authservice.ActivateDTO{Password: []byte("permanent operator password")})
	require.NoError(t, err)

	afterActivate, _, err := fixture.repo.GetUser(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, auth.UserStateActive, afterActivate.State)
	require.Equal(t, int64(3), afterActivate.CredentialsVersion)
	require.False(t, afterActivate.TemporaryExpiresAt.Valid)
	require.Equal(t, "test:permanent operator password", afterActivate.PasswordPHC)
	require.Equal(t, "Alice", afterActivate.Login)
	require.Equal(t, fixture.now, afterActivate.UpdatedAt)

	fixture.now = fixture.now.Add(time.Minute)

	require.NoError(t, fixture.service.DeleteUser(t.Context(), owner, id, confirmation))

	afterDelete, _, err := fixture.repo.GetUser(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, auth.UserStateDeleted, afterDelete.State)
	require.Equal(t, int64(4), afterDelete.CredentialsVersion)
	require.Empty(t, afterDelete.PasswordPHC)
	require.False(t, afterDelete.TemporaryExpiresAt.Valid)
	require.Equal(t, fixture.now, afterDelete.UpdatedAt)
}

// A password change moves the version and keeps everything else of the row.
func TestPasswordChangeMovesOnlyTheCredentials(t *testing.T) {
	t.Parallel()

	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	p := fixture.principal(t, fixture.login(t).Token)

	before, _, err := fixture.repo.GetUser(t.Context(), fixture.user.ID)
	require.NoError(t, err)

	fixture.now = fixture.now.Add(time.Minute)

	require.NoError(t, fixture.service.ChangePassword(t.Context(), p, authservice.ChangePasswordDTO{
		Password:     []byte("updated permanent password"),
		Confirmation: auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")},
	}))

	after, _, err := fixture.repo.GetUser(t.Context(), fixture.user.ID)
	require.NoError(t, err)
	require.Equal(t, auth.UserStateActive, after.State)
	require.Equal(t, before.CredentialsVersion+1, after.CredentialsVersion)
	require.Equal(t, "test:updated permanent password", after.PasswordPHC)
	require.Equal(t, before.Login, after.Login)
	require.Equal(t, fixture.now, after.UpdatedAt)
}
