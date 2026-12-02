package rpcsource_service_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	authservice "github.com/vilna-io/vks-signer/internal/app/auth_service"
	service "github.com/vilna-io/vks-signer/internal/app/rpcsource_service"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/testutil/authfixture"
)

type sourceFixture struct {
	t      *testing.T
	row    *rpcsource.Source
	denied bool
	events []audit.EventType
	active bool
	config rpcsource.Config
}

func (fixture *sourceFixture) Do(ctx context.Context, fn func(context.Context) error) error {
	fixture.active = true
	defer func() { fixture.active = false }()

	return fn(ctx)
}

func (fixture *sourceFixture) Authorize(
	context.Context,
	auth.Principal,
	auth.Action,
	[]auth.UserID,
) (auth.Actor, error) {
	if fixture.denied {
		return auth.Actor{}, auth.ErrForbidden
	}

	return auth.Actor{}, nil
}
func (fixture *sourceFixture) List(context.Context) ([]rpcsource.Metadata, error) {
	if fixture.row == nil {
		return []rpcsource.Metadata{}, nil
	}

	return []rpcsource.Metadata{fixture.row.Metadata}, nil
}
func (fixture *sourceFixture) Replace(_ context.Context, source rpcsource.Source) error {
	fixture.row = &source

	return nil
}
func (fixture *sourceFixture) Delete(context.Context, string) error {
	fixture.row = nil

	return nil
}

func (fixture *sourceFixture) SealRPCSource(
	_ context.Context,
	_ rpcsource.Binding,
	config rpcsource.Config,
) ([]byte, error) {
	fixture.config = config.Clone()

	return []byte{1}, nil
}
func (*sourceFixture) OpenRPCSource(context.Context, rpcsource.Binding, []byte) (rpcsource.Config, error) {
	panic("management must never open secrets")
}
func (fixture *sourceFixture) AppendWithActor(_ context.Context, _ audit.Subject, event audit.EventType, payload string,
	_ time.Time, _ audit.Actor) (*audit.Event, error) {
	require.True(fixture.t, fixture.active)
	require.Empty(fixture.t, payload, "configuration must not enter audit payload")
	fixture.events = append(fixture.events, event)

	return &audit.Event{}, nil
}

func TestOwnerReplacementRotatesIdentityAndDeleteIsIdempotent(t *testing.T) {
	t.Parallel()
	fixture := &sourceFixture{t: t}
	manager := service.New(fixture, fixture, fixture, fixture, fixture, ids.SignerIDFromUUID(uuid.New()), time.Now)
	first, err := manager.Replace(t.Context(), auth.Principal{}, service.ReplaceDTO{
		ChainGID: "custom:network",
		Config: rpcsource.Config{
			Endpoint: "http://example.test",
			Headers:  map[string]string{"Authorization": "secret"},
		},
	})
	require.NoError(t, err)
	second, err := manager.Replace(t.Context(), auth.Principal{}, service.ReplaceDTO{ChainGID: "custom:network",
		Config: rpcsource.Config{Endpoint: "https://example.test"},
	})
	require.NoError(t, err)
	require.NotEqual(t, first.SourceID, second.SourceID)
	require.Equal(t, "https://example.test", fixture.config.Endpoint)
	require.Empty(t, fixture.config.Headers)
	require.NoError(t, manager.Delete(t.Context(), auth.Principal{}, "custom:network"))
	require.NoError(t, manager.Delete(t.Context(), auth.Principal{}, "custom:network"))
	require.Len(t, fixture.events, 4)
	fixture.denied = true
	_, err = manager.List(t.Context(), auth.Principal{})
	require.ErrorIs(t, err, auth.ErrForbidden)
	_, err = manager.Replace(t.Context(), auth.Principal{}, service.ReplaceDTO{ChainGID: "custom:network",
		Config: rpcsource.Config{Endpoint: "https://example.test"},
	})
	require.ErrorIs(t, err, auth.ErrForbidden)
}

func TestProductionAuthorizerRestrictsSourceManagementToOwner(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for _, role := range []auth.Role{auth.RoleOwner, auth.RoleOperator} {
		user := auth.User{ID: ids.UserIDFromUUID(uuid.New()), Login: "source-manager", Role: role,
			State: auth.UserActive, CredentialsVersion: 1}
		session := auth.Session{
			ID:                 ids.SessionIDFromUUID(uuid.New()),
			UserID:             user.ID,
			State:              auth.SessionAuthenticated,
			CredentialsVersion: 1,
			ExpiresAt:          now.Add(time.Hour),
			IdleExpiresAt:      now.Add(time.Hour),
		}
		principal, err := auth.NewPrincipal(session, user)
		require.NoError(t, err)
		rows := &authfixture.Rows{User: user, Session: &session,
			Settings: auth.Settings{Policy: auth.PolicyOptional, InitializationState: auth.InitializationProvisioned}}
		authorizer := authservice.New(
			rows,
			nil,
			nil,
			nil,
			nil,
			ids.SignerID{},
			func() time.Time { return now },
			authservice.Config{},
		)
		fixture := &sourceFixture{t: t}
		manager := service.New(
			fixture,
			authorizer,
			fixture,
			fixture,
			fixture,
			ids.SignerIDFromUUID(uuid.New()),
			time.Now,
		)
		_, listErr := manager.List(t.Context(), principal)
		_, replaceErr := manager.Replace(t.Context(), principal, service.ReplaceDTO{ChainGID: "custom:network",
			Config: rpcsource.Config{Endpoint: "https://example.test"}})
		deleteErr := manager.Delete(t.Context(), principal, "custom:network")
		for _, resultErr := range []error{listErr, replaceErr, deleteErr} {
			if role == auth.RoleOwner {
				require.NoError(t, resultErr)
			} else {
				require.ErrorIs(t, resultErr, auth.ErrForbidden)
			}
		}
	}
}
