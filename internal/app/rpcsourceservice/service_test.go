package rpcsourceservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	service "github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
)

type sourceFixture struct {
	t      *testing.T
	row    *rpcsource.Source
	denied bool
	events []audit.EventType
	active bool
	config rpcsource.Config
}

func (s *sourceFixture) Do(ctx context.Context, fn func(context.Context) error) error {
	s.active = true
	defer func() { s.active = false }()

	return fn(ctx)
}

func (s *sourceFixture) Authorize(
	context.Context,
	auth.Principal,
	auth.Action,
	[]auth.UserID,
) (auth.Actor, error) {
	if s.denied {
		return auth.Actor{}, auth.ErrForbidden
	}

	return auth.Actor{}, nil
}
func (s *sourceFixture) List(context.Context) ([]rpcsource.Metadata, error) {
	if s.row == nil {
		return []rpcsource.Metadata{}, nil
	}

	return []rpcsource.Metadata{s.row.Metadata}, nil
}
func (s *sourceFixture) Replace(_ context.Context, source rpcsource.Source) error {
	s.row = &source

	return nil
}
func (s *sourceFixture) Delete(context.Context, string) error {
	s.row = nil

	return nil
}

func (s *sourceFixture) SealRPCSource(
	_ context.Context,
	_ rpcsource.Binding,
	config rpcsource.Config,
) ([]byte, error) {
	s.config = config.Clone()

	return []byte{1}, nil
}
func (*sourceFixture) OpenRPCSource(context.Context, rpcsource.Binding, []byte) (rpcsource.Config, error) {
	panic("management must never open secrets")
}
func (s *sourceFixture) AppendWithActor(_ context.Context, _ audit.Subject, event audit.EventType, payload string,
	_ time.Time, _ audit.Actor) (*audit.Event, error) {
	require.True(s.t, s.active)
	require.Empty(s.t, payload, "configuration must not enter audit payload")
	s.events = append(s.events, event)

	return &audit.Event{}, nil
}

func TestOwnerReplacementRotatesIdentityAndDeleteIsIdempotent(t *testing.T) {
	t.Parallel()
	fixture := &sourceFixture{t: t}
	manager := service.New(service.Params{
		Manager:    fixture,
		Authorizer: fixture,
		Repo:       fixture,
		Protector:  fixture,
		Auditor:    fixture,
		SignerID:   ids.SignerID(uuid.New()),
		Now:        time.Now,
	})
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
		user := auth.User{ID: ids.UserID(uuid.New()), Login: "source-manager", Role: role,
			State: auth.UserStateActive, CredentialsVersion: 1}
		session := auth.Session{
			ID:                 ids.SessionID(uuid.New()),
			UserID:             user.ID,
			State:              auth.SessionStateAuthenticated,
			CredentialsVersion: 1,
			ExpiresAt:          now.Add(time.Hour),
			IdleExpiresAt:      now.Add(time.Hour),
		}
		principal, err := auth.NewPrincipal(session, user)
		require.NoError(t, err)
		rows := &authtest.Rows{
			User:    user,
			Session: &session,
			Settings: auth.Settings{
				Policy:              auth.PolicyOptional,
				InitializationState: auth.InitializationStateProvisioned,
			},
		}
		authorizer := authtest.NewAuthorizer(rows, nil, func() time.Time { return now })
		fixture := &sourceFixture{t: t}
		manager := service.New(service.Params{
			Manager:    fixture,
			Authorizer: authorizer,
			Repo:       fixture,
			Protector:  fixture,
			Auditor:    fixture,
			SignerID:   ids.SignerID(uuid.New()),
			Now:        time.Now,
		})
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
