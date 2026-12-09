package authservice_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// failingManager runs no transaction: it answers every unit of work with err,
// which is how a refusal raised inside one reaches the use case's boundary.
type failingManager struct{ err error }

func (m failingManager) Do(context.Context, func(context.Context) error) error { return m.err }

func (m failingManager) DoConsistentRead(context.Context, func(context.Context) error) error {
	return m.err
}

// Every domain refusal of the authentication use cases leaves the application
// with its public classification in front of it, so transport reads a public
// error and keeps no table of its own. The state conflict has two meanings and
// the operation says which: another user's state for reset and delete, the
// authentication state everywhere else.
func TestARefusalLeavesTheApplicationClassified(t *testing.T) {
	t.Parallel()

	refusals := []struct {
		domain error
		public *errorz.Error
	}{
		{auth.ErrUnauthorized, errorz.AuthUnauthorized},
		{auth.ErrForbidden, errorz.AuthForbidden},
		{auth.ErrInvalidInput, errorz.RequestInvalid},
		{auth.ErrStateConflict, errorz.AuthStateConflict},
		{auth.ErrPolicyInvalid, errorz.AuthPolicyInvalid},
		{auth.ErrPasswordInvalid, errorz.AuthPasswordInvalid},
		{auth.ErrLoginConflict, errorz.UserLoginConflict},
		{auth.ErrNotFound, errorz.UserNotFound},
		{auth.ErrOwnerProtected, errorz.UserOwnerProtected},
	}

	operations := map[string]func(*authservice.Service) error{
		"current": func(s *authservice.Service) error {
			_, err := s.Current(t.Context(), auth.Principal{})

			return err
		},
		"settings": func(s *authservice.Service) error {
			_, err := s.GetSettings(t.Context(), auth.Principal{})

			return err
		},
		"get a user": func(s *authservice.Service) error {
			_, err := s.GetUser(t.Context(), auth.Principal{}, auth.UserID{})

			return err
		},
		"logout": func(s *authservice.Service) error { return s.Logout(t.Context(), auth.Principal{}) },
		"reset a user": func(s *authservice.Service) error {
			_, err := s.ResetUser(t.Context(), auth.Principal{}, auth.UserID{}, auth.Confirmation{})

			return err
		},
		"delete a user": func(s *authservice.Service) error {
			return s.DeleteUser(t.Context(), auth.Principal{}, auth.UserID{}, auth.Confirmation{})
		},
	}

	for _, refusal := range refusals {
		for name, operation := range operations {
			t.Run(refusal.domain.Error()+" on "+name, func(t *testing.T) {
				t.Parallel()

				service := authservice.New(authservice.Params{Manager: failingManager{err: werr.Wrap(refusal.domain)}})

				err := operation(service)

				want := refusal.public
				onAnotherUser := name == "reset a user" || name == "delete a user"
				if onAnotherUser && errors.Is(refusal.domain, auth.ErrStateConflict) {
					want = errorz.UserStateInvalid
				}

				require.ErrorIs(t, err, refusal.domain, "the domain refusal stays in the chain")
				require.Equal(t, errorz.Resolve(want), errorz.Resolve(err))
			})
		}
	}
}

// An error no definition names is not classified here: transport reports it
// once and answers the fixed internal error.
func TestAnUnclassifiedErrorIsLeftUnclassified(t *testing.T) {
	t.Parallel()

	service := authservice.New(authservice.Params{Manager: failingManager{err: errors.New("disk on fire")}})

	_, err := service.Current(t.Context(), auth.Principal{})

	require.Error(t, err)
	require.Nil(t, errorz.Resolve(err))
}

// A bearer the service cannot read is refused publicly as unauthorized: the
// security hook's refusal reaches the wire as the same classified error every
// other operation answers.
func TestAnUnreadableBearerIsRefusedPublicly(t *testing.T) {
	t.Parallel()

	service := authservice.New(authservice.Params{Manager: failingManager{err: nil}})

	_, err := service.Authenticate(t.Context(), "not-a-token", false)

	require.ErrorIs(t, err, auth.ErrUnauthorized)
	require.Equal(t, errorz.Resolve(errorz.AuthUnauthorized), errorz.Resolve(err))
}
