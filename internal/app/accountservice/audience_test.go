package accountservice_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The management surface is built only with an authorizer.
func TestManagementServiceNeedsAnAuthorizer(t *testing.T) {
	t.Parallel()

	_, err := accountservice.NewAuthenticated(nil, accountservice.Dependencies{})
	require.ErrorIs(t, err, errorz.BackendFailure)
}

// The service the signer process builds for admissions and closures has no
// authorizer, and every management read on it fails closed before it touches
// anything.
func TestServiceWithoutAnAuthorizerRefusesEveryManagementRead(t *testing.T) {
	t.Parallel()

	automatic := accountservice.New(accountservice.Dependencies{})

	_, err := automatic.Find(t.Context(), auth.Principal{}, ids.AccountID(uuid.New()))
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = automatic.ListAndCount(t.Context(), auth.Principal{}, accountservice.ListDTO{})
	require.ErrorIs(t, err, errorz.BackendFailure)
}
