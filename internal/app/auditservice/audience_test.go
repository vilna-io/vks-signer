package auditservice_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The management surface is built only with an authorizer.
func TestManagementServiceNeedsAnAuthorizer(t *testing.T) {
	t.Parallel()

	_, err := auditservice.NewAuthenticated(nil, nil, nil, nil, auditservice.NewRespMapper())
	require.ErrorIs(t, err, errorz.BackendFailure)
}

// The service the signer process builds appends links and has no authorizer;
// the listing on it fails closed before it touches anything.
func TestServiceWithoutAnAuthorizerRefusesTheManagementListing(t *testing.T) {
	t.Parallel()

	automatic := auditservice.New(nil, nil, nil, auditservice.NewRespMapper())

	_, err := automatic.ListAndCount(t.Context(), auth.Principal{}, auditservice.ListDTO{})
	require.ErrorIs(t, err, errorz.BackendFailure)
}
