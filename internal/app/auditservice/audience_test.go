package auditservice_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The management listing is built only with an authorizer; the chain's writer
// is a type of its own that asks no one.
func TestManagementServiceNeedsAnAuthorizer(t *testing.T) {
	t.Parallel()

	_, err := auditservice.New(nil, nil, nil, auditservice.NewRespMapper())
	require.ErrorIs(t, err, errorz.BackendFailure)
}
