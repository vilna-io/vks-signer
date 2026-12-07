package accountservice_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The management surface is built only with an authorizer; the admission and
// closure of the signer process are a type of their own that asks no one.
func TestManagementServiceNeedsAnAuthorizer(t *testing.T) {
	t.Parallel()

	_, err := accountservice.New(nil, nil, nil, accountservice.NewRespMapper())
	require.ErrorIs(t, err, errorz.BackendFailure)
}
