//nolint:testpackage // exercises the unexported sessionRefusalCause mapping.
package announcementresponder

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The two hub errors that end the session carry the cause that names them, so
// the supervisor and the operator read which refusal it was.
func TestASessionRefusalCarriesTheCauseItNames(t *testing.T) {
	t.Parallel()

	require.ErrorIs(t, sessionRefusalCause(pairing.ErrorUnsupportedProtocol), errorz.CeremonyUnsupportedProtocol)
	require.ErrorIs(t, sessionRefusalCause(pairing.ErrorIdentityMismatch), errorz.CeremonyIdentityMismatch)
}
