package problem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// A problem's "type" identifier is derived from the registry code, character
// for character: the URN namespace is fixed and the code is the part a client
// matches on, so a code that rendered differently inside the type URI would
// give one failure two names.
func TestProblemTypeUsesTheCode(t *testing.T) {
	t.Parallel()

	got := Type(errorz.SignerNameRequired.Code())

	require.Equal(t, "urn:vks:signer:error:signer.name_required", got.String())
}
