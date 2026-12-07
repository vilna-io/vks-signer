package problem

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

func TestKindStatus(t *testing.T) {
	t.Parallel()

	cases := map[errorz.Kind]int{
		errorz.Unauthenticated: http.StatusUnauthorized,
		errorz.Forbidden:       http.StatusForbidden,
		errorz.InvalidArgument: http.StatusBadRequest,
		errorz.NotFound:        http.StatusNotFound,
		errorz.Precondition:    http.StatusUnprocessableEntity,
		errorz.Conflict:        http.StatusConflict,
		errorz.Unavailable:     http.StatusServiceUnavailable,
		errorz.Internal:        http.StatusInternalServerError,
	}

	for kind, want := range cases {
		require.Equal(t, want, kindStatus(kind), "Kind(%s)", kind)
	}
}

func TestKindStatusRefusesAnUnknownKind(t *testing.T) {
	t.Parallel()

	require.Panics(t, func() { kindStatus(errorz.Kind("Invented")) })
}
