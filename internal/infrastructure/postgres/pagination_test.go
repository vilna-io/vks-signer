package postgres

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPostgresInt32ClampsBeforeIntegerOverflow(t *testing.T) {
	t.Parallel()

	require.Equal(t, int32(30), postgresInt32(30))
	require.Equal(t, int32(math.MaxInt32), postgresInt32(uint64(math.MaxInt32)+1))
}
