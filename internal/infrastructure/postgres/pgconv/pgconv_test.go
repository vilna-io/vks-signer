package pgconv_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
)

func TestUTCReturnsTheInstantInUTCWhateverZonePgxScannedInto(t *testing.T) {
	t.Parallel()

	zone := time.FixedZone("TEST", 3*60*60)
	scanned := pgtype.Timestamptz{
		Time:             time.Date(2026, 1, 2, 12, 0, 0, 0, zone),
		InfinityModifier: pgtype.Finite,
		Valid:            true,
	}

	decoded := pgconv.UTC(scanned)
	require.Equal(t, time.UTC, decoded.Location())
	require.True(t, decoded.Equal(scanned.Time))

	nullable := pgconv.UTCNullable(scanned)
	require.True(t, nullable.Valid)
	require.Equal(t, time.UTC, nullable.Val.Location())
	require.True(t, nullable.Val.Equal(scanned.Time))

	require.False(t, pgconv.UTCNullable(pgtype.Timestamptz{}).Valid)
}
