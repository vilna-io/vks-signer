package encode_test

import (
	"testing"

	"github.com/gokern/paging"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
)

// The page count is derived from the resolved limit and the total, never
// carried by the app result: a clamped limit divides the total, an exact
// multiple does not add a page, and an empty collection is page 1 of 1 because
// the contract's total_pages has a minimum of 1.
func TestToPagerDerivesThePageCount(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		limit int
		total int
		want  int64
	}{
		{"clamped limit", 1000, 250, 3},
		{"exact multiple", 30, 60, 2},
		{"one over", 30, 61, 3},
		{"empty collection", 30, 0, 1},
		{"single item", 50, 1, 1},
	}
	for _, scenario := range cases {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()

			pager, err := paging.Rules[string]{
				MaxLimit: 100, DefaultLimit: 30, DefaultOrder: "expires_at",
				AllowedOrder: []string{"expires_at"},
			}.MustValid().New(scenario.limit, 2, "expires_at", true)
			require.NoError(t, err)

			got := encode.ToPager(pager.ToPagerParams(), scenario.total)

			require.Equal(t, int64(min(scenario.limit, 100)), got.Limit)
			require.Equal(t, int64(2), got.Page)
			require.Equal(t, "expires_at", got.OrderBy)
			require.True(t, got.Desc)
			require.Equal(t, int64(scenario.total), got.Total)
			require.Equal(t, scenario.want, got.TotalPages)
		})
	}
}
