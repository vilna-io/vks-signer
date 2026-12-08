package encode_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The page count is derived from the resolved limit and the total, never
// carried by the view: a clamped limit divides the total, an exact multiple
// does not add a page, and an empty collection is page 1 of 1 because the
// contract's total_pages has a minimum of 1.
func TestToPagerDerivesThePageCount(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		limit int64
		total int64
		want  int64
	}{
		{"clamped limit", 100, 250, 3},
		{"exact multiple", 30, 60, 2},
		{"one over", 30, 61, 3},
		{"empty collection", 30, 0, 1},
		{"single item", 50, 1, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			got := encode.ToPager(view.PagerView{Limit: c.limit, Page: 2, OrderBy: "expires_at", Desc: true, Total: c.total})

			require.Equal(t, c.limit, got.Limit)
			require.Equal(t, int64(2), got.Page)
			require.Equal(t, "expires_at", got.OrderBy)
			require.True(t, got.Desc)
			require.Equal(t, c.total, got.Total)
			require.Equal(t, c.want, got.TotalPages)
		})
	}
}
