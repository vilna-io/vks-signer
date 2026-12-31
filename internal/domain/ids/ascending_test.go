package ids_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// A signer list is strictly ascending by the bytes of its ids, each id
// greater than the one before it: an empty list and a list of one are, a list
// that names one id twice or goes down anywhere is not. The order is the
// bytes', not the strings' a reader sees.
func TestStrictlyAscending(t *testing.T) {
	t.Parallel()

	low := ids.SignerID(uuid.MustParse("01000000-0000-4000-8000-000000000000"))
	mid := ids.SignerID(uuid.MustParse("0a000000-0000-4000-8000-000000000000"))
	high := ids.SignerID(uuid.MustParse("f0000000-0000-4000-8000-000000000000"))

	for name, tc := range map[string]struct {
		list []ids.SignerID
		want bool
	}{
		"empty":              {nil, true},
		"one":                {[]ids.SignerID{mid}, true},
		"ascending":          {[]ids.SignerID{low, mid, high}, true},
		"equal neighbours":   {[]ids.SignerID{low, mid, mid}, false},
		"descending":         {[]ids.SignerID{high, mid, low}, false},
		"down at the end":    {[]ids.SignerID{low, high, mid}, false},
		"one id twice apart": {[]ids.SignerID{low, mid, low}, false},
	} {
		require.Equal(t, tc.want, ids.StrictlyAscending(tc.list), name)
	}
}
