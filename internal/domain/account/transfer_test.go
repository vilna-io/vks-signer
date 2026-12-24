package account_test

import (
	"math"
	"testing"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
)

// The mark is the greatest key epoch the node accepted a certificate of, and
// a node that accepted none has no mark. A negative epoch cannot come from a
// column that stores a uint64 key epoch, so it is a defect of the storage and
// never read as a mark.
func TestMarkOfIsTheGreatestAcceptedEpoch(t *testing.T) {
	t.Parallel()

	mark, err := account.MarkOf(nil)
	require.NoError(t, err)
	require.False(t, mark.Valid, "no accepted epoch gives no mark")

	mark, err = account.MarkOf([]int64{0})
	require.NoError(t, err)
	require.Equal(t, null.From(uint64(0)), mark)

	mark, err = account.MarkOf([]int64{0, 3, 1})
	require.NoError(t, err)
	require.Equal(t, null.From(uint64(3)), mark)

	_, err = account.MarkOf([]int64{0, -1, 3})
	require.Error(t, err)
}

// A transfer names a key epoch above both the base's and the mark, at most
// TransferEpochWindow above the greater of them, and storable as an int64.
func TestCheckTransferEpoch(t *testing.T) {
	t.Parallel()

	none := null.Null[uint64]{}
	mark := null.From[uint64]

	cases := []struct {
		name     string
		keyEpoch uint64
		base     uint64
		mark     null.Null[uint64]
		admitted bool
	}{
		{"one above the base", 1, 0, none, true},
		{"the window's last epoch", 16, 0, none, true},
		{"the base's own epoch", 0, 0, none, false},
		{"one past the window", 17, 0, none, false},
		{"one above the mark", 5, 0, mark(4), true},
		{"the window's last epoch above the mark", 20, 0, mark(4), true},
		{"the mark's own epoch", 4, 0, mark(4), false},
		{"one past the window above the mark", 21, 0, mark(4), false},
		{"one above a base above the mark", 3, 2, mark(0), true},
		{"a base above the mark", 2, 2, mark(0), false},
		{"the greatest storable epoch within the window", math.MaxInt64, math.MaxInt64 - 1, none, true},
		{"the greatest storable epoch past the window", math.MaxInt64, math.MaxInt64 - 17, none, false},
		{"past the greatest storable epoch within the window", math.MaxInt64 + 1, math.MaxInt64 - 1, none, false},
		{"past the greatest storable epoch", math.MaxInt64 + 1, 0, none, false},
		{"a base at the greatest storable epoch", math.MaxInt64 + 1, math.MaxInt64, none, false},
		{"the greatest epoch above a base at the greatest storable epoch", math.MaxUint64, math.MaxInt64, none, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := account.CheckTransferEpoch(tc.keyEpoch, tc.base, tc.mark)
			if tc.admitted {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, account.ErrTransferEpochRefused)
		})
	}
}
