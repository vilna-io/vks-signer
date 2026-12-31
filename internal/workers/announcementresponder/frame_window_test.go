//nolint:testpackage // exercises the unexported frame window the self-test budget runs on.
package announcementresponder

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A window takes at most its budget within its interval and takes again
// once the interval of an earlier frame has passed. An entry stamped after
// now, as when the clock steps back, counts as expired, so a step of the
// clock cannot keep the window full.
func TestAFrameWindowTakesItsBudgetPerInterval(t *testing.T) {
	t.Parallel()

	const budget, interval = 3, 30 * time.Second

	start := time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC)
	window := newFrameWindow(budget, interval)

	for index := range budget {
		require.True(t, window.take(start.Add(time.Duration(index)*time.Millisecond)), "frame %d was refused", index)
	}

	require.False(t, window.take(start.Add(time.Second)), "a frame past the budget was taken")
	require.True(t, window.take(start.Add(interval)), "the budget did not come back once the interval passed")
	require.False(t, window.take(start.Add(interval)), "the window took more than the frame whose interval passed")

	require.True(t, window.take(start.Add(-time.Hour)), "a clock stepped back kept the window full")
}

// Sessions take from one window at once and together never pass its budget.
func TestAFrameWindowIsSharedSafely(t *testing.T) {
	t.Parallel()

	const budget = 64

	now := time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC)
	window := newFrameWindow(budget, time.Minute)

	var (
		wait  sync.WaitGroup
		mu    sync.Mutex
		taken int
	)

	for range 4 {
		wait.Go(func() {
			for range budget {
				if window.take(now) {
					mu.Lock()
					taken++
					mu.Unlock()
				}
			}
		})
	}

	wait.Wait()
	require.Equal(t, budget, taken)
}
