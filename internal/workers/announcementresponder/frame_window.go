package announcementresponder

import (
	"sync"
	"time"
)

// frameWindow counts the frames of one kind taken within the last interval,
// at most budget of them. Sessions of the process take from it concurrently.
type frameWindow struct {
	mu       sync.Mutex
	budget   int
	interval time.Duration
	taken    []time.Time
}

func newFrameWindow(budget int, interval time.Duration) *frameWindow {
	return &frameWindow{mu: sync.Mutex{}, budget: budget, interval: interval, taken: make([]time.Time, 0, budget)}
}

// take counts one frame at now, reporting false when the window is full. An
// entry stamped after now -- the clock stepped back -- counts as expired, so
// a step of the clock cannot keep the window full.
func (w *frameWindow) take(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	kept := w.taken[:0]
	for _, at := range w.taken {
		if !at.After(now) && now.Sub(at) < w.interval {
			kept = append(kept, at)
		}
	}

	w.taken = kept
	if len(w.taken) >= w.budget {
		return false
	}

	w.taken = append(w.taken, now)

	return true
}
