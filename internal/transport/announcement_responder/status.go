package announcement_responder

import (
	"sync"

	"github.com/rs/zerolog/log"
)

// Status is the supervisor's operational state. It is process-local by
// design: the manager-facing API reads Postgres and nothing else,
// so this is an operator's signal in the log and a
// test's observation point, never an inter-process channel.
//
// UNPAIRED, CONNECTING and the reconnect backoff are all READY: a signer
// waiting for a Hub is a healthy signer, and flapping readiness on every
// reconnect is what turns an unreachable Hub into an orchestrator restart loop.
// Readiness is withdrawn for exactly two reasons,
// and both of them end the process.
type Status uint8

// The operational states, in the order a session passes through them.
const (
	StatusUnpaired Status = iota + 1
	StatusConnecting
	StatusConnected
	StatusBackoff
	StatusDraining
)

// String names the state for logs and assertions.
func (s Status) String() string {
	switch s {
	case StatusUnpaired:
		return "UNPAIRED"
	case StatusConnecting:
		return "CONNECTING"
	case StatusConnected:
		return "CONNECTED"
	case StatusBackoff:
		return "BACKOFF"
	case StatusDraining:
		return "DRAINING"
	default:
		return "UNKNOWN"
	}
}

// statusHolder is the one mutable cell of supervisor state readable from
// another goroutine: the interrupt sets DRAINING while the supervise loop is
// still running, and tests read it while both are.
type statusHolder struct {
	mu    sync.Mutex
	value Status
	// draining latches: once shutdown has begun, no session transition may
	// report the supervisor back into a running state. Without it a session
	// that reached CONNECTED a moment after the interrupt would overwrite
	// DRAINING and an operator would read "connected" out of a process that
	// is stopping.
	draining bool
}

func newStatusHolder(initial Status) *statusHolder {
	return &statusHolder{mu: sync.Mutex{}, value: initial, draining: false}
}

// set records next and logs the transition once, on change only: the
// supervise loop passes through the same states on every reconnect, and a line
// per pass would bury the transitions that mean something.
func (h *statusHolder) set(next Status) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.draining && next != StatusDraining {
		return
	}

	if next == StatusDraining {
		h.draining = true
	}

	if h.value == next {
		return
	}

	previous := h.value
	h.value = next

	log.Info().Str("from", previous.String()).Str("to", next.String()).Msg("signer session status changed")
}

func (h *statusHolder) get() Status {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.value
}
