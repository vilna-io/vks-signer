package statusservice

import "sync/atomic"

// Process is the API process's own state as a manager sees it while the API is
// stopping. The HTTP task withdraws it at the same moment it withdraws probe
// readiness, so the routing delay — during which the server keeps answering —
// is visible to a client rather than only to an orchestrator.
type Process struct {
	draining atomic.Bool
}

var _ Lifecycle = (*Process)(nil)

func NewProcess() *Process {
	return &Process{draining: atomic.Bool{}}
}

// Drain moves the process to draining. It is one-way and safe to call from any
// goroutine, including more than once.
func (p *Process) Drain() {
	p.draining.Store(true)
}

// Draining tells whether Drain has been called.
func (p *Process) Draining() bool {
	return p.draining.Load()
}
