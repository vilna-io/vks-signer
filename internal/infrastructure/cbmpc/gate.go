package cbmpc

import (
	"context"

	"github.com/gokern/werr/v2"
)

// gate is the one slot every computing call into cb-mpc takes, so that no
// two library steps run at once. A backend is one process's library, so the
// process holds one backend and through it one gate.
//
// It is held only while the library computes. A backup call holds it for one
// library call at a time. A ceremony takes it at entry and gives it back on
// return, but its transport (transportShim) gives it up around every Send and
// Receive and takes it again before handing control back to the library: a
// ceremony waiting for a peer holds no gate, so two ceremonies started in
// opposite orders on two nodes cannot wait for each other's gate, and parties
// of one ceremony may share one backend.
//
// It is the outermost wait in the signer. Nothing in Backend waits for it
// while holding anything else, and no caller may wait for it while holding a
// custody gate.
//
// Every holder holds it for one computing step -- a ceremony's step between
// two transport calls, or one backup library call -- so every wait for it is
// bounded by such steps. Waiters are served in the order they arrived: a
// buffered channel hands a freed slot to its longest-waiting sender. A
// ceremony that arrives while a backup call runs therefore waits for that one
// call, and never for the rest of the backup unit, which queues behind it for
// each of its later calls.
type gate chan struct{}

func newGate() gate { return make(gate, 1) }

// observer lets this package's tests watch the gate, the private scalar, the
// attached key blob and the decryption part. Every field is nil in a production backend.
type observer struct {
	// waiting runs before the gate is asked for.
	waiting func(ctx context.Context)
	// held runs once the gate is taken, before the library call it guards.
	held func(ctx context.Context)
	// released runs just before the gate is given back.
	released func(ctx context.Context)
	// scalar sees a private scalar while it is live: the one EncryptShare
	// detaches and the one RestoreShare restores.
	scalar func(scalar []byte)
	// blob sees the key blob RestoreShare attaches while it is live.
	blob func(blob []byte)
	// part sees the library's buffer of the decryption part
	// DecryptRestorePart makes while it is live.
	part func(part []byte)
}

// hold takes the gate, or returns ctx's error if ctx ends first. A context
// that has ended never takes the gate, even when the gate is free.
// release gives the gate back and must be called exactly once.
func (b *Backend) hold(ctx context.Context) (func(), error) {
	if b.observe.waiting != nil {
		b.observe.waiting(ctx)
	}

	err := ctx.Err()
	if err != nil {
		return nil, werr.Wrapf(err, "waiting for the library")
	}

	select {
	case <-ctx.Done():
		return nil, werr.Wrapf(ctx.Err(), "waiting for the library")
	case b.gate <- struct{}{}:
	}

	// When the context ended while the slot came free, select may have picked
	// either case; the context wins.
	err = ctx.Err()
	if err != nil {
		<-b.gate

		return nil, werr.Wrapf(err, "waiting for the library")
	}

	if b.observe.held != nil {
		b.observe.held(ctx)
	}

	return func() {
		if b.observe.released != nil {
			b.observe.released(ctx)
		}

		<-b.gate
	}, nil
}

// heldCall runs fn under the gate.
func heldCall[T any](ctx context.Context, b *Backend, fn func() (T, error)) (T, error) {
	release, err := b.hold(ctx)
	if err != nil {
		var none T

		return none, err
	}
	defer release()

	return fn()
}

// yield gives the gate up while a ceremony waits on its transport. The caller
// holds it.
func (b *Backend) yield(ctx context.Context) {
	if b.observe.released != nil {
		b.observe.released(ctx)
	}

	<-b.gate
}

// resume takes the gate again after a transport call, unconditionally: the
// library runs on once the callback returns, whatever the context says, so it
// must hold the gate then. The wait is bounded by one computing step of each
// holder ahead of it.
func (b *Backend) resume(ctx context.Context) {
	b.gate <- struct{}{}

	if b.observe.held != nil {
		b.observe.held(ctx)
	}
}
