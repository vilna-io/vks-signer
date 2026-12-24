package backuptest

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

const (
	// meshInboxSize buffers every ordered pair of parties. The library pushes
	// several messages of a round before any peer reads them, so unbuffered
	// channels would deadlock parties running in one process.
	meshInboxSize = 64
	// meshTimeout turns a protocol that stopped into a named failure rather
	// than a hung test.
	meshTimeout = time.Minute
	// ceremonyTimeout bounds a whole multi-party run.
	ceremonyTimeout = 2 * time.Minute
)

// errMesh is the leaf of every failure the in-memory mesh reports.
var errMesh = errors.New("mesh transport")

// mesh is one party's end of an in-memory transport between the parties of
// one ceremony. It is addressed by signer id, as the backend's transport is.
type mesh struct {
	self  ids.SignerID
	inbox map[ids.SignerID]chan []byte
	peers map[ids.SignerID]*mesh
}

// Send queues payload in the peer's inbox for this party.
func (m *mesh) Send(to ids.SignerID, payload []byte) error {
	peer, ok := m.peers[to]
	if !ok {
		return werr.Wrapf(errMesh, "%s: unknown peer %s", m.self, to)
	}

	inbox, ok := peer.inbox[m.self]
	if !ok {
		return werr.Wrapf(errMesh, "%s: peer %s has no inbox for us", m.self, to)
	}

	select {
	case inbox <- payload:
		return nil
	case <-time.After(meshTimeout):
		return werr.Wrapf(errMesh, "%s: send to %s blocked for %s", m.self, to, meshTimeout)
	}
}

// Receive takes the next payload the peer sent this party.
func (m *mesh) Receive(from ids.SignerID) ([]byte, error) {
	inbox, ok := m.inbox[from]
	if !ok {
		return nil, werr.Wrapf(errMesh, "%s: no inbox for %s", m.self, from)
	}

	select {
	case payload := <-inbox:
		return payload, nil
	case <-time.After(meshTimeout):
		return nil, werr.Wrapf(errMesh, "%s: receive from %s blocked for %s", m.self, from, meshTimeout)
	}
}

// newMesh gives every party a buffered channel per sender, so a party may
// send before its peer is ready to read. One mesh serves one ceremony.
func newMesh(parties []ids.SignerID) map[ids.SignerID]*mesh {
	transports := make(map[ids.SignerID]*mesh, len(parties))

	for _, party := range parties {
		inbox := make(map[ids.SignerID]chan []byte, len(parties)-1)

		for _, peer := range parties {
			if peer != party {
				inbox[peer] = make(chan []byte, meshInboxSize)
			}
		}

		transports[party] = &mesh{self: party, inbox: inbox, peers: nil}
	}

	for _, transport := range transports {
		transport.peers = transports
	}

	return transports
}

// runAll runs fn for every index concurrently and waits for all of them. A
// multi-party computation stops if one side is late, so the bounded wait is
// what turns a hang into a named failure.
func runAll(t *testing.T, count int, fn func(index int)) {
	t.Helper()

	done := make(chan struct{})

	go func() {
		defer close(done)

		var workers sync.WaitGroup

		for index := range count {
			workers.Go(func() { fn(index) })
		}

		workers.Wait()
	}()

	select {
	case <-done:
	case <-time.After(ceremonyTimeout):
		t.Fatal("the multi-party computation never finished")
	}
}
