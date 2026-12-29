package backuptest

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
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

// Mesh is one party's end of an in-memory transport between the parties of
// one ceremony. It is addressed by signer id, as the backend's transport and
// an attempt's are.
type Mesh struct {
	self  ids.SignerID
	inbox map[ids.SignerID]chan []byte
	peers map[ids.SignerID]*Mesh
}

// Send queues payload in the peer's inbox for this party.
func (m *Mesh) Send(to ids.SignerID, payload []byte) error {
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
func (m *Mesh) Receive(from ids.SignerID) ([]byte, error) {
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

// NewMesh gives every party a buffered channel per sender, so a party may
// send before its peer is ready to read. One mesh serves one ceremony.
func NewMesh(parties []ids.SignerID) map[ids.SignerID]*Mesh {
	transports := make(map[ids.SignerID]*Mesh, len(parties))

	for _, party := range parties {
		inbox := make(map[ids.SignerID]chan []byte, len(parties)-1)

		for _, peer := range parties {
			if peer != party {
				inbox[peer] = make(chan []byte, meshInboxSize)
			}
		}

		transports[party] = &Mesh{self: party, inbox: inbox, peers: nil}
	}

	for _, transport := range transports {
		transport.peers = transports
	}

	return transports
}

// RunAll runs fn for every index concurrently and waits for all of them. A
// multi-party computation stops if one side is late, so the bounded wait is
// what turns a hang into a named failure.
func RunAll(t pgtest.Setup, count int, fn func(index int)) {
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
		require.FailNow(t, "the multi-party computation never finished")
	}
}

// SignTogether has quorum sign digest under version, each member with its
// share in shares on its own backend over a mesh of its own, the way a
// signing ceremony runs, and returns the one signature the library hands the
// quorum's first member.
func SignTogether(
	t *testing.T,
	quorum []Party,
	version artifacts.VaultManifest,
	suite protocol.Suite,
	shares map[ids.SignerID]mpc.Material,
	digest [32]byte,
) []byte {
	t.Helper()

	signature, errs := SignEach(t, quorum, version, suite, shares, digest)

	for _, party := range quorum {
		require.NoErrorf(t, errs[party.ID], "the signature of party %s", party.ID)
	}

	require.NotNil(t, signature, "the quorum's first member receives the one signature")

	return signature
}

// SignEach is SignTogether for a test that judges every member's outcome
// itself: it returns the signature the quorum's first member received, nil
// unless it received exactly one, and the error of every member that failed,
// keyed by its signer id.
func SignEach(
	t *testing.T,
	quorum []Party,
	version artifacts.VaultManifest,
	suite protocol.Suite,
	shares map[ids.SignerID]mpc.Material,
	digest [32]byte,
) ([]byte, map[ids.SignerID]error) {
	t.Helper()

	members := make([]ids.SignerID, len(quorum))
	for i, party := range quorum {
		members[i] = party.ID
	}

	transports := NewMesh(members)
	signatures := make([][]chain.Signature, len(members))
	errs := make([]error, len(members))

	RunAll(t, len(members), func(i int) {
		party := quorum[i]
		signatures[i], errs[i] = party.signDigests(t.Context(), cbmpc.SignDigestsRequest{
			Self: party.ID, Quorum: members, Version: version, Suite: suite, MaterialSuite: suite,
			Requests: []chain.SigningRequest{{Index: 0, Message: digest[:], Label: "transaction"}},
		}, shares[party.ID], transports[party.ID])
	})

	failed := make(map[ids.SignerID]error)

	for i, member := range members {
		if errs[i] != nil {
			failed[member] = errs[i]
		}
	}

	if len(signatures[0]) != 1 {
		return nil, failed
	}

	return signatures[0][0].Value, failed
}
