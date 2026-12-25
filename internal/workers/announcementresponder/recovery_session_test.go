package announcementresponder_test

import (
	"context"
	"crypto/rand"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	transport "github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// Retention retries an exact original after a transient refusal. The fake
// publisher holds later storage receipts until that predecessor succeeds.
func TestRetainedEnvelopeRetriesAfterOverloadOnSameSession(t *testing.T) {
	t.Parallel()

	runRecoverySession(t, pairing.ErrorControlOverload)
}

func TestRetainedEnvelopeRetriesLostStoredOnSameSession(t *testing.T) {
	t.Parallel()

	runRecoverySession(t, pairing.ErrorUnspecified)
}

func runRecoverySession(t *testing.T, refusal pairing.ErrorCode) {
	t.Helper()
	overload := refusal == pairing.ErrorControlOverload
	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)
	peerKey, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)
	selfID := ids.SignerID(uuid.New())
	peerID := ids.SignerID(uuid.New())
	crypto := &recoverySealer{private: private}
	relay := workersannouncementresponder.NewRelay(crypto, recoveryNoAttempts{}, time.Now)
	binding := mpc.AttemptBinding{
		AttemptID: ids.AttemptID(uuid.New()), AccountID: ids.AccountID(uuid.New()),
		AccountManifestHash: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		KeyEpoch:            0, Suite: protocol.SuiteCBMPCEcdsaMPACv1, Kind: account.AttemptKindDKG,
		ExpiresAtUnixMs: time.Now().Add(time.Minute).UnixMilli(),
	}
	opened, err := relay.Open(t.Context(), binding, pairing.Roster{
		peerID: {IdentityPublicKey: public, EncryptionPublicKey: peerKey},
	}, selfID)
	require.NoError(t, err)
	t.Cleanup(func() { opened.Quiesce(); opened.Release() })
	peer := newRecoverySessionPeer(sessiontest.NewHub(t))
	peer.overload = overload
	worker := &recoveryWorker{
		Worker: workersannouncementresponder.New(
			workersannouncementresponder.Dependencies{Relay: relay, Now: time.Now},
		),
		attached: make(chan struct{}),
		stored:   make(chan pairing.RelayReceipt, 8),
	}
	supervisor := transport.NewSupervisor(transport.Dependencies{
		Dialer: peer, Pairings: sessiontest.NewPairings(peer.hub), Transactions: sessiontest.Transactions{},
		Identity: sessiontest.Identity{
			SignerID: selfID, Public: public, Private: private,
		},
		Control: sessiontest.Silent{}, MPC: worker, Drain: sessiontest.NoDrain{},
		Settings: sessiontest.NewSettings(), Support: sessiontest.Support{}, Config: sessiontest.Config(),
	}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	group := taskgroup.New()
	group.Add(supervisor.Task(func() {}))
	finished := make(chan error, 1)
	go func() { finished <- group.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-finished:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Error("the real session did not stop after cancellation")
		}
	})
	select {
	case <-worker.attached:
	case <-time.After(5 * time.Second):
		t.Fatal("the authenticated session never attached")
	}
	require.NoError(t, opened.Transport.Send(peerID, []byte("first native round")))
	first := recoveryEnvelopeWithin(t, peer.offered)
	require.Equal(t, uint64(1), first.Sequence)
	if overload {
		select {
		case <-peer.refusalRead:
		case <-time.After(5 * time.Second):
			t.Fatal("the real session reader never received correlated CONTROL_OVERLOAD")
		}
	}
	require.NoError(t, opened.Transport.Send(peerID, []byte("second native round")))
	second := recoveryEnvelopeWithin(t, peer.offered)
	require.Equal(t, uint64(2), second.Sequence)
	if !overload {
		requireRecoveryStored(t, worker.stored, second.MessageID)
	}
	repeated := recoveryEnvelopeWithin(t, peer.offered)
	require.Equal(t, first, repeated, "retry changed the sealed original envelope")
	require.Equal(t, binding.ExpiresAtUnixMs, repeated.ExpiresAtUnixMs, "retry changed the signed lease window")
	require.Equal(t, int64(2), crypto.sealed.Load(), "retry sealed another envelope")
	require.NoError(t, opened.Context.Err(), "retry ended the live attempt")
	require.Equal(t, int64(1), peer.connections.Load(), "retry replaced the surviving session")
	requireRecoveryStored(t, worker.stored, first.MessageID)
	if overload {
		requireRecoveryStored(t, worker.stored, second.MessageID)
	}
	// The same bounded replay pass may have queued one exact successor before
	// its stored receipt was read; that admitted duplicate is allowed to finish.
	if overload {
		select {
		case extra := <-peer.offered:
			require.Equal(t, second, extra)
		case <-time.After(100 * time.Millisecond):
		}
	}
	select {
	case extra := <-peer.offered:
		t.Fatalf("stored original retried in a later recovery opportunity: %s", extra.MessageID)
	case <-time.After(1100 * time.Millisecond):
	}
}

type recoveryWorker struct {
	*workersannouncementresponder.Worker

	attached chan struct{}
	stored   chan pairing.RelayReceipt
}

func (w *recoveryWorker) Attach(link workersannouncementresponder.Link) workersannouncementresponder.Attachment {
	detach := w.Worker.Attach(link)
	close(w.attached)

	return detach
}

func (w *recoveryWorker) Stored(ctx context.Context, receipt pairing.RelayReceipt) error {
	err := w.Worker.Stored(ctx, receipt)
	if err != nil {
		return err
	}
	w.stored <- receipt

	return nil
}

type recoveryNoAttempts struct{}

func (recoveryNoAttempts) Attempt(context.Context, ids.AttemptID) (*account.Attempt, bool, error) {
	return nil, false, nil
}

type recoverySealer struct {
	private identity.PrivateKey
	sealed  atomic.Int64
}

func (s *recoverySealer) SealEnvelope(
	_ context.Context,
	header envelope.Header,
	recipient envelope.EncryptionPublicKey,
	plaintext []byte,
) (*envelope.Envelope, error) {
	s.sealed.Add(1)

	return envelope.Seal(rand.Reader, header, s.private, recipient, plaintext)
}

func (*recoverySealer) OpenEnvelope(context.Context, *envelope.Envelope, identity.PublicKey) ([]byte, error) {
	panic("this sender-only regression must not receive a peer envelope")
}

func recoveryEnvelopeWithin(t *testing.T, offered <-chan pairing.Envelope) pairing.Envelope {
	t.Helper()
	select {
	case value := <-offered:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("retained envelope was not offered again on the same authenticated session")

		return pairing.Envelope{}
	}
}

// recoverySessionPeer controls only the remote failure boundary; Relay,
// Worker, signed handshake, session dispatch and serialized writer stay real.
type recoverySessionPeer struct {
	hub         *sessiontest.Hub
	inbound     chan pairing.HubFrame
	offered     chan pairing.Envelope
	refusalRead chan struct{}
	done        chan struct{}
	closeOnce   sync.Once
	refusalOnce sync.Once
	connections atomic.Int64
	first       ids.MessageID
	pending     *pairing.Envelope
	published   bool
	overload    bool
}

func newRecoverySessionPeer(hub *sessiontest.Hub) *recoverySessionPeer {
	return &recoverySessionPeer{
		hub: hub, inbound: make(chan pairing.HubFrame, 64), offered: make(chan pairing.Envelope, 64),
		refusalRead: make(chan struct{}), done: make(chan struct{}),
	}
}

func (p *recoverySessionPeer) Connect(context.Context, string) (transport.Stream, error) {
	p.connections.Add(1)

	return p, nil
}

func (p *recoverySessionPeer) Send(frame pairing.SignerFrame) error {
	switch frame.Kind {
	case pairing.SignerFrameHello:
		p.inbound <- pairing.HubFrame{Kind: pairing.HubFrameHello, Hello: p.hub.Hello(frame.Hello.SignerID, frame.Hello.HubNonce)}
	case pairing.SignerFrameHeartbeat:
		p.inbound <- pairing.HubFrame{Kind: pairing.HubFrameHeartbeat, Heartbeat: frame.Heartbeat}
	case pairing.SignerFrameEnvelope:
		value := *frame.Envelope
		p.offered <- value
		switch {
		case p.first.IsZero():
			p.first = value.MessageID
			if p.overload {
				for range 4 {
					p.inbound <- pairing.HubFrame{Kind: pairing.HubFrameError, Error: &pairing.ProtocolError{
						Code: pairing.ErrorControlOverload, AttemptID: value.AttemptID, MessageID: value.MessageID,
						AccountID: value.AccountID, AccountManifestHash: value.AccountManifestHash, KeyEpoch: new(value.KeyEpoch),
					}}
				}
			}
		case p.overload && !p.published:
			if value.MessageID != p.first {
				p.pending = &value

				return nil
			}
			p.published = true
			p.confirm(value)
			if p.pending != nil {
				p.confirm(*p.pending)
				p.pending = nil
			}
		default:
			p.confirm(value)
		}

	case pairing.SignerFrameUnknown, pairing.SignerFrameResponse, pairing.SignerFrameRelayAccepted,
		pairing.SignerFrameError, pairing.SignerFrameDirectoryRequest,
		pairing.SignerFrameVaultLineageRequest, pairing.SignerFrameVaultConflictReport,
		pairing.SignerFrameRecoveryKeyAnnouncement, pairing.SignerFrameShareBackup,
		pairing.SignerFrameBackupAttestation, pairing.SignerFrameShareRestorePart,
		pairing.SignerFrameShareRestoreAttestation, pairing.SignerFrameBackupInventory:
		panic("unexpected signer control frame in recovery session")
	default:
		panic("unknown signer frame in recovery session")
	}

	return nil
}

func (p *recoverySessionPeer) Recv() (pairing.HubFrame, error) {
	select {
	case frame := <-p.inbound:
		if frame.Kind == pairing.HubFrameError {
			p.refusalOnce.Do(func() { close(p.refusalRead) })
		}

		return frame, nil
	case <-p.done:
		return pairing.HubFrame{}, io.EOF
	}
}

func (p *recoverySessionPeer) Close() error {
	p.closeOnce.Do(func() { close(p.done) })

	return nil
}

func (*recoverySessionPeer) ResolveSigners(context.Context, []ids.SignerID) ([]pairing.SignerBundle, error) {
	panic("this pre-resolved attempt must not perform directory lookup")
}

func requireRecoveryStored(t *testing.T, receipts <-chan pairing.RelayReceipt, want ids.MessageID) {
	t.Helper()
	select {
	case receipt := <-receipts:
		require.Equal(t, want, receipt.MessageID, "publisher crossed an unconfirmed predecessor")
	case <-time.After(5 * time.Second):
		t.Fatal("the real Worker did not process the stored receipt")
	}
}

func (p *recoverySessionPeer) confirm(value pairing.Envelope) {
	p.inbound <- pairing.HubFrame{Kind: pairing.HubFrameRelayStored, RelayStored: &pairing.RelayReceipt{
		AttemptID: value.AttemptID, MessageID: value.MessageID,
	}}
}
