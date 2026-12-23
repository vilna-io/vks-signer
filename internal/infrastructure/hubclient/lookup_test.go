//nolint:testpackage // exercises the unexported Stream.acceptLookup, lookupCall bookkeeping and pending map of the directory lookup.
package hubclient

import (
	"context"
	"io"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

func TestLookupConcurrentCorrelations(t *testing.T) {
	t.Parallel()
	stream := &Stream{
		pending:  make(map[uuid.UUID]*lookupCall),
		requests: make(chan pairing.SignerFrame, 64),
		done:     make(chan struct{}),
	}
	results := make(chan lookupResult, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() {
			bundle, err := stream.ResolveSigners(t.Context(), []ids.SignerID{ids.SignerID(uuid.New())})
			results <- lookupResult{bundles: bundle, err: err}
		})
	}
	queued := make([]pairing.SignerFrame, 0, 2)
	for range 2 {
		select {
		case frame := <-stream.requests:
			queued = append(queued, frame)
		case failure := <-results:
			require.NoError(t, failure.err, "lookup must queue on authenticated stream")
		case <-t.Context().Done():
			t.Fatal("lookup did not queue")
		}
	}
	require.NotEqual(t, queued[0].DirectoryRequest.RequestID, queued[1].DirectoryRequest.RequestID)
	for _, q := range slices.Backward(queued) {
		request := q.DirectoryRequest
		id := request.SignerIDs[0].UUID()
		result := relayv1.SignerBundleResult_builder{
			RequestId: request.RequestID[:],
			Response: relayv1.SignerBundleResponse_builder{
				Bundles: []*relayv1.SignerBundle{
					relayv1.SignerBundle_builder{
						SignerId:            id[:],
						IdentityPublicKey:   make([]byte, 32),
						EncryptionPublicKey: make([]byte, 32),
					}.Build(),
				},
			}.Build(),
		}.Build()
		require.NoError(t, stream.acceptLookup(result))
	}
	workers.Wait()
	for range 2 {
		result := <-results
		require.NoError(t, result.err)
		require.Len(t, result.bundles, 1)
	}
}

func TestLookupLateResponseCannotCompleteNewSession(t *testing.T) {
	t.Parallel()
	old := &Stream{
		pending:  make(map[uuid.UUID]*lookupCall),
		requests: make(chan pairing.SignerFrame, 64),
		done:     make(chan struct{}),
	}
	current := &Stream{
		pending:  make(map[uuid.UUID]*lookupCall),
		requests: make(chan pairing.SignerFrame, 64),
		done:     make(chan struct{}),
	}
	oldCtx, cancelOld := context.WithCancel(t.Context())
	defer cancelOld()
	oldResult := make(chan lookupResult, 1)
	newCtx, cancelNew := context.WithCancel(t.Context())
	defer cancelNew()
	newResult := make(chan lookupResult, 1)
	signerID := ids.SignerID(uuid.New())
	go func() {
		bundles, err := old.ResolveSigners(oldCtx, []ids.SignerID{signerID})
		oldResult <- lookupResult{bundles: bundles, err: err}
	}()
	oldRequest := <-old.requests
	cancelOld()
	require.ErrorIs(t, (<-oldResult).err, pairing.ErrDirectoryUnreachable)
	go func() {
		bundles, err := current.ResolveSigners(newCtx, []ids.SignerID{signerID})
		newResult <- lookupResult{bundles: bundles, err: err}
	}()
	newRequest := <-current.requests
	result := relayv1.SignerBundleResult_builder{
		RequestId: oldRequest.DirectoryRequest.RequestID[:],
		Error:     new(relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_NOT_FOUND),
	}.Build()
	require.ErrorIs(t, current.acceptLookup(result), pairing.ErrUndecodableFrame)
	require.ErrorIs(t, old.acceptLookup(result), pairing.ErrUndecodableFrame)
	select {
	case <-newResult:
		t.Fatal("old-session reply completed current lookup")
	default:
	}
	result.SetRequestId(newRequest.DirectoryRequest.RequestID[:])
	require.NoError(t, current.acceptLookup(result))
	require.ErrorIs(t, (<-newResult).err, pairing.ErrRosterUntrusted)
	require.ErrorIs(t, current.acceptLookup(result), pairing.ErrUndecodableFrame, "duplicate reply must be refused")
}

type captureLookupStream struct {
	grpc.ClientStream

	sent   int
	frames []*relayv1.HubFrame
}

func (s *captureLookupStream) Send(*relayv1.SignerFrame) error {
	s.sent++

	return nil
}
func (s *captureLookupStream) Recv() (*relayv1.HubFrame, error) {
	if len(s.frames) == 0 {
		return nil, io.EOF
	}
	frame := s.frames[0]
	s.frames = s.frames[1:]

	return frame, nil
}

func TestCanceledLookupDoesNotSendQueuedRequest(t *testing.T) {
	t.Parallel()
	wire := &captureLookupStream{}
	stream := &Stream{
		stream:   wire,
		pending:  make(map[uuid.UUID]*lookupCall),
		requests: make(chan pairing.SignerFrame, 64),
		done:     make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(t.Context())
	finished := make(chan error, 1)
	go func() {
		_, err := stream.ResolveSigners(ctx, []ids.SignerID{ids.SignerID(uuid.New())})
		finished <- err
	}()
	request := <-stream.requests
	cancel()
	require.ErrorIs(t, <-finished, pairing.ErrDirectoryUnreachable)
	require.NoError(t, stream.Send(request))
	require.Zero(t, wire.sent, "a canceled queued lookup must not be transmitted later")
}

func TestInboundHelloSchemaRefusesShortProof(t *testing.T) {
	t.Parallel()
	hubID := uuid.New()
	signerID := uuid.New()
	hello := relayv1.HubHello_builder{
		HubId:                hubID[:],
		SignerId:             signerID[:],
		HubIdentityPublicKey: make([]byte, 32),
		Nonce:                make([]byte, 32),
		SentAtUnixMs:         new(int64(0)),
		ProtocolVersion:      new(uint64(protocol.SignerProtocolV2)),
		IdentitySignature:    make([]byte, 63),
		HubReleaseVersion:    new("1.0.0"),
		Support: relayv1.SupportStatus_builder{
			State:         relayv1.SupportState_SUPPORT_STATE_SUPPORTED.Enum(),
			LatestRelease: new("1.0.0"),
		}.Build(),
	}.Build()
	frame := &relayv1.HubFrame{}
	frame.SetHubHello(hello)
	wire := &captureLookupStream{frames: []*relayv1.HubFrame{frame}}
	stream := &Stream{stream: wire}
	decoded, err := stream.Recv()
	require.ErrorIs(
		t,
		err,
		pairing.ErrUndecodableFrame,
		"invalid session proof shape must be refused at actual adapter boundary",
	)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "a malformed hello must not end the process")
	require.Equal(t, pairing.HubFrameHello, decoded.Kind)
}

// A refusal outside the contract -- here one carrying no signature at all --
// is a refusal this signer cannot verify, which is one failed connection
// attempt. It must not read as a frame outside the contract, which ends the
// process: anything that can reach the stream could otherwise stop the signer
// with one frame.
func TestAnUpdateRequiredOutsideTheContractIsUndecodableNotUnmappable(t *testing.T) {
	t.Parallel()

	hubID, signerID := uuid.New(), uuid.New()
	refusal := relayv1.UpdateRequired_builder{
		HubId: hubID[:], SignerId: signerID[:], HelloNonce: make([]byte, 32),
		MinimumRelease: new("0.11.0"), Reason: new("line_expired"),
	}.Build()
	frame := &relayv1.HubFrame{}
	frame.SetUpdateRequired(refusal)

	stream := &Stream{stream: &captureLookupStream{frames: []*relayv1.HubFrame{frame}}}
	decoded, err := stream.Recv()

	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
	require.Equal(t, pairing.HubFrameUpdateRequired, decoded.Kind)
}

func TestMatchedDirectoryReplyIsVisibleToSessionLiveness(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	call := &lookupCall{requested: []ids.SignerID{ids.SignerID(uuid.New())}, result: make(chan lookupResult, 1)}
	result := relayv1.SignerBundleResult_builder{
		RequestId: id[:],
		Error:     new(relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_NOT_FOUND),
	}.Build()
	wireFrame := &relayv1.HubFrame{}
	wireFrame.SetSignerBundleResult(result)
	wire := &captureLookupStream{frames: []*relayv1.HubFrame{wireFrame}}
	stream := &Stream{stream: wire, pending: map[uuid.UUID]*lookupCall{id: call}}
	frame, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(
		t,
		pairing.HubFrameDirectoryActivity,
		frame.Kind,
		"session reader must observe actual inbound directory activity",
	)
	require.ErrorIs(t, (<-call.result).err, pairing.ErrRosterUntrusted)
}

func TestLookupPendingBoundAndCloseCancellation(t *testing.T) {
	t.Parallel()
	connection, err := grpc.NewClient("passthrough:///unused", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	stream := newStream(connection, &captureLookupStream{}, func() {}, nil)
	t.Cleanup(func() { require.NoError(t, stream.Close()) })
	results := make(chan error, 64)
	for range 64 {
		go func() {
			_, err := stream.ResolveSigners(t.Context(), []ids.SignerID{ids.SignerID(uuid.New())})
			results <- err
		}()
		<-stream.requests
	}
	_, err = stream.ResolveSigners(t.Context(), []ids.SignerID{ids.SignerID(uuid.New())})
	require.ErrorIs(t, err, pairing.ErrDirectoryUnreachable, "pending map must remain bounded")
	require.NoError(t, stream.Close())
	for range 64 {
		require.ErrorIs(
			t,
			<-results,
			pairing.ErrDirectoryUnreachable,
			"Close must release every current-session waiter",
		)
	}
	stream.lookupMu.Lock()
	require.Empty(t, stream.pending)
	stream.lookupMu.Unlock()
	_, err = stream.ResolveSigners(t.Context(), []ids.SignerID{ids.SignerID(uuid.New())})
	require.ErrorIs(t, err, pairing.ErrDirectoryUnreachable, "closed session cannot accept another lookup")
	require.NoError(t, stream.Close())
}
