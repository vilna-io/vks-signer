//nolint:testpackage // exercises the unexported Stream.acceptLookup answering a pending lookupCall.
package hubclient

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

func TestAuthenticatedDirectoryRefusalIsNeverTransportUnreachable(t *testing.T) {
	t.Parallel()
	for _, code := range []relayv1.SignerBundleError{relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_INVALID_ARGUMENT, relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_NOT_FOUND, relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_INTERNAL, relayv1.SignerBundleError(99)} {
		t.Run(code.String(), func(t *testing.T) {
			t.Parallel()
			stream := &Stream{
				pending:  make(map[uuid.UUID]*lookupCall),
				requests: make(chan pairing.SignerFrame, 64),
				done:     make(chan struct{}),
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, err := stream.ResolveSigners(ctx, []ids.SignerID{ids.SignerID(uuid.New())})
				result <- err
			}()
			request := <-stream.requests
			response := relayv1.SignerBundleResult_builder{
				RequestId: request.DirectoryRequest.RequestID[:],
				Error:     new(code),
			}.Build()
			require.NoError(t, stream.acceptLookup(response))
			err := <-result
			require.ErrorIs(t, err, pairing.ErrRosterUntrusted)
			require.NotErrorIs(t, err, pairing.ErrDirectoryUnreachable)
		})
	}
}
