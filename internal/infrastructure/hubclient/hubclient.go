package hubclient

import (
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"
)

// newRelayClient names the one generated client this adapter is built on.
// Wrapping the constructor keeps the generated vocabulary inside this file's
// import list rather than spread across the package.
func newRelayClient(connection grpc.ClientConnInterface) relayv1.SignerRelayClient {
	return relayv1.NewSignerRelayClient(connection)
}
