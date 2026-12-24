package accountservice

import (
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
)

// BackendDescriptors is the seam the admission gate judges suites through:
// the MPC adapter answers which protocol descriptors this build can run
// ceremonies for. The account manifest's own Validate has already pinned the
// suite's scheme and curve to each other, so the gate matches on the suite
// alone.
//
// The vocabulary is domain/mpc's own Descriptor, not a copy declared here:
// the descriptor list is hashed into every key generation attestation and
// compared against the manifest at convergence, so a second type would be a
// second source of truth to keep in step. The adapter satisfies this interface
// directly, and the composition root is where the concrete backend is bound
// to it — the application package imports the domain
// vocabulary and no adapter.
type BackendDescriptors interface {
	Descriptors() []mpc.Descriptor
}
