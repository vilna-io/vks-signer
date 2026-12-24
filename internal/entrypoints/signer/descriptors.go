package signer

import (
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// The descriptor list crosses two vocabularies on its way from the crypto
// adapter to its readers, and both crossings live in this package because a
// composition root is the one place an infrastructure type and an application
// or wire shape are allowed to meet.
//
// What must never exist is a second source of truth. These values are what
// an account manifest's protocol block declares, which the manifest hash
// every attestation of the account carries covers, and they are compared
// against the manifest at convergence, so every reader below sees the ONE
// list the backend owns, and the graph tests pin the two projections against
// the same linked values.

// descriptorsForPairing maps the crypto adapter's own descriptors onto the
// session vocabulary the hello reports. It is the ONE place the two meet.
func descriptorsForPairing(backend *cbmpc.Backend) []pairing.BackendDescriptor {
	linked := backend.Descriptors()
	reported := make([]pairing.BackendDescriptor, 0, len(linked))

	for _, descriptor := range linked {
		reported = append(reported, pairing.BackendDescriptor{
			Suite:   descriptor.Suite,
			Curve:   descriptor.Curve,
			Backend: descriptor.Backend,
			Version: descriptor.Version,
		})
	}

	return reported
}
