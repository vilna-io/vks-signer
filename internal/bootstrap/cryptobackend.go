package bootstrap

import (
	"fmt"
	"slices"

	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// CheckCryptoBackend rejects empty or unsupported backend descriptors before
// startup. Attestations bind these descriptors, so invalid local metadata is
// a process failure, not a peer refusal.
//
// Accept descriptors rather than a concrete native backend: this package is
// shared with the API entrypoint, which must not link the signer's CGO graph.
func CheckCryptoBackend(descriptors []mpc.Descriptor) error {
	if len(descriptors) == 0 {
		return fmt.Errorf("the crypto backend reports no descriptors at all: %w", errorz.BackendFailure)
	}

	declared := protocol.SuiteValues()

	for _, descriptor := range descriptors {
		switch {
		case descriptor.Backend == "":
			return fmt.Errorf("the crypto backend does not name itself: %w", errorz.BackendFailure)
		case descriptor.Version == "":
			return fmt.Errorf("the crypto backend does not name its version: %w", errorz.BackendFailure)
		case descriptor.Curve == "":
			return fmt.Errorf("the crypto backend does not name its curve: %w", errorz.BackendFailure)
		}

		if !slices.Contains(declared, descriptor.Suite) {
			return fmt.Errorf(
				"the crypto backend reports suite %q, which this build does not declare: %w",
				descriptor.Suite, errorz.BackendFailure)
		}
	}

	return nil
}
