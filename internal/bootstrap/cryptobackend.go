package bootstrap

import (
	"slices"

	"github.com/gokern/werr/v2"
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
		return werr.Wrapf(errorz.BackendFailure, "the crypto backend reports no descriptors at all")
	}

	declared := protocol.SuiteValues()

	for _, descriptor := range descriptors {
		switch {
		case descriptor.Backend == "":
			return werr.Wrapf(errorz.BackendFailure, "the crypto backend does not name itself")
		case descriptor.Version == "":
			return werr.Wrapf(errorz.BackendFailure, "the crypto backend does not name its version")
		case descriptor.Curve == "":
			return werr.Wrapf(errorz.BackendFailure, "the crypto backend does not name its curve")
		}

		if !slices.Contains(declared, descriptor.Suite) {
			return werr.Wrapf(
				errorz.BackendFailure,
				"the crypto backend reports suite %q, which this build does not declare",
				descriptor.Suite,
			)
		}
	}

	return nil
}
