//nolint:testpackage // shares the package of the white-box tests in this directory.
package bootstrap

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// validDescriptor is the one shape CheckCryptoBackend accepts: every field
// named and the suite one this build actually declares. Each refusal case
// below starts from a copy of it and breaks exactly one field, so a failing
// case proves that field and nothing else.
func validDescriptor() mpc.Descriptor {
	return mpc.Descriptor{
		Suite:   protocol.SuiteValues()[0],
		Scheme:  protocol.SchemeECDSAMPC,
		Curve:   protocol.CurveSecp256k1,
		Backend: "cb-mpc",
		Version: "v1",
	}
}

// TestCheckCryptoBackend covers missing descriptors, missing required fields,
// unsupported suites, and valid metadata without loading a native backend.
func TestCheckCryptoBackend(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		descriptors []mpc.Descriptor
		refused     bool
	}{
		{
			name:        "no descriptors at all",
			descriptors: nil,
			refused:     true,
		},
		{
			name: "unnamed backend",
			descriptors: []mpc.Descriptor{func() mpc.Descriptor {
				d := validDescriptor()
				d.Backend = ""

				return d
			}()},
			refused: true,
		},
		{
			name: "unnamed version",
			descriptors: []mpc.Descriptor{func() mpc.Descriptor {
				d := validDescriptor()
				d.Version = ""

				return d
			}()},
			refused: true,
		},
		{
			name: "unnamed curve",
			descriptors: []mpc.Descriptor{func() mpc.Descriptor {
				d := validDescriptor()
				d.Curve = ""

				return d
			}()},
			refused: true,
		},
		{
			name: "suite this build does not declare",
			descriptors: []mpc.Descriptor{func() mpc.Descriptor {
				d := validDescriptor()
				d.Suite = protocol.Suite("cb-mpc/does-not-exist/v1")

				return d
			}()},
			refused: true,
		},
		{
			name:        "a valid descriptor",
			descriptors: []mpc.Descriptor{validDescriptor()},
			refused:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := CheckCryptoBackend(tc.descriptors)

			if !tc.refused {
				require.NoError(t, err)

				return
			}

			require.Error(t, err)
			require.ErrorIs(t, err, errorz.BackendFailure)
		})
	}
}
