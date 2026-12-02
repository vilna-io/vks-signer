package api

import (
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
)

// noCeremonyDescriptors refuses ceremony admission in the API process.
// Only the signer process runs DKG, activation and signing. Returning no
// supported suites avoids linking the native backend into this read/API graph;
// account Get and ListAndCount do not consult ceremony admission.
type noCeremonyDescriptors struct{}

func (noCeremonyDescriptors) Descriptors() []mpc.Descriptor { return nil }
