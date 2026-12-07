package bootstrap

import (
	"context"

	"github.com/gokern/werr/v2"

	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

// Both processes open the same identity material through capability-specific
// adapters. Centralized wiring keeps those adapters dependent on domain ports.

// OpenAPICustody opens read and manager-signing capabilities. It never creates or
// replaces signer identity and refuses to start without existing custody.
func OpenAPICustody(
	ctx context.Context,
	dataDir string,
	reader domainsigner.IdentityReader,
) (*keyprotector.APICustodian, error) {
	custodian, err := keyprotector.OpenAPI(ctx, dataDir, reader)
	if err != nil {
		return nil, werr.Wrapf(err, "opening API identity custodian")
	}

	return custodian, nil
}

// OpenSignerCustody opens the signer process's half — the step-5 custody
// opening. The signer is the sole first-boot initializer, so
// this call creates the master key and the identity when neither exists, and
// fails closed rather than minting a replacement when either is unusable.
func OpenSignerCustody(
	ctx context.Context,
	dataDir string,
	store domainsigner.IdentityStore,
) (*keyprotector.SignerCustodian, error) {
	custodian, err := keyprotector.OpenSigner(ctx, dataDir, store)
	if err != nil {
		return nil, werr.Wrapf(err, "opening signer identity custodian")
	}

	return custodian, nil
}
