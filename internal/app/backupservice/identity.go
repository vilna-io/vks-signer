package backupservice

import (
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// selfID reads this node's signer id from its identity custodian: the id
// every rule here judges a vault's seats against. Nothing a hub sends names
// it.
func selfID(ctx context.Context, signer Signer) (ids.SignerID, error) {
	identity, err := signer.Metadata(ctx)
	if err != nil {
		return ids.SignerID{}, werr.Wrapf(err, "reading this node's identity")
	}

	if identity.SignerID.IsZero() {
		return ids.SignerID{}, werr.Wrapf(errorz.BackendFailure, "the identity custodian names no signer")
	}

	return identity.SignerID, nil
}
