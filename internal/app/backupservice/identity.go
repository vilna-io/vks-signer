package backupservice

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// selfID reads this node's signer id from its identity custodian: the id
// every rule here judges a vault's seats against. Nothing a hub sends names
// it.
func selfID(ctx context.Context, signer Signer) (ids.SignerID, error) {
	self, err := selfIdentity(ctx, signer)
	if err != nil {
		return ids.SignerID{}, err
	}

	return self.SignerID, nil
}

// selfIdentity reads this node's public identity from its identity
// custodian.
func selfIdentity(ctx context.Context, signer Signer) (domainsigner.Identity, error) {
	self, err := signer.Metadata(ctx)
	if err != nil {
		return domainsigner.Identity{}, werr.Wrapf(err, "reading this node's identity")
	}

	if self.SignerID.IsZero() {
		return domainsigner.Identity{}, werr.Wrapf(errorz.BackendFailure, "the identity custodian names no signer")
	}

	return self, nil
}

// holderKeys returns the identity key of every holder of current, by
// vault.HolderKeys, with the node's own key from its identity custodian.
func holderKeys(
	current vault.Version, certificate *artifacts.AccountCertificate, self domainsigner.Identity,
) (map[uuid.UUID]identity.PublicKey, error) {
	keys, err := vault.HolderKeys(current, certificate, self.SignerID, self.IdentityPublicKey)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the holders' identity keys")
	}

	return keys, nil
}
