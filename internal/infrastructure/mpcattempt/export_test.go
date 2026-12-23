package mpcattempt

import (
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// KeyGenerationRoster exposes the key-generation party order to this
// package's tests.
func KeyGenerationRoster(version artifacts.VaultManifest) ([]ids.SignerID, error) {
	return rosterOrder(version)
}
