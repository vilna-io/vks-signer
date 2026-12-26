package backuptest

import (
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
)

// Recertified is previous relabelled as a later certificate of the same
// account: the same account id, key, address and shares, key epoch
// keyEpoch, the vault version version, previous's hash as the certificate
// it continues; its attestations, tests and acceptances are previous's.
// The core does not verify it: it serves the readers that verify nothing
// and the fixtures that write the rows a later state leaves. previous is of
// the second layout. Test support only.
func Recertified(t *testing.T, previous Account, version artifacts.VaultManifest, keyEpoch uint64) Account {
	t.Helper()

	require.Equal(t, artifacts.AccountCertificateVersion2, previous.Certificate.Version,
		"a recertified account continues a certificate of the second layout")
	require.Positive(t, keyEpoch, "a later certificate is above key epoch zero")

	manifest := previous.Manifest
	manifest.VaultHash = version.Hash()
	manifest.KeyEpoch = keyEpoch

	certificate := *previous.Certificate
	certificate.VaultManifest = version
	certificate.VaultHash = version.Hash()
	certificate.AccountManifest = manifest
	certificate.AccountManifestHash = manifest.Hash()
	certificate.KeyEpoch = keyEpoch
	certificate.PreviousCertificateHash = previous.Certificate.Hash()
	certificate.DKGAttestations = slices.Clone(previous.Certificate.DKGAttestations)
	certificate.KeyAttestations = slices.Clone(previous.Certificate.KeyAttestations)
	certificate.ActivationTests = slices.Clone(previous.Certificate.ActivationTests)
	certificate.Acceptances = slices.Clone(previous.Certificate.Acceptances)
	certificate.Lineage = slices.Clone(previous.Certificate.Lineage)

	return Account{
		ID: previous.ID, Manifest: manifest, Shares: previous.Shares, Certificate: &certificate,
		Attested: maps.Clone(previous.Attested),
	}
}
