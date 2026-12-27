package transfertest

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// SpentEpochProof is party's acceptance of a certificate of accountID at
// keyEpoch, signed with its identity key at run time, as a hub names it a
// proof of a spent key epoch. The certificate and manifest hashes are the
// test's own: a proof attests a spent key epoch, not a certificate the node
// holds.
func SpentEpochProof(
	t *testing.T, party backuptest.Party, accountID ids.AccountID, keyEpoch uint64,
) pairing.SignedArtifact {
	t.Helper()

	acceptance := artifacts.CertificateAcceptance{
		Version: artifacts.CertificateAcceptanceVersion, SignerID: party.ID.UUID(), AccountID: accountID.UUID(),
		AccountManifestHash: artifact.Hash([]byte(fmt.Sprintf("manifest of %s at %d", accountID, keyEpoch))),
		KeyEpoch:            keyEpoch,
		CertificateHash:     artifact.Hash([]byte(fmt.Sprintf("certificate of %s at %d", accountID, keyEpoch))),
		CreatedAtUnixMs:     time.Now().UnixMilli(), IdentitySignature: nil,
	}

	signature, err := party.Custodian.SignCertificateAcceptance(t.Context(),
		domainsigner.CertificateAcceptanceCanonical(acceptance.Canonical()))
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: acceptance.Canonical(), IdentitySignature: signature}
}
