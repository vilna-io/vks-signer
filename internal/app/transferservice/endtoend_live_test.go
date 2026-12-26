package transferservice_test

import (
	"crypto/sha256"
	"testing"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	coresecp256k1 "github.com/vilna-io/vks-core/secp256k1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// The whole restore, in process, on the live library: A and B issue their
// parts from their own stores; the hub's bundle carries A's stored copy, the
// base certificate, the two parts and the round's recovery key
// announcements; N restores L's seat, signs a restore attestation naming
// the own public share the base records for the seat and a key attestation
// of the restored share, holds the share sealed, and signs with it together
// with A under the version that seats N.
func TestANewHolderRestoresItsSeatEndToEnd(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)

	attestation := r.attestationOf(t, restoreWith(t, r.world.Transfers(t, r.n), r.honest(t, try)))
	require.Empty(t, attestation.Refusal)
	r.requireNamesTheTry(t, attestation, try)
	require.Equal(t, r.backupHash, attestation.BackupHash)

	lost, err := r.l.Backend.OwnPublicShare(t.Context(), r.world.Account.Shares[r.l.ID])
	require.NoError(t, err)
	require.Equal(t, r.recordShare(t), attestation.OwnPublicShare, "the share is not the one the base records")
	require.Equal(t, lost, attestation.OwnPublicShare, "the share is not the one L held")
	require.Equal(t, lost, r.storedKeyAttestation(t, 1).OwnPublicShare,
		"the key attestation does not name the share L held")

	share, found := restoredShareOf(t, r.n, r.world.Account.ID)
	require.True(t, found)
	require.Equal(t, null.From(try.attemptID), share.AttemptID)
	require.Equal(t, r.seat, share.Seat)

	protocol := r.world.Account.Manifest.Protocol
	material, err := r.n.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
		AccountID: r.world.Account.ID, KeyEpoch: 1, Suite: protocol.Suite, BackendVersion: protocol.BackendVersion,
	}, share.Sealed)
	require.NoError(t, err, "N's custodian does not open the share it sealed")
	t.Cleanup(material.Zero)

	digest := sha256.Sum256([]byte("a transaction signed with a restored share"))
	signature := backuptest.SignTogether(t, []backuptest.Party{r.n.Party, r.a.Party}, r.world.Current,
		protocol.Suite, map[ids.SignerID]mpc.Material{r.n.ID: material, r.a.ID: r.world.Account.Shares[r.a.ID]},
		digest)
	require.NoError(t, coresecp256k1.Verify(r.world.Account.Certificate.PublicKey, digest, signature),
		"the signature does not verify under the account key")

	require.Equal(t, 1, shareEvents(t, r.n))
	require.Zero(t, count(t, r.n, "SELECT count(*) FROM audit_events WHERE event_type = $1 AND account_id IS NOT NULL",
		"share_restored"), "N holds no row of the account: the event is filed under the vault")
}
