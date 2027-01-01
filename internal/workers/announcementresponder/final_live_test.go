package announcementresponder_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/relayhubtest"
	"github.com/vilna-io/vks-signer/internal/testutil/worldtest"
)

// The final of a key generation, on the real library, worker, services and
// Postgres: node a took part in the account's key generation, accepted its
// draft and holds the account active, with its acceptance on the
// certificate's row and no file. The final, with every holder's acceptance,
// is verified against a's own key generation and stored with a's statement
// on that row, beside the acceptance, by the path every final takes; the
// answer is that statement, which verifies under a's identity key and names
// the final, and the final delivered again is answered with it byte for
// byte.
func TestAKeyGenerationFinalIsStated(t *testing.T) {
	t.Parallel()

	parties := worldtest.NewParties(t, 3)
	self := parties[0]
	first := worldtest.FirstVersion(t, parties, worldtest.AnyTwo(parties))
	certified := worldtest.CertifiedAccount(t, parties, first, testChains)
	certificate := certified.Certificate

	hub := relayhubtest.New()
	served, stop := context.WithCancel(context.WithoutCancel(t.Context()))
	t.Cleanup(stop)

	go hub.Serve(served)

	database := pgtest.Clone(t)
	worldtest.StoreNode(t, database, self, first, &certified)

	node := newChangeNode(t, hub, self, database)
	t.Cleanup(stop)

	// The key generation's own answer, which the final is checked against.
	response := artifact.SignedResponse(certified.Attested[self.ID]).Encode()
	_, err := node.fixtures.Exec(t.Context(), `INSERT INTO ceremony_attempts (attempt_id, account_id, key_epoch,
		kind, state, request_bytes, request_hash, response_bytes, response_hash, started_at, ended_at, expires_at,
		created_at, updated_at) VALUES ($1, $2, 0, 'dkg', 'succeeded', $3, $4, $5, $6, $7, $7, $8, $7, $7)`,
		certificate.DKGAttemptID, certificate.AccountID, certified.Manifest.Canonical(), certified.Manifest.Hash(),
		response, artifact.Hash(response), time.Now().UTC(), time.Now().UTC().Add(time.Hour))
	require.NoError(t, err)

	before, found, err := postgres.NewCertificateRepo(node.handle).Get(t.Context(), certified.ID, 0)
	require.NoError(t, err)
	require.True(t, found)
	require.Nil(t, before.File)

	acceptances := make([]pairing.SignedArtifact, 0, len(certificate.Acceptances))
	for _, acceptance := range certificate.Acceptances {
		acceptances = append(acceptances, pairing.SignedArtifact{
			Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
		})
	}

	control := pairing.Control{
		Class: pairing.ControlAccountCertificate, Canonical: certificate.Canonical(), Acceptances: acceptances,
	}

	frame := announceOne(t, node, control)
	require.NotNil(t, frame, "the final was answered with silence")
	require.Equal(t, pairing.SignerFrameAnswer, frame.Kind)
	require.NotNil(t, frame.Answer.Stored, "the final was not stated: %+v", frame.Answer.Verdict)

	stored, err := artifacts.DecodeCertificateStored(frame.Answer.Stored.Canonical)
	require.NoError(t, err)

	stored.IdentitySignature = frame.Answer.Stored.IdentitySignature
	require.NoError(t, stored.Verify(self.Identity.IdentityPublicKey))
	require.Equal(t, self.ID.UUID(), stored.SignerID)
	require.Equal(t, certificate.AccountID, stored.AccountID)
	require.Equal(t, uint64(0), stored.KeyEpoch)
	require.Equal(t, certificate.Hash(), stored.CertificateHash)

	row, found, err := postgres.NewCertificateRepo(node.handle).Get(t.Context(), certified.ID, 0)
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, row.File)
	require.NotNil(t, row.Stored)
	require.True(t, bytes.Equal(row.Stored.Canonical, frame.Answer.Stored.Canonical), "the answer is not the row's")
	require.True(t, bytes.Equal(row.Stored.Signature, frame.Answer.Stored.IdentitySignature))
	require.Equal(t, before.Acceptance, row.Acceptance, "the final replaced the node's acceptance")

	again := announceOne(t, node, control)
	require.NotNil(t, again)
	require.Equal(t, frame.Answer.Stored, again.Answer.Stored, "a repeat was stated again")
}
