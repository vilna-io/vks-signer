package announcementresponder_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// A change of access on the real library through its draft: every node runs
// the change, every minimal quorum self-tests the new shares, and the hub's
// draft of the certificate is assembled from what the nodes answered, as the
// hub assembles it, and delivered to every node, which answers with its
// acceptance.

// changed is one change run every node of the world finished: the frame
// that admitted it and each node's key attestation of its new share.
type changed struct {
	control      pairing.Control
	attestations map[ids.SignerID]*artifacts.KeyAttestation
}

// runChangeAt has every node of the world run a change at keyEpoch by
// quorum, and returns the run.
func (w *changeWorld) runChangeAt(t *testing.T, keyEpoch uint64, quorum ...ids.SignerID) changed {
	t.Helper()

	control := w.changeControlAt(keyEpoch, ids.AttemptID(uuid.New()), quorum...)
	nodes := w.all()
	answers := announceAll(t, control, nodes...)

	run := changed{control: control, attestations: map[ids.SignerID]*artifacts.KeyAttestation{}}

	for index, node := range nodes {
		response := requireResponse(t, answers[index], pairing.ResponseKeyAttestation)

		attestation, err := artifacts.DecodeKeyAttestation(response.Artifact.Canonical)
		require.NoError(t, err)

		attestation.IdentitySignature = response.Artifact.IdentitySignature
		run.attestations[node.party.ID] = attestation
	}

	return run
}

// selfTestAll has every minimal quorum of the target version self-test the
// run's new shares, and returns each quorum's activation test as a
// certificate carries it.
func (w *changeWorld) selfTestAll(t *testing.T, run changed) []*artifacts.ActivationTest {
	t.Helper()

	minimal, err := w.target.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	tests := make([]*artifacts.ActivationTest, 0, len(minimal))

	for _, members := range minimal {
		quorum := make([]ids.SignerID, len(members))
		for index, member := range members {
			quorum[index] = ids.SignerID(member)
		}

		slices.SortFunc(quorum, ids.SignerID.Compare)

		control, challenge := w.selfTestControl(t, run.control, ids.AttemptID(uuid.New()), quorum)

		nodes := make([]*changeNode, len(quorum))
		for index, id := range quorum {
			nodes[index] = w.nodes[id]
		}

		answers := announceAll(t, control, nodes...)

		test := &artifacts.ActivationTest{ChallengeHash: challenge.Hash()}

		for index, node := range nodes {
			response := requireResponse(t, answers[index], pairing.ResponseActivationAttestation)

			attestation, decodeErr := artifacts.DecodeActivationAttestation(response.Artifact.Canonical)
			require.NoError(t, decodeErr)

			attestation.IdentitySignature = response.Artifact.IdentitySignature
			test.Attestations = append(test.Attestations, attestation)
			test.QuorumSignerIDs = append(test.QuorumSignerIDs, node.party.ID.UUID())

			if index == 0 {
				test.Signature = response.QuorumSignature
			}
		}

		tests = append(tests, test)
	}

	return tests
}

// draftOf is the hub's draft of the certificate of the run, continuing the
// account's certificate at key epoch 0: the run's manifest and attempt,
// every holder's key attestation in the target version's order, the
// activation tests and the vault's lineage up to the target; no acceptances.
func (w *changeWorld) draftOf(
	t *testing.T, run changed, tests []*artifacts.ActivationTest,
) *artifacts.AccountCertificate {
	t.Helper()

	manifest, err := artifacts.DecodeAccountManifest(run.control.Canonical)
	require.NoError(t, err)

	base := w.account.Certificate
	draft := &artifacts.AccountCertificate{
		Version: artifacts.AccountCertificateVersion, AccountID: base.AccountID, VaultManifest: w.target,
		VaultHash: w.target.Hash(), AccountManifest: *manifest, AccountManifestHash: manifest.Hash(),
		KeyEpoch: manifest.KeyEpoch, DKGAttemptID: run.control.AttemptID.UUID(), PublicKey: base.PublicKey,
		Address: base.Address, ActivationTests: tests, CreatedAtUnixMs: time.Now().UnixMilli(),
		PreviousCertificateHash: base.Hash(), Lineage: slices.Clone(w.lineage),
	}

	for _, participant := range w.target.Participants {
		draft.KeyAttestations = append(draft.KeyAttestations, run.attestations[ids.SignerID(participant.SignerID)])
	}

	verified := artifacts.VerifySuccessorDraft(base, draft, testChains)
	failure, _ := verified.FirstFailure()
	require.Truef(t, verified.OK(), "the assembled draft fails %q: %s", failure.Name, failure.Detail)

	return draft
}

// acceptAll delivers the draft to every node and returns each node's answer,
// an acceptance of the draft under its identity key, by signer.
func (w *changeWorld) acceptAll(t *testing.T, draft *artifacts.AccountCertificate) map[ids.SignerID][]byte {
	t.Helper()

	control := pairing.Control{Class: pairing.ControlAccountCertificate, Canonical: draft.Canonical()}
	nodes := w.all()
	answers := announceAll(t, control, nodes...)

	accepted := map[ids.SignerID][]byte{}

	for index, node := range nodes {
		response := requireResponse(t, answers[index], pairing.ResponseCertificateAcceptance)

		acceptance, err := artifacts.DecodeCertificateAcceptance(response.Artifact.Canonical)
		require.NoError(t, err)

		acceptance.IdentitySignature = response.Artifact.IdentitySignature
		require.NoErrorf(t, acceptance.Verify(node.party.Identity.IdentityPublicKey),
			"node %s's acceptance does not verify", node.party.ID)
		require.Equal(t, draft.Hash(), acceptance.CertificateHash)
		require.Equal(t, draft.KeyEpoch, acceptance.KeyEpoch)
		require.Equal(t, node.party.ID.UUID(), acceptance.SignerID)

		accepted[node.party.ID] = slices.Concat(response.Artifact.Canonical, response.Artifact.IdentitySignature)
	}

	return accepted
}

// acceptedChange runs a change at keyEpoch by quorum, self-tests it, and has
// every node accept its draft.
func (w *changeWorld) acceptedChange(
	t *testing.T, keyEpoch uint64, quorum ...ids.SignerID,
) (changed, *artifacts.AccountCertificate, map[ids.SignerID][]byte) {
	t.Helper()

	run := w.runChangeAt(t, keyEpoch, quorum...)
	draft := w.draftOf(t, run, w.selfTestAll(t, run))

	return run, draft, w.acceptAll(t, draft)
}

// shareOf is the node's share of the account at keyEpoch: its state, the run
// that produced it and its sealed bytes.
func (n *changeNode) shareOf(t *testing.T, world *changeWorld, keyEpoch uint64) (string, uuid.UUID, []byte) {
	t.Helper()

	var (
		state   string
		attempt uuid.UUID
		sealed  []byte
	)

	require.NoError(t, n.fixtures.QueryRow(t.Context(), `SELECT state, attempt_id, sealed_bytes FROM key_material
		WHERE account_id = $1 AND key_epoch = $2`, world.account.ID.UUID(), int64(keyEpoch)).
		Scan(&state, &attempt, &sealed))

	return state, attempt, sealed
}

// A share the node accepted stays through everything that erases or
// quarantines a pending one: a later run of the account, a retry of that
// run, which erases the later run's pending share, and a restart's sweep of
// native state. At every node the accepted share keeps its state, its run
// and its sealed bytes, the row of its certificate keeps the acceptance, and
// the draft delivered again is answered with the same acceptance.
func TestAnAcceptedShareSurvivesALaterRun(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	a, b := parties[0], parties[1]
	nodes := world.all()

	first, draft, accepted := world.acceptedChange(t, 1, a.ID, b.ID)

	sealed := map[ids.SignerID][]byte{}
	for _, node := range nodes {
		state, attempt, bytesAt := node.shareOf(t, world, 1)
		require.Equal(t, "accepted", state, "node %s did not accept its share", node.party.ID)
		require.Equal(t, first.control.AttemptID.UUID(), attempt)
		sealed[node.party.ID] = bytesAt
	}

	world.runChangeAt(t, 2, a.ID, b.ID)
	retry := world.runChangeAt(t, 2, a.ID, b.ID)

	for _, node := range nodes {
		require.NoError(t, node.worker.AbortNativeAttempts(t.Context()))
		require.NoError(t, node.ceremonies.ReconcileNativeState(t.Context()))
	}

	accountID := world.account.ID.UUID()
	again := world.acceptAll(t, draft)

	for _, node := range nodes {
		id := node.party.ID

		state, attempt, bytesAt := node.shareOf(t, world, 1)
		require.Equal(t, "accepted", state, "node %s's accepted share moved", id)
		require.Equal(t, first.control.AttemptID.UUID(), attempt)
		require.Truef(t, bytes.Equal(sealed[id], bytesAt), "node %s's accepted share changed", id)

		state, attempt, _ = node.shareOf(t, world, 2)
		require.Equal(t, "pending", state)
		require.Equal(t, retry.control.AttemptID.UUID(), attempt, "node %s kept the replaced run's share", id)
		require.Equal(t, 2, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1
			AND key_epoch > 0`, accountID))
		require.Zero(t, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1
			AND state = 'quarantined'`, accountID))

		require.Equal(t, 1, node.count(t, `SELECT count(*) FROM account_certificates WHERE account_id = $1
			AND key_epoch = 1 AND certificate_hash = $2 AND acceptance_bytes IS NOT NULL
			AND certificate_file IS NULL`, accountID, draft.Hash()))
		require.Truef(t, bytes.Equal(accepted[id], again[id]), "node %s answered another acceptance", id)
		require.Equal(t, 1, node.count(t, `SELECT acceptances FROM account_counts WHERE account_id = $1`,
			accountID))
		require.Equal(t, 1, node.count(t, `SELECT count(*) FROM audit_events WHERE account_id = $1
			AND event_type = 'transfer_certificate_accepted' AND event_payload_hash = $2`, accountID, draft.Hash()))
	}
}

// A node accepts the draft of a later run while it holds an accepted share
// of an earlier one, both above its active share: at every node the share at
// key epoch 0 stays active, the shares at key epochs 1 and 2 are accepted,
// each of its own run, each certificate row holds the node's acceptance,
// two acceptances are counted and each is recorded once.
func TestTwoAcceptedSharesAboveTheActiveOne(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	a, b := parties[0], parties[1]
	nodes := world.all()
	before := sealedBefore(t, world)

	first, firstDraft, _ := world.acceptedChange(t, 1, a.ID, b.ID)
	second, secondDraft, _ := world.acceptedChange(t, 2, a.ID, b.ID)

	accountID := world.account.ID.UUID()

	for _, node := range nodes {
		id := node.party.ID

		require.Truef(t, bytes.Equal(before[id], node.activeSealed(t, world.account.ID)),
			"node %s's active share changed", id)

		for _, held := range []struct {
			keyEpoch uint64
			run      changed
			draft    *artifacts.AccountCertificate
		}{{1, first, firstDraft}, {2, second, secondDraft}} {
			state, attempt, _ := node.shareOf(t, world, held.keyEpoch)
			require.Equal(t, "accepted", state, "node %s's share at %d", id, held.keyEpoch)
			require.Equal(t, held.run.control.AttemptID.UUID(), attempt)
			require.Equal(t, 1, node.count(t, `SELECT count(*) FROM account_certificates WHERE account_id = $1
				AND key_epoch = $2 AND certificate_hash = $3 AND acceptance_bytes IS NOT NULL`,
				accountID, int64(held.keyEpoch), held.draft.Hash()))
			require.Equal(t, 1, node.count(t, `SELECT count(*) FROM audit_events WHERE account_id = $1
				AND event_type = 'transfer_certificate_accepted' AND event_payload_hash = $2`,
				accountID, held.draft.Hash()))
		}

		held := 3
		if before[id] == nil {
			held = 2 // a holder new to the account holds no share at key epoch 0.
		}

		require.Equal(t, held, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1`, accountID))
		require.Equal(t, 2, node.count(t, `SELECT acceptances FROM account_counts WHERE account_id = $1`,
			accountID))
	}
}
