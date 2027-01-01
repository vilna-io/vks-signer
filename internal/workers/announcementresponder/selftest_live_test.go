package announcementresponder_test

import (
	"bytes"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// selfTestControl is the hub's request that quorum sign a fresh challenge of
// the account's key under the change manifest of control, at its key epoch,
// as the self-test of the change's new shares under attemptID.
func (w *changeWorld) selfTestControl(
	t *testing.T, change pairing.Control, attemptID ids.AttemptID, quorum []ids.SignerID,
) (pairing.Control, *artifacts.ActivationChallenge) {
	t.Helper()

	manifest, err := artifacts.DecodeAccountManifest(change.Canonical)
	require.NoError(t, err)

	nonce := make([]byte, 32)
	_, err = rand.Read(nonce)
	require.NoError(t, err)

	challenge := &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: w.account.ID.UUID(),
		AccountManifestHash: manifest.Hash(), KeyEpoch: change.KeyEpoch, AttemptID: attemptID.UUID(),
		PublicKey: w.account.Certificate.PublicKey, Nonce: nonce,
	}

	return pairing.Control{
		Class: pairing.ControlActivationRequest, Canonical: challenge.Canonical(), AttemptID: attemptID,
		QuorumSignerIDs: quorum, DeadlineUnixMs: time.Now().Add(10 * time.Minute).UnixMilli(),
	}, challenge
}

// After a real change of access, every minimal quorum of the new version
// signs a challenge with the new shares, on the real library: each member
// answers an activation attestation that verifies under its identity key and
// names the change's manifest, key epoch, challenge and quorum; the result
// party's quorum signature verifies under the account's key. Afterwards each
// node still holds its new share pending and its active share as it was, one
// succeeded self-test for each quorum it is in, that many taken from its
// count, and each recorded started and signed on its audit chain.
func TestEveryMinimalQuorumSelfTestsTheNewShares(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	a, b := parties[0], parties[1]
	nodes := world.all()
	before := sealedBefore(t, world)

	change := world.changeControl(ids.AttemptID(uuid.New()), a.ID, b.ID)
	answers := announceAll(t, change, nodes...)
	requireChanged(t, world, nodes, answers, change.AttemptID, before)

	profile, known := keyprofile.For(world.account.Manifest.Suite)
	require.True(t, known)

	minimal, err := world.target.AccessRule.MinimalQuorums()
	require.NoError(t, err)
	require.Len(t, minimal, 3)

	tested := map[ids.SignerID]int{}
	challenges := map[ids.SignerID][]string{}
	signedBefore := map[ids.SignerID]int{}

	for _, node := range nodes {
		signedBefore[node.party.ID] = node.count(t, `SELECT count(*) FROM audit_events WHERE account_id = $1
			AND event_type = 'activation_signed'`, world.account.ID.UUID())
	}

	for _, members := range minimal {
		quorum := make([]ids.SignerID, len(members))
		for index, member := range members {
			quorum[index] = ids.SignerID(member)
		}

		slices.SortFunc(quorum, ids.SignerID.Compare)

		control, challenge := world.selfTestControl(t, change, ids.AttemptID(uuid.New()), quorum)

		members := make([]*changeNode, len(quorum))
		for index, id := range quorum {
			members[index] = world.nodes[id]
			tested[id]++
			challenges[id] = append(challenges[id], challenge.Hash())
		}

		answered := announceAll(t, control, members...)

		for index, node := range members {
			response := requireResponse(t, answered[index], pairing.ResponseActivationAttestation)

			attestation, err := artifacts.DecodeActivationAttestation(response.Artifact.Canonical)
			require.NoError(t, err)

			attestation.IdentitySignature = response.Artifact.IdentitySignature
			require.NoErrorf(t, attestation.Verify(node.party.Identity.IdentityPublicKey),
				"node %s's attestation does not verify", node.party.ID)
			require.Equal(t, challenge.AccountManifestHash, attestation.AccountManifestHash)
			require.Equal(t, changeKeyEpoch, attestation.KeyEpoch)
			require.Equal(t, challenge.Hash(), attestation.ChallengeHash)
			require.Equal(t, control.AttemptID.UUID(), attestation.AttemptID)

			if index == 0 {
				digest := challenge.Digest()
				require.NoErrorf(t, profile.Verify(world.account.Certificate.PublicKey, digest[:],
					response.QuorumSignature), "quorum %v's signature does not verify", quorum)
			} else {
				require.Empty(t, response.QuorumSignature, "a party other than the result party signed")
			}
		}

		// Asked again, every member answers the same bytes from its row.
		again := announceAll(t, control, members...)
		for index := range members {
			first := requireResponse(t, answered[index], pairing.ResponseActivationAttestation)
			second := requireResponse(t, again[index], pairing.ResponseActivationAttestation)
			require.True(t, bytes.Equal(first.Artifact.Canonical, second.Artifact.Canonical))
		}
	}

	accountID := world.account.ID.UUID()

	for _, node := range nodes {
		id := node.party.ID
		require.Equalf(t, 2, tested[id], "node %s is not in two minimal quorums", id)

		require.Equal(t, 1, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1
			AND key_epoch = 1 AND state = 'pending' AND attempt_id = $2`, accountID, change.AttemptID.UUID()),
			"node %s's new share is not pending", id)
		require.Truef(t, bytes.Equal(before[id], node.activeSealed(t, world.account.ID)),
			"node %s's active share changed", id)
		require.Equal(t, tested[id], node.count(t, `SELECT count(*) FROM ceremony_attempts WHERE account_id = $1
			AND key_epoch = 1 AND kind = 'activation' AND state = 'succeeded'`, accountID))
		require.Equal(t, tested[id], node.count(t, `SELECT self_tests FROM account_counts WHERE account_id = $1`,
			accountID))
		require.Equal(t, tested[id], node.count(t, `SELECT count(*) FROM audit_events WHERE account_id = $1
			AND event_type = 'ceremony_started' AND event_payload_hash = ANY($2)`, accountID, challenges[id]))
		require.Equal(t, signedBefore[id]+tested[id], node.count(t, `SELECT count(*) FROM audit_events
			WHERE account_id = $1 AND event_type = 'activation_signed'`, accountID))
		require.Equal(t, 1, node.count(t, `SELECT count(*) FROM account_epochs WHERE account_id = $1
			AND key_epoch = 1 AND state = 'attested'`, accountID), "node %s's epoch moved", id)
	}
}
