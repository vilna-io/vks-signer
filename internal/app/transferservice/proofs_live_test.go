package transferservice_test

import (
	"bytes"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A hub names proofs of a spent key epoch beside a transfer: acceptances of
// holders of the target version, each of which the node verifies against
// its own record of that version before the proof may raise the floor of
// the key epoch. The tests below sign each proof with a party's identity
// key at run time over a certificate hash of their own choosing: a proof
// attests a spent key epoch, not a certificate the node holds.

// keptHolderWorldOf is keptHolderWorld among holders parties under the
// access rule made by rule: the node is the second of them, the first is
// the holder the target removes, and the party after the holders is the
// newcomer that takes its seat. One more party holds no seat in either
// version.
func keptHolderWorldOf(t *testing.T, holders int, rule func([]backuptest.Party) accessrule.Rule) world {
	t.Helper()

	live := newNodeOf(t, currentShape(), holders+2)
	seated := live.all[:holders]
	first := live.shape.first(t, seated, rule(seated))
	made := live.shape.certify(t, seated, first, chains(new(atomic.Int32)))
	backuptest.StoreNode(t, live.database, live.self, first, &made)

	successor := backuptest.Successor(t, first, live.all[1:holders], live.all[holders], live.all[0].ID)
	backuptest.StoreFinalSuccessor(t, live.database, live.self, successor)
	live.settle(t, generousLimit)

	return world{live: live, holders: seated, first: first, account: made, target: successor}
}

// proofOf is party's signed acceptance of a certificate of accountID at
// keyEpoch, as a hub names it a proof of a spent key epoch.
func proofOf(t *testing.T, party backuptest.Party, accountID ids.AccountID, keyEpoch uint64) pairing.SignedArtifact {
	t.Helper()

	return transfertest.SpentEpochProof(t, party, accountID, keyEpoch)
}

// withProofs is a under a fresh attempt for manifest, naming proofs.
func withProofs(manifest artifacts.AccountManifest, proofs ...pairing.SignedArtifact) transferservice.Admission {
	admission := manifestDoor(manifest, 0)
	admission.Proofs = proofs

	return admission
}

// requireAdmitted checks that a kept holder's manifest was admitted and
// answered with its key attestation.
func requireAdmitted(t *testing.T, outcome transfer.Outcome) {
	t.Helper()

	require.Nil(t, outcome.Refusal, "the manifest was refused")
	require.NotNil(t, outcome.KeyAttestation, "the admitted try was answered with no key attestation")
}

// One holder's proof raises the floor to its key epoch while that epoch is
// within one holder's reach of the floor: with the node's mark at the base,
// a proof of 16 admits 17, and the window above 16 ends at 32.
func TestAProofOfAnotherHolderAdmitsTheNextEpoch(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	other := made.live.all[2]
	proof := proofOf(t, other, made.account.ID, 16)
	transfers := made.live.transfers(t)

	requireAdmitted(t, admitManifest(t, transfers, withProofs(made.manifest(17), proof)))
	requireRefused(t, admitManifest(t, transfers, withProofs(made.manifest(33), proof)), transfer.ReasonEpochRefused)
}

// Proofs of a signing set of the target raise the floor to the greatest key
// epoch they all reach, however far above the floor it is: 3-of-5 with
// proofs at 2^40, 2^40 and 2^40 + 3 admits 2^40 + 5. Two of the three are no
// signing set, so they raise nothing that far.
func TestASigningSetsProofsCarryTheFloorBeyondOneHoldersReach(t *testing.T) {
	t.Parallel()

	made := keptHolderWorldOf(t, 5, backuptest.AnyThree)
	second, third, fourth := made.live.all[2], made.live.all[3], made.live.all[4]

	const spent = uint64(1) << 40

	transfers := made.live.transfers(t)
	proofs := []pairing.SignedArtifact{
		proofOf(t, second, made.account.ID, spent), proofOf(t, third, made.account.ID, spent),
		proofOf(t, fourth, made.account.ID, spent+3),
	}

	requireRefused(t, admitManifest(t, transfers, withProofs(made.manifest(spent+5), proofs[0], proofs[2])),
		transfer.ReasonEpochRefused)
	requireAdmitted(t, admitManifest(t, transfers, withProofs(made.manifest(spent+5), proofs...)))
}

// The node's own acceptance is a proof like any other: a node whose stored
// mark was set back below an epoch it signed at -- its row raised to 2^40,
// then returned to key epoch 0 by its owner -- counts its own word towards
// a signing set beside another holder's, and counts it once: its own proof
// alone, with its row, is no signing set of 2-of-3.
func TestTheNodesOwnAcceptanceIsAProof(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)

	const spent = uint64(1) << 40

	made.raiseMark(t, spent)

	_, err := made.live.database.Owner.Exec(t.Context(),
		"UPDATE account_acceptances SET key_epoch = 0 WHERE account_id = $1", made.account.ID.UUID())
	require.NoError(t, err)

	row, found, err := postgresAcceptance(t, made)
	require.NoError(t, err)
	require.True(t, found)
	require.Zero(t, row.KeyEpoch, "the node's mark was not set back")

	own := proofOf(t, made.live.self, made.account.ID, spent)
	transfers := made.live.transfers(t)

	requireRefused(t, admitManifest(t, transfers, withProofs(made.manifest(spent+1), own)),
		transfer.ReasonEpochRefused)
	requireAdmitted(t, admitManifest(t, transfers,
		withProofs(made.manifest(spent+1), own, proofOf(t, made.live.all[2], made.account.ID, spent))))
}

// A valid proof at or below the floor raises nothing and refuses nothing.
func TestAProofThatRaisesNothingIsNoError(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	proof := proofOf(t, made.live.all[2], made.account.ID, 2)

	requireAdmitted(t, admitManifest(t, made.live.transfers(t), withProofs(made.manifest(3), proof)))
}

// Every proof the node cannot place under its own record of the target
// version refuses the frame on both doors, proof_invalid, and nothing is
// stored.
func TestAProofTheNodeCannotPlaceRefusesTheFrame(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		proofs func(t *testing.T, made world) []pairing.SignedArtifact
	}{
		{"another account", func(t *testing.T, made world) []pairing.SignedArtifact {
			t.Helper()

			return []pairing.SignedArtifact{proofOf(t, made.live.all[2], ids.AccountID(uuid.Must(uuid.NewV7())), 2)}
		}},
		{"a holder the target removes", func(t *testing.T, made world) []pairing.SignedArtifact {
			t.Helper()

			return []pairing.SignedArtifact{proofOf(t, made.live.all[0], made.account.ID, 2)}
		}},
		{"a signer outside the vault", func(t *testing.T, made world) []pairing.SignedArtifact {
			t.Helper()

			return []pairing.SignedArtifact{proofOf(t, made.live.all[4], made.account.ID, 2)}
		}},
		{"a bad signature", func(t *testing.T, made world) []pairing.SignedArtifact {
			t.Helper()

			proof := proofOf(t, made.live.all[2], made.account.ID, 2)
			proof.IdentitySignature = bytes.Clone(proof.IdentitySignature)
			proof.IdentitySignature[len(proof.IdentitySignature)-1] ^= 0x01

			return []pairing.SignedArtifact{proof}
		}},
		{"two proofs of one signer", func(t *testing.T, made world) []pairing.SignedArtifact {
			t.Helper()

			return []pairing.SignedArtifact{
				proofOf(t, made.live.all[2], made.account.ID, 2), proofOf(t, made.live.all[2], made.account.ID, 3),
			}
		}},
		{"a canonical that does not decode", func(t *testing.T, _ world) []pairing.SignedArtifact {
			t.Helper()

			return []pairing.SignedArtifact{{Canonical: []byte("not an acceptance"), IdentitySignature: []byte("x")}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			made := keptHolderWorld(t)
			transfers := made.live.transfers(t)
			admission := withProofs(made.manifest(1), tc.proofs(t, made)...)
			before := made.live.tableCounts(t)

			requireRefused(t, admitManifest(t, transfers, admission), transfer.ReasonProofInvalid)

			req := requestWith(made.manifest(1), "urn:vks:seat:"+uuid.NewString(), "sha256:"+hexOf("a"))
			req.SpentEpochProofs = admission.Proofs
			requireErrorFrame(t, issue(t, transfers, req, nil), transfer.ReasonProofInvalid)

			require.Equal(t, before, made.live.tableCounts(t), "a refused proof left a row")
		})
	}
}

// A repeat of the stored try still has its proofs judged: one the node
// cannot place refuses the repeat, and the stored try stays.
func TestAnInvalidProofOnARepeatIsRefused(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	transfers := made.live.transfers(t)
	admission := manifestDoor(made.manifest(1), 0)

	requireAdmitted(t, admitManifest(t, transfers, admission))

	stored, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)

	admission.Proofs = []pairing.SignedArtifact{proofOf(t, made.live.all[0], made.account.ID, 2)}
	requireRefused(t, admitManifest(t, transfers, admission), transfer.ReasonProofInvalid)

	again, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found, "a refused repeat dropped the stored try")
	require.Equal(t, stored, again)
}

// The proofs are judged only for a frame every earlier check passed: a
// target that is not later than the base is refused for that, whatever
// proofs ride beside it.
func TestProofsAreNotJudgedForAFrameAnEarlierCheckRefuses(t *testing.T) {
	t.Parallel()

	live := newNode(t, currentShape())
	holders := live.all[:3]
	first := live.shape.first(t, holders, backuptest.AnyTwo(holders))
	made := live.shape.certify(t, holders, first, chains(new(atomic.Int32)))
	backuptest.StoreNode(t, live.database, live.self, first, &made)
	live.settle(t, generousLimit)

	admission := withProofs(transferManifest(made.Manifest, first, 1),
		pairing.SignedArtifact{Canonical: []byte("not an acceptance"), IdentitySignature: []byte("x")})

	requireRefused(t, admitManifest(t, live.transfers(t), admission), transfer.ReasonVersionNotLater)
}

// A node that cannot read the identity keys of its own target version
// fails on its own: the frame is not refused as the hub's, and nothing is
// stored.
func TestTheNodesOwnFailureToReadTheVersionKeysIsNotARefusal(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)

	entry := made.target
	entry.Acceptances = append([]artifacts.SignedVaultDecision(nil), entry.Acceptances...)
	altered := *entry.Acceptances[0].Acceptance
	altered.IdentitySignature = bytes.Clone(altered.IdentitySignature)
	altered.IdentitySignature[0] ^= 0x01
	entry.Acceptances[0].Acceptance = &altered

	// A final version's entry never changes through the product: the guard
	// is lifted for the owner's rewrite alone, in its transaction.
	rewrite, err := made.live.database.Owner.Begin(t.Context())
	require.NoError(t, err)

	for _, statement := range []string{
		"ALTER TABLE vault_versions DISABLE TRIGGER vault_versions_guard",
		"UPDATE vault_versions SET entry_canonical = $2 WHERE vault_hash = $1",
		"ALTER TABLE vault_versions ENABLE TRIGGER vault_versions_guard",
	} {
		var args []any
		if strings.Contains(statement, "$1") {
			args = []any{entry.Manifest.Hash(), entry.Canonical()}
		}

		_, err = rewrite.Exec(t.Context(), statement, args...)
		require.NoError(t, err)
	}

	require.NoError(t, rewrite.Commit(t.Context()))

	before := made.live.tableCounts(t)
	proof := proofOf(t, made.live.all[2], made.account.ID, 2)

	outcome, err := made.live.transfers(t).AdmitManifest(t.Context(), withProofs(made.manifest(3), proof))
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Nil(t, outcome.Refusal, "the node's own failure was answered as a refusal")
	require.Equal(t, before, made.live.tableCounts(t))
}

// The request door judges the proofs a request carries as the manifest
// door does, through Issue as the worker reaches it: an issuer whose mark is
// at the base issues its part for a request at 17 on another holder's proof
// at 16, and answers the request without it with the error frame for
// epoch_refused and no part.
func TestTheRequestDoorJudgesTheSameProofs(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	transfers := made.world.Transfers(t, made.a)

	refused := requestWith(made.world.Manifest(17), made.seat, copyHash(t, made.world, made.a, made.seat))
	requireErrorFrame(t, issue(t, transfers, refused, made.world.Directory()), transfer.ReasonEpochRefused)

	req := requestWith(made.world.Manifest(17), made.seat, copyHash(t, made.world, made.a, made.seat))
	req.SpentEpochProofs = []pairing.SignedArtifact{proofOf(t, made.b.Party, made.world.Account.ID, 16)}
	requirePartFor(t, issue(t, transfers, req, made.world.Directory()), made.a, made.n)
}

// Once the node signed at the stored try's key epoch, its mark stands at
// that epoch and the window above the mark does not hold the try; a repeat of
// the stored try (the same attempt and manifest) is still answered from the
// try: the manifest with its stored key attestation, a request with its
// stored part.
func TestARepeatOfTheStoredTryIsAnsweredAfterTheNodeSigned(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	transfers := made.world.Transfers(t, made.a)
	manifest := made.world.Manifest(5)
	admission := made.world.Admission(manifest, ids.AttemptID(uuid.Must(uuid.NewV7())))

	attested := admitManifest(t, transfers, admission)
	requireAdmitted(t, attested)

	req := requestWith(manifest, made.seat, copyHash(t, made.world, made.a, made.seat))
	req.AttemptID = admission.AttemptID
	issued := issue(t, transfers, req, made.world.Directory())
	require.NotNil(t, issued.Part, "the request of the try was not answered with a part")

	raiseMarkOn(t, made.a.Worker, made.world.VaultID(), made.world.Account.ID, 5)

	again := admitManifest(t, transfers, admission)
	requireAdmitted(t, again)
	require.Equal(t, attested.KeyAttestation, again.KeyAttestation, "a repeat was not answered from the try")

	reissued := issue(t, transfers, req, made.world.Directory())
	require.Equal(t, issued.Part, reissued.Part, "a repeated request was not answered from storage")
}

// Another attempt at the epoch the node signed at is no repeat: the window
// judges it, it is refused, and the stored try stays.
func TestAnotherAttemptAtTheSignedEpochIsJudgedByTheWindow(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	transfers := made.live.transfers(t)

	requireAdmitted(t, admitManifest(t, transfers, manifestDoor(made.manifest(5), 0)))

	stored, found := made.live.try(t, made.account.ID, 5)
	require.True(t, found)

	made.raiseMark(t, 5)

	requireRefused(t, admitManifest(t, transfers, manifestDoor(made.manifest(5), 0)), transfer.ReasonEpochRefused)

	again, found := made.live.try(t, made.account.ID, 5)
	require.True(t, found, "a refused attempt dropped the stored try")
	require.Equal(t, stored, again)
}

// A refusal of the key epoch tells the node's stored acceptance, its mark,
// byte for byte; a node that accepted nothing of the account tells nothing,
// and so does any other refusal.
func TestAnEpochRefusalTellsTheStoredAcceptance(t *testing.T) {
	t.Parallel()

	t.Run("with an acceptance row", func(t *testing.T) {
		t.Parallel()

		made := keptHolderWorld(t)
		stored := made.raiseMark(t, 7)

		outcome := admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(40), 0))
		requireRefused(t, outcome, transfer.ReasonEpochRefused)
		require.Equal(t, stored, outcome.Mark)
	})

	t.Run("without one", func(t *testing.T) {
		t.Parallel()

		made := newHolderWorld(t)

		_, found, err := postgresAcceptance(t, made)
		require.NoError(t, err)
		require.False(t, found, "the world stores an acceptance row")

		outcome := admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(40), 0))
		requireRefused(t, outcome, transfer.ReasonEpochRefused)
		require.Nil(t, outcome.Mark)
	})

	t.Run("another refusal", func(t *testing.T) {
		t.Parallel()

		live := newNode(t, currentShape())
		holders := live.all[:3]
		first := live.shape.first(t, holders, backuptest.AnyTwo(holders))
		made := live.shape.certify(t, holders, first, chains(new(atomic.Int32)))
		backuptest.StoreNode(t, live.database, live.self, first, &made)
		live.settle(t, generousLimit)
		raiseMarkOn(t, live.worker, ids.VaultID(first.VaultID), made.ID, 7)

		outcome := admitManifest(t, live.transfers(t), manifestDoor(transferManifest(made.Manifest, first, 40), 0))
		requireRefused(t, outcome, transfer.ReasonVersionNotLater)
		require.Nil(t, outcome.Mark)
	})
}

// postgresAcceptance reads the node's acceptance row of the world's account.
func postgresAcceptance(t *testing.T, made world) (*account.Acceptance, bool, error) {
	t.Helper()

	return postgres.NewAcceptanceRepo(made.live.worker).Get(t.Context(), made.account.ID)
}

// An epoch refusal the storing unit decides tells the node's stored
// acceptance too: the first look admits the key epoch, the mark rises above
// it before the unit takes the vault lock, and the unit's judgement refuses
// the epoch with the raised row beside it. Nothing is stored.
func TestAnEpochRefusalInTheStoringUnitTellsTheStoredAcceptance(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)

	var raised []byte

	locker := &watchedLocker{
		VaultLocker: postgres.NewVaultRepo(made.live.worker), once: sync.Once{},
		before: func() { raised = made.raiseMark(t, 7) },
	}

	outcome := admitManifest(t, made.live.transfersLocking(t, locker), manifestDoor(made.manifest(5), 0))
	requireRefused(t, outcome, transfer.ReasonEpochRefused)
	require.NotNil(t, raised, "the mark was not raised between the looks")
	require.Equal(t, raised, outcome.Mark)

	_, found := made.live.try(t, made.account.ID, 5)
	require.False(t, found, "a try refused in the storing unit was stored")
}
