package transferservice_test

import (
	"context"
	"crypto/rand"
	"slices"
	"testing"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// The replacement of a lost holder, driven across every node of a transfer
// world with the frames an honest hub would send them, through each node's
// own services, database, backend and custodian: no hub and no network. The
// world is two of three, A, B and C; C loses its share and N takes its seat.
// Each test pins what only the nodes together show.

// requireStandsOn checks that party stands on certificate: its account row
// active at the certificate's key epoch on its hash, the epoch and share at
// that key epoch active, and its certificate row of that key epoch holding
// the certificate.
func requireStandsOn(
	t *testing.T, made switching, party *transfertest.Party, certificate *artifacts.AccountCertificate,
) {
	t.Helper()

	held, found := made.heldRow(t, party)
	require.True(t, found, "party %s holds no account row", party.ID)
	require.Equal(t, account.StateActive, held.State, "party %s", party.ID)
	require.Equal(t, int64(certificate.KeyEpoch), held.KeyEpoch, "party %s", party.ID)
	require.Equal(t, null.From(certificate.Hash()), held.ActiveCertificateHash, "party %s", party.ID)
	require.Equal(t, account.EpochStateActive, made.epochStates(t, party)[held.KeyEpoch], "party %s", party.ID)
	require.Equal(t, account.MaterialStateActive, made.materialStates(t, party)[held.KeyEpoch], "party %s", party.ID)

	stored, found, err := postgres.NewCertificateRepo(party.Owner).
		GetByAccountIDAndKeyEpoch(t.Context(), made.world.Account.ID, held.KeyEpoch)
	require.NoError(t, err)
	require.True(t, found, "party %s holds no certificate row at key epoch %d", party.ID, held.KeyEpoch)
	require.Equal(t, certificate.Hash(), stored.CertificateHash, "party %s", party.ID)
}

// historyCertificate is the certificate with hash read back from party's
// own history of the world's account, with every acceptance its file
// carries.
func historyCertificate(
	t *testing.T, world *transfertest.World, party *transfertest.Party, hash string,
) *artifacts.AccountCertificate {
	t.Helper()

	history, found, err := postgres.NewHistoryRepo(party.Owner).ByHash(t.Context(), world.Account.ID, hash)
	require.NoError(t, err)
	require.True(t, found, "party %s holds no history row of %s", party.ID, hash)

	certificate, err := artifacts.DecodeAccountCertificateFile(history.File)
	require.NoError(t, err)

	return certificate
}

// activeShares are the shares of the world's account the parties hold at
// keyEpoch, each read from the party's own database and opened with its own
// custodian under the material's binding, zeroed when the test ends.
func activeShares(
	t *testing.T, world *transfertest.World, parties []*transfertest.Party, keyEpoch int64,
) map[ids.SignerID]mpc.Material {
	t.Helper()

	shares := make(map[ids.SignerID]mpc.Material, len(parties))

	for _, party := range parties {
		material, found, err := postgres.NewMaterialRepo(party.Owner).
			GetByAccountIDAndKeyEpoch(t.Context(), world.Account.ID, keyEpoch)
		require.NoError(t, err)
		require.True(t, found, "party %s holds no share at key epoch %d", party.ID, keyEpoch)
		require.Equal(t, account.MaterialStateActive, material.State, "party %s", party.ID)

		sealed, err := secret.DecodeSealed(material.SealedBytes)
		require.NoError(t, err)

		share, err := party.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
			AccountID: material.AccountID, KeyEpoch: uint64(material.KeyEpoch), Suite: material.Suite,
			BackendVersion: material.BackendVersion,
		}, sealed)
		require.NoError(t, err, "party %s does not open its share under its own binding", party.ID)
		t.Cleanup(share.Zero)

		shares[party.ID] = share
	}

	return shares
}

// requireQuorumSigns checks that quorum signs a fresh digest under version
// with shares, each member on its own backend, and that the signature
// verifies under publicKey.
func requireQuorumSigns(
	t *testing.T,
	world *transfertest.World,
	version artifacts.VaultManifest,
	quorum []*transfertest.Party,
	shares map[ids.SignerID]mpc.Material,
	publicKey []byte,
) {
	t.Helper()

	suite := world.Account.Manifest.Protocol.Suite
	profile, found := keyprofile.For(suite)
	require.True(t, found)

	members := make([]backuptest.Party, 0, len(quorum))
	for _, member := range quorum {
		members = append(members, member.Party)
	}

	var digest [32]byte

	_, err := rand.Read(digest[:])
	require.NoError(t, err)

	signature, failed := backuptest.SignEach(t, members, version, suite, shares, digest)
	require.Empty(t, failed, "members of the quorum failed to sign")
	require.NotNil(t, signature, "the quorum's first member received no signature")
	require.NoError(t, profile.Verify(publicKey, digest[:], signature), "the signature does not verify under the key")
}

// quorumOf is the world's parties named by quorum.
func quorumOf(t *testing.T, world *transfertest.World, quorum []ids.SignerID) []*transfertest.Party {
	t.Helper()

	parties := make([]*transfertest.Party, 0, len(quorum))
	for _, member := range quorum {
		parties = append(parties, partyOfWorld(t, world, member))
	}

	return parties
}

// newestRound is the round of the world's account party stored last.
func newestRound(t *testing.T, world *transfertest.World, party *transfertest.Party) backup.Round {
	t.Helper()

	var roundID ids.RoundID
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT round_id FROM backup_rounds WHERE account_id = $1 ORDER BY round_id DESC LIMIT 1",
		world.Account.ID.UUID()).Scan(&roundID))

	var round backup.Round

	require.NoError(t, postgres.NewManager(party.Owner).DoConsistentRead(t.Context(),
		func(ctx context.Context) error {
			stored, found, err := postgres.NewBackupRepo(party.Owner).Round(ctx, world.Account.ID, roundID)
			require.NoError(t, err)
			require.True(t, found)

			round = stored

			return nil
		}))

	return round
}

// roundCopies are the copies of round party stored.
func roundCopies(t *testing.T, world *transfertest.World, party *transfertest.Party, round backup.Round) []backup.Copy {
	t.Helper()

	var copies []backup.Copy

	require.NoError(t, postgres.NewManager(party.Owner).DoConsistentRead(t.Context(),
		func(ctx context.Context) error {
			var err error

			copies, err = postgres.NewBackupRepo(party.Owner).Copies(ctx, world.Account.ID, round.RoundID)

			return err
		}))

	return copies
}

// A whole replacement completes across the nodes: N restores C's seat from
// A's and B's parts and copy, every holder of the target attests its key,
// every minimal quorum self-tests the try, A, B and N accept the draft, and
// the final is delivered to each. Every node then stands on the final at its
// key epoch, every minimal quorum of the target signs with the shares the
// switch activated under the account's unchanged key and address, the first
// backup round under the final confirms N's copy of its seat, and the final
// each node keeps verifies as the successor of the first certificate read
// back from that node's own history.
func TestAReplacementCompletesWithoutAHub(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	world := made.world
	first := world.Account.Certificate
	holders := world.Holders()

	for _, holder := range holders {
		requireSwitched(t, made.take(t, holder), made.ownIn(t, holder))
	}

	for _, holder := range holders {
		made.requireOnTheFinal(t, holder)

		held, _ := made.heldRow(t, holder)
		require.Equal(t, first.PublicKey, held.PublicKey, "party %s", holder.ID)
		require.Equal(t, null.From(first.Address), held.Address, "party %s moved the address", holder.ID)

		kept := historyCertificate(t, world, holder, made.final.Hash())
		predecessor := historyCertificate(t, world, holder, first.Hash())
		verified := artifacts.VerifySuccessor(predecessor, kept, transfertest.Chains())
		failure, _ := verified.FirstFailure()
		require.True(t, verified.OK(), "party %s keeps a final that does not continue its first certificate: %s",
			holder.ID, failure.Name)
	}

	shares := activeShares(t, world, holders, int64(made.final.KeyEpoch))

	quorums, err := world.Current.AccessRule.MinimalQuorums()
	require.NoError(t, err)
	require.Len(t, quorums, 3, "a two-of-three target has three minimal quorums")

	for _, quorum := range quorums {
		members := make([]ids.SignerID, 0, len(quorum))
		for _, member := range quorum {
			members = append(members, ids.SignerID(member))
		}

		requireQuorumSigns(t, world, world.Current, quorumOf(t, world, members), shares, first.PublicKey)
	}

	world.Account.Certificate = made.final
	world.Round(t)

	newcomer := made.restoration.New
	seatShare := made.seatShare(t, newcomer)

	for _, holder := range holders {
		round := newestRound(t, world, holder)
		require.Equal(t, backup.RoundStateConfirmed, round.State, "party %s", holder.ID)
		require.Equal(t, made.final.Hash(), round.CertificateHash, "party %s", holder.ID)

		copies := roundCopies(t, world, holder, round)
		index := slices.IndexFunc(copies, func(held backup.Copy) bool { return held.Seat == made.restoration.Seat })
		require.GreaterOrEqual(t, index, 0, "party %s holds no confirmed copy of N's seat", holder.ID)
		require.Equal(t, newcomer.ID, copies[index].SignerID, "party %s", holder.ID)
		require.Equal(t, seatShare, copies[index].OwnPublicShare, "party %s", holder.ID)
	}
}

// Two drafts of one target, at key epochs 1 and 2, the second a later try
// on N's attested share, are both accepted by every holder and both made
// final. A takes 1 then 2, B takes 2 then 1, N takes 2 alone: every node
// ends on 2. A and B keep 1 as history, and A, which stood on 1, keeps its
// epoch and share of key epoch 1 retired.
func TestSiblingsEndOnTheGreatestInEitherOrder(t *testing.T) {
	t.Parallel()

	lesser := newSwitching(t)
	world := lesser.world
	greater := lesser
	greater.final = world.Complete(t, world.Draft(t, world.Test(t, world.Later(lesser.restoration, 2))))

	a, b, newcomer := lesser.restoration.Kept[0], lesser.restoration.Kept[1], lesser.restoration.New

	requireSwitched(t, lesser.take(t, a), lesser.ownIn(t, a))
	requireSwitched(t, greater.take(t, a), greater.ownIn(t, a))

	requireSwitched(t, greater.take(t, b), greater.ownIn(t, b))
	requireSwitchSilent(t, lesser.take(t, b), transfer.SwitchOutcomeHistory)

	requireSwitched(t, greater.take(t, newcomer), greater.ownIn(t, newcomer))

	for _, party := range []*transfertest.Party{a, b, newcomer} {
		requireStandsOn(t, greater, party, greater.final)
	}

	for _, party := range []*transfertest.Party{a, b} {
		kept := historyCertificate(t, world, party, lesser.final.Hash())
		require.Equal(t, lesser.final.KeyEpoch, kept.KeyEpoch, "party %s", party.ID)
	}

	require.Equal(t, map[int64]account.EpochState{
		0: account.EpochStateRetired, 1: account.EpochStateRetired, 2: account.EpochStateActive,
	}, lesser.epochStates(t, a))
	require.Equal(t, map[int64]account.MaterialState{
		0: account.MaterialStateRetired, 1: account.MaterialStateRetired, 2: account.MaterialStateActive,
	}, lesser.materialStates(t, a))
	require.Equal(t, map[int64]account.EpochState{0: account.EpochStateRetired, 2: account.EpochStateActive},
		lesser.epochStates(t, b))
	require.Equal(t, map[int64]account.EpochState{2: account.EpochStateActive}, lesser.epochStates(t, newcomer))

	require.Equal(t, 2, switchedEvents(t, a))
	require.Equal(t, 1, switchedEvents(t, b))
	require.Equal(t, 1, switchedEvents(t, newcomer))
}

// B keeps the try's base as history but answers no draft. Without B's
// acceptance the hub cannot make the draft final: the certificate of A's
// and N's acceptances is refused as invalid by every node and changes no
// row. A and B stay on key epoch 0 and sign with their shares of it under
// the first version, and N holds its attested share and no account row.
func TestOneNodeThatDoesNotAcceptLeavesEveryNodeOnItsState(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	world := made.world
	first := world.Account.Certificate
	a, b, newcomer := made.restoration.Kept[0], made.restoration.Kept[1], made.restoration.New

	made.recordBase(t, a)
	made.recordBase(t, b)

	acceptances := make([]artifact.Signed, 0, 2)

	for _, party := range []*transfertest.Party{a, newcomer} {
		outcome, err := world.Transfers(t, party).AcceptDraft(t.Context(), world.Account.ID, draftFrame(made.draft))
		require.NoError(t, err)
		requireAccepted(t, outcome, made.draft, party)

		signed, err := artifact.Decode(outcome.Acceptance)
		require.NoError(t, err)

		acceptances = append(acceptances, signed)
	}

	partial := world.Final(t, made.draft, acceptances...)
	require.False(t, partial.Verify(transfertest.Chains()).OK(), "a certificate without B's acceptance verifies")

	for _, party := range []*transfertest.Party{a, b, newcomer} {
		before := switchRows(t, party)

		switched, err := world.Switches(t, party).Take(t.Context(), world.Account.ID, frameOf(partial))
		require.NoError(t, err)
		requireSwitchRefused(t, switched, transfer.ReasonCertificateInvalid)
		require.Equal(t, before, switchRows(t, party), "party %s changed a row", party.ID)
		require.Zero(t, switchedEvents(t, party), "party %s", party.ID)
	}

	keeping := switching{accepting: made, final: first, marks: nil}
	for _, party := range []*transfertest.Party{a, b} {
		requireStandsOn(t, keeping, party, first)
		require.Equal(t, map[int64]account.EpochState{0: account.EpochStateActive}, keeping.epochStates(t, party))
	}

	requireQuorumSigns(t, world, world.First, []*transfertest.Party{a, b},
		activeShares(t, world, []*transfertest.Party{a, b}, 0), first.PublicKey)

	_, found := keeping.heldRow(t, newcomer)
	require.False(t, found, "N holds an account row")

	share, found, err := postgres.NewTransferRepo(newcomer.Owner).Restored(t.Context(), world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "N holds no restored share")
	require.True(t, share.Attested(), "N's restored share is not attested")
}

// N's process stops after it accepted the draft and before the final
// arrives, and a process started again over N's database and data
// directory, with nothing of the first one in memory, receives the final:
// it switches N from the attested share it finds stored, which becomes N's
// share at the final's key epoch, and the attested share is gone.
func TestACrashAfterTheAcceptanceAndBeforeTheFinalLosesNothing(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	world := made.world
	newcomer := made.restoration.New

	mark, found, err := postgres.NewAcceptanceRepo(newcomer.Owner).Get(t.Context(), world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "N holds no acceptance row")
	require.Equal(t, made.final.KeyEpoch, mark.KeyEpoch)
	require.Equal(t, made.final.Hash(), mark.CertificateHash)

	try, found, err := postgres.NewTransferRepo(newcomer.Owner).AccountTry(t.Context(), world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "N holds no try")

	newcomer.Party = newcomer.Reopened(t)
	newcomer.Worker = world.WorkerHandle(t, newcomer)
	require.NoError(t, restartCeremonies(newcomer.Worker, newcomer.Custodian).ReconcileNativeState(t.Context()))

	restarted, found, err := postgres.NewAcceptanceRepo(newcomer.Owner).Get(t.Context(), world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "the restart lost N's acceptance row")
	require.Equal(t, mark, restarted, "the restart changed N's acceptance row")

	restartedTry, found, err := postgres.NewTransferRepo(newcomer.Owner).AccountTry(t.Context(), world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "the restart lost N's try")
	require.Equal(t, try, restartedTry, "the restart changed N's try")

	share, found, err := postgres.NewTransferRepo(newcomer.Owner).Restored(t.Context(), world.Account.ID)
	require.NoError(t, err)
	require.True(t, found, "the restart lost N's restored share")
	require.True(t, share.Attested())

	requireSwitched(t, made.take(t, newcomer), made.ownIn(t, newcomer))
	made.requireOnTheFinal(t, newcomer)

	material, found, err := postgres.NewMaterialRepo(newcomer.Owner).
		GetByAccountIDAndKeyEpoch(t.Context(), world.Account.ID, int64(made.final.KeyEpoch))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, made.seatShare(t, newcomer), openedOwnShare(t, newcomer, material),
		"N's share at the final's key epoch is not the share it attested")
	require.Zero(t, count(t, newcomer, "SELECT count(*) FROM restored_shares"), "the attested share stayed")
}
