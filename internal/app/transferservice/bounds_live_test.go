package transferservice_test

import (
	"crypto/rand"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// onceAndAgain is how many times a claim of no growth sends one input: once
// to make the state, and once more to show that the state stays as it was.
const onceAndAgain = 1 + 1

// A hostile hub cannot grow the transfer state of a node, nor its audit
// chain, by what it sends, nor make it count more accounts than its limit:
// it sends certificates of accounts of a vault the node is not in,
// manifests naming bases the node does not hold, manifests for one epoch
// more than the node admits, two tries of one epoch under fresh attempts,
// requests for every seat with every hash under fresh attempts, restores of
// the same facts under fresh attempts, and manifests of twelve accounts
// without state against a limit of ten, each refused one redelivered once
// under a fresh attempt. The tries stay within one per account, whatever
// epoch each names, the answers within one per seat of the node's own
// version and try, the restored shares within one per account; the account
// count never passes the limit; and the chain holds one event per fact,
// whatever the number of attempts.
func TestAHostileHubCannotGrowTransferState(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)

	foreignCertificatesKeepNothing(t, r)
	basesAheadKeepNothing(t, r)
	epochsStayWithinTheWindow(t, r)
	replacedTriesLeaveNothing(t, r)
	requestsStoreOnlyOwnSeats(t, r)
	repeatedRestoresRecordOnce(t, r)
	requireTheLimitHolds(t)
}

// foreignCertificatesKeepNothing sends certificates of accounts of a vault
// the node is not in, as history and beside requests: nothing is kept.
func foreignCertificatesKeepNothing(t *testing.T, r *restoring) {
	t.Helper()

	foreign := backuptest.NewParties(t, 3)
	version := backuptest.FirstVersionV2(t, foreign, backuptest.AnyTwo(foreign))
	issuer := r.world.Transfers(t, r.a)
	histories := r.world.Histories(t, r.n)

	for range onceAndAgain {
		stranger := backuptest.CertifiedAccount(t, foreign, version, transfertest.Chains())
		frame := transfertest.CertificateFrame(stranger.Certificate)

		recorded, err := histories.Record(t.Context(), stranger.ID, *frame)
		require.NoError(t, err)
		require.Equal(t, transfer.RecordedRefused, recorded)

		req := requestWith(r.world.Manifest(1), r.seat, r.backupHash)
		req.AccountID = stranger.ID
		req.Certificate = frame

		manifest := r.world.Manifest(1)
		manifest.AccountID = stranger.ID.UUID()
		req.Manifest = manifest.Canonical()

		outcome := issue(t, issuer, req, r.world.Directory())
		require.Nil(t, outcome.Part, "a request for a foreign account was answered with a part")
	}

	// A holds the account and keeps no history; N keeps the account's
	// certificate and nothing of the foreign vault.
	require.Zero(t, historyRows(t, r.a), "a foreign certificate was kept")
	require.Equal(t, 1, historyRows(t, r.n), "a foreign certificate was kept")

	require.Zero(t, tryRows(t, r.a))
}

// basesAheadKeepNothing sends N manifests naming as their base every key
// epoch of the window above its base, and epochs no column stores, under
// fresh attempts: each is unanswered and no row changes.
func basesAheadKeepNothing(t *testing.T, r *restoring) {
	t.Helper()

	transfers := r.world.Transfers(t, r.n)
	before := everyRow(t, r.n)
	base := r.world.Account.Certificate.KeyEpoch

	for _, stated := range []uint64{base + 1, base + account.TransferEpochWindow, math.MaxInt64, math.MaxUint64} {
		requireAnswersNothing(t, admitManifest(t, transfers, manifestDoor(r.world.Manifest(base+1), stated)),
			transfer.ReasonBaseNotYet)
	}

	require.Equal(t, before, everyRow(t, r.n), "a manifest naming a base the node does not hold changed a row")
}

// epochsStayWithinTheWindow sends N the manifests of one epoch more than it
// admits: each admitted one replaces the last, so one try is stored.
func epochsStayWithinTheWindow(t *testing.T, r *restoring) {
	t.Helper()

	transfers := r.world.Transfers(t, r.n)

	for epoch := uint64(1); epoch <= account.TransferEpochWindow+1; epoch++ {
		outcome := admitManifest(t, transfers,
			manifestDoor(r.world.Manifest(epoch), r.world.Account.Certificate.KeyEpoch))
		if epoch > account.TransferEpochWindow {
			requireRefused(t, outcome, transfer.ReasonEpochRefused)
		}
	}

	require.Equal(t, 1, tryRows(t, r.n), "the account holds another number of tries than one")
}

// replacedTriesLeaveNothing sends N two tries of one epoch under fresh
// attempts: each replaces the last.
func replacedTriesLeaveNothing(t *testing.T, r *restoring) {
	t.Helper()

	transfers := r.world.Transfers(t, r.n)

	for range onceAndAgain {
		admitManifest(t, transfers, manifestDoor(r.world.Manifest(1), r.world.Account.Certificate.KeyEpoch))
	}

	require.Equal(t, 1, tryRows(t, r.n), "a replaced try left a row behind")
}

// requestsStoreOnlyOwnSeats sends issuer A requests for every seat with
// every hash under fresh attempts: an answer is stored only for a seat of
// A's own version, a seat it does not have gets an unsigned error frame, and
// a part of the same facts is recorded once.
func requestsStoreOnlyOwnSeats(t *testing.T, r *restoring) {
	t.Helper()

	accountID := r.world.Account.ID
	issuer := r.world.Transfers(t, r.a)
	directory := r.world.Directory()

	ownSeats := make([]string, 0, len(r.world.Current.Participants))
	for _, participant := range r.world.Current.Participants {
		ownSeats = append(ownSeats, participant.Seat)
	}

	foreignSeats := []string{"urn:vks:seat:" + uuid.NewString(), "urn:vks:seat:" + uuid.NewString()}

	for _, seat := range append(append([]string(nil), ownSeats...), foreignSeats...) {
		hashes := []string{"sha256:" + strings.Repeat("0a", 32), "sha256:" + strings.Repeat("0b", 32)}

		held := count(t, r.a, "SELECT count(*) FROM backup_copies WHERE account_id = $1 AND seat = $2",
			accountID.UUID(), seat)
		if held > 0 {
			hashes = append(hashes, copyHash(t, r.world, r.a, seat))
		}

		for _, hash := range hashes {
			outcome := issue(t, issuer, requestWith(r.world.Manifest(1), seat, hash), directory)
			if slices.Contains(foreignSeats, seat) {
				require.NotNil(t, outcome.Refusal, "a seat the version does not have was not refused")
				require.Nil(t, outcome.Part, "a seat the version does not have was answered with a signed part")
			}
		}
	}

	// The part of N's seat from the copy A holds, under fresh attempts:
	// decrypted again, stored again, recorded once.
	issued := partEvents(t, r.world, r.a).all

	for range onceAndAgain {
		outcome := issue(t, issuer, requestWith(r.world.Manifest(1), r.seat, r.backupHash), directory)
		require.NotNil(t, outcome.Part)
	}

	require.Equal(t, issued, partEvents(t, r.world, r.a).all, "a part of the same facts was recorded again")
	require.LessOrEqual(t, issued, len(ownSeats)-1,
		"more parts were recorded than there are seats of the version and copies of them")

	require.Equal(t, 1, tryRows(t, r.a), "a replaced try left a row behind")
	require.LessOrEqual(t, answerRows(t, r.a), len(ownSeats))
	require.Zero(t, count(t, r.a, "SELECT count(*) FROM transfer_answers WHERE NOT (seat = ANY($1))", ownSeats),
		"an answer was stored for a seat the node's version does not have")
}

// repeatedRestoresRecordOnce has N restore its seat twice under fresh
// attempts: one share is held and one event recorded.
func repeatedRestoresRecordOnce(t *testing.T, r *restoring) {
	t.Helper()

	transfers := r.world.Transfers(t, r.n)

	for range onceAndAgain {
		try := r.open(t, 1)
		require.Empty(t, r.attestationOf(t, restoreWith(t, transfers, r.honest(t, try))).Refusal)
	}

	require.Equal(t, 1, shareEvents(t, r.n), "a restore of the same facts was recorded again")
	require.Equal(t, 1, count(t, r.n, "SELECT count(*) FROM restored_shares"))
	require.Equal(t, 1, tryRows(t, r.n))
}

// requireTheLimitHolds sends a node that joined a vault of others the
// manifests of twelve accounts it keeps as history, against a limit of ten,
// and redelivers each refused one once under a fresh attempt: ten are
// admitted, the count never passes the limit, and each refusal is recorded
// once. Two refused accounts show that the refusals of different accounts
// are recorded apart.
func requireTheLimitHolds(t *testing.T) {
	t.Helper()

	const (
		limit    = 10
		accounts = limit + onceAndAgain
	)

	made := newHolderWorld(t)
	histories := made.live.histories(t)
	held := []backuptest.Account{made.account}

	for len(held) < accounts {
		certified := made.live.shape.certify(t, made.holders, made.first, chains(new(atomic.Int32)))
		require.Equal(t, transfer.RecordedStored, record(t, histories, certified.ID, frameOf(certified.Certificate)))

		held = append(held, certified)
	}

	made.live.settle(t, limit)

	transfers := made.live.transfers(t)
	counted := postgres.NewAccountRepo(made.live.worker)
	refused := 0

	for _, certified := range held {
		manifest := transferManifest(certified.Manifest, made.target.Manifest, 1)

		outcome := admitManifest(t, transfers, manifestDoor(manifest, 0))
		if outcome.Refusal == nil {
			continue
		}

		requireRefused(t, outcome, transfer.ReasonOverLimit)

		refused++

		// The refusal above was the first; the rest are redeliveries.
		for range onceAndAgain - 1 {
			requireRefused(t, admitManifest(t, transfers, manifestDoor(manifest, 0)), transfer.ReasonOverLimit)
		}

		total, err := counted.CountNonterminal(t.Context())
		require.NoError(t, err)
		require.LessOrEqual(t, total, int64(limit), "the count against the limit passed it")
	}

	require.Equal(t, accounts-limit, refused)
	require.Equal(t, int64(accounts-limit), made.live.limitEvents(t, made.vaultID()),
		"a redelivered refusal was recorded again")

	stored := made.live.tableCounts(t)
	require.Equal(t, int64(limit), stored["transfer_tries"])
	require.Equal(t, int64(accounts), stored["account_history"])
	require.Zero(t, stored["accounts"], "a refused try left an account row")
}

// A hostile hub that sends a kept holder the manifest of one try again and
// again under fresh attempts makes it sign a key attestation for each, and
// grows nothing: every manifest replaces the try, so one try row stays; the
// chain holds one key attestation event, whose fact names no attempt; and
// the cache holds the holder's one share of the account and epoch.
func TestHostileKeyAttestationTriggersStayBounded(t *testing.T) {
	t.Parallel()

	const manifests = onceAndAgain

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	kept, lost := world.Parties[0], world.Parties[2]
	world.Replace(t, lost)

	transfers := world.Transfers(t, kept)
	manifest := world.Manifest(1)

	for range manifests {
		outcome := admitManifest(t, transfers, manifestDoor(manifest, world.Account.Certificate.KeyEpoch))
		require.Nil(t, outcome.Refusal, "the kept holder refused its try's manifest")
		require.NotNil(t, outcome.KeyAttestation, "the kept holder answered no key attestation")
	}

	require.Equal(t, 1, tryRows(t, kept), "a replaced try left a row behind")
	require.Equal(t, 1, keyAttestedEvents(t, kept), "a key attestation of the same fact was recorded again")
	require.Equal(t, 1, cachedShares(t, kept), "the own public share was cached again")
}

// A hostile hub cannot grow the self-test state of a node, nor push its
// count of self-tests past the cap. It sends a kept holder requests for
// every quorum under fresh attempts, twice each, and ends every self-test
// it got adopted at once, across thirty-three replaced tries of one key
// epoch, one more than reach the cap, and a few tries of every other epoch
// the node admits; and requests for two accounts the node holds no state
// of. A try holds at most one self-test per minimal quorum that contains
// the node; the node holds one count per account, whatever epoch its tries
// name, which never passes its cap and holds it once reached; and the
// accounts without state leave nothing.
func TestAHostileHubCannotGrowSelfTestState(t *testing.T) {
	t.Parallel()

	// A try takes one self-test of each quorum, so the cap of
	// SelfTestTryBudget tries for SelfTestOperations operations per quorum
	// is reached by their product of tries.
	const (
		replacedTries = transfer.SelfTestTryBudget*transfer.SelfTestOperations + 1
		otherTries    = onceAndAgain
		strangers     = onceAndAgain
	)

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	kept, lost := world.Parties[0], world.Parties[2]
	world.Replace(t, lost)

	transfers := world.Transfers(t, kept)
	selfTests := selfTestsOf(t, kept, selfTestSeams{})
	quorums := quorumsOf(t, world, kept)

	limit, err := transfer.SelfTestCap(world.Current.AccessRule, kept.ID)
	require.NoError(t, err)
	require.Equal(t, len(quorums)*transfer.SelfTestTryBudget*transfer.SelfTestOperations, limit)

	for epoch := uint64(1); epoch <= account.TransferEpochWindow; epoch++ {
		tries := otherTries
		if epoch == 1 {
			tries = replacedTries
		}

		for range tries {
			manifest := world.Manifest(epoch)
			outcome := admitManifest(t, transfers, manifestDoor(manifest, world.Account.Certificate.KeyEpoch))
			require.Nil(t, outcome.Refusal, "the kept holder refused the try at key epoch %d", epoch)

			requestEveryQuorum(t, selfTests, world, manifest, quorums)

			require.LessOrEqual(t, selfTestRowsOf(t, kept, epoch), len(quorums),
				"a try holds more self-tests than it has quorums")
			require.LessOrEqual(t, startedOf(t, world, kept), limit, "the count passed its cap")
		}
	}

	require.Equal(t, limit, startedOf(t, world, kept),
		"the replaced tries of one key epoch did not reach the cap, or passed it")
	require.Equal(t, 1, count(t, kept, "SELECT count(*) FROM transfer_self_test_counts"),
		"the node holds another count than one per account")
	require.LessOrEqual(t, selfTestRows(t, kept), len(quorums), "the account's one try holds more self-tests")

	before := everyRow(t, kept)

	for range strangers {
		stranger := world.Manifest(1)
		stranger.AccountID = uuid.Must(uuid.NewV7())

		for _, quorum := range quorums {
			requireTestSilent(t, admitTest(t, selfTests, selfTestRequest(t, world, stranger, quorum)),
				transfer.ReasonTryNotYet)
		}
	}

	require.Equal(t, before, everyRow(t, kept), "a request for an account without state changed a row")
}

// requestEveryQuorum sends a request for every quorum under a fresh
// attempt, twice, and ends each self-test adopted as the hub's abort does.
// Every answer is one a hostile hub may earn: an adoption, a used quorum,
// a busy try or a spent count.
func requestEveryQuorum(
	t *testing.T, selfTests *transferservice.SelfTests, world *transfertest.World,
	manifest artifacts.AccountManifest, quorums [][]ids.SignerID,
) {
	t.Helper()

	for _, quorum := range quorums {
		for range 2 {
			req := selfTestRequest(t, world, manifest, quorum)
			admitted := admitTest(t, selfTests, req)

			switch {
			case admitted.Attempt != nil:
				ended, err := selfTests.Fail(t.Context(), req.AttemptID, account.AttemptStateFailed,
					string(account.ReasonHubAborted))
				require.NoError(t, err)
				require.True(t, ended, "an adopted self-test could not be ended")
			case admitted.Refusal != nil:
				require.Contains(t, []transfer.Reason{transfer.ReasonQuorumUsed, transfer.ReasonSelfTestLimit},
					admitted.Refusal.Reason, "a request was refused for another reason")
			default:
				require.Equal(t, transfer.ReasonSelfTestBusy, admitted.Silent, "a request was left for another reason")
			}
		}
	}
}

// selfTestRequest is a fresh request of the self-test of the try of
// manifest for quorum, as an honest hub names its challenge.
func selfTestRequest(
	t *testing.T, world *transfertest.World, manifest artifacts.AccountManifest, quorum []ids.SignerID,
) transferservice.SelfTestRequest {
	t.Helper()

	nonce := make([]byte, activationNonceBytes)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	challenge := artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: manifest.AccountID,
		AccountManifestHash: manifest.Hash(), KeyEpoch: manifest.KeyEpoch, AttemptID: attemptID.UUID(),
		PublicKey: world.Account.Certificate.PublicKey, Nonce: nonce,
	}

	return transferservice.SelfTestRequest{
		AttemptID: attemptID, Challenge: challenge.Canonical(), Quorum: quorum,
		DeadlineUnixMs: time.Now().Add(selfTestDeadline).UnixMilli(),
	}
}

// quorumsOf are the minimal quorums of the world's current version that
// contain party, each in id order.
func quorumsOf(t *testing.T, world *transfertest.World, party *transfertest.Party) [][]ids.SignerID {
	t.Helper()

	minimal, err := world.Current.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	var quorums [][]ids.SignerID

	for _, quorum := range minimal {
		if !slices.Contains(quorum, party.ID.UUID()) {
			continue
		}

		members := make([]ids.SignerID, len(quorum))
		for i, member := range quorum {
			members[i] = ids.SignerID(member)
		}

		quorums = append(quorums, members)
	}

	require.NotEmpty(t, quorums, "no minimal quorum contains party %s", party.ID)

	return quorums
}

func selfTestRowsOf(t *testing.T, party *transfertest.Party, keyEpoch uint64) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM transfer_self_tests WHERE key_epoch = $1", int64(keyEpoch))
}

// startedOf is party's count of the self-tests of the world's account;
// zero when it holds none.
func startedOf(t *testing.T, world *transfertest.World, party *transfertest.Party) int {
	t.Helper()

	return count(t, party,
		"SELECT COALESCE(sum(started), 0) FROM transfer_self_test_counts WHERE account_id = $1",
		world.Account.ID.UUID())
}

// The count of an account lives for the node's own lifetime
// from its first self-test, whatever window the hub gave the try that took
// it: a try with a short window starts a count that outlives the window, a
// cap reached under it stays reached for the next try of the same key
// epoch, and only a count past its own end counts as none and starts again.
func TestASelfTestCountOutlivesTheWindowOfItsTry(t *testing.T) {
	t.Parallel()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	kept, lost := world.Parties[0], world.Parties[2]
	world.Replace(t, lost)

	transfers := world.Transfers(t, kept)
	quorums := quorumsOf(t, world, kept)

	var (
		mu         sync.Mutex
		instantNow = time.Now().UTC()
	)

	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()

		return instantNow
	}
	moveTo := func(instant time.Time) {
		mu.Lock()
		defer mu.Unlock()

		instantNow = instant
	}
	selfTests := selfTestsOf(t, kept, selfTestSeams{now: clock})

	request := func(manifest artifacts.AccountManifest, quorum []ids.SignerID) transferservice.SelfTestRequest {
		req := selfTestRequest(t, world, manifest, quorum)
		req.DeadlineUnixMs = clock().Add(selfTestDeadline).UnixMilli()

		return req
	}

	// A try whose window closes in a minute takes the first self-test.
	short := world.Manifest(1)
	short.ExpiresAtUnixMs = time.Now().Add(time.Minute).UnixMilli()
	admitManifest(t, transfers, manifestDoor(short, world.Account.Certificate.KeyEpoch))

	first := clock()
	req := request(short, quorums[0])
	requireAdopted(t, admitTest(t, selfTests, req))

	ended, err := selfTests.Fail(t.Context(), req.AttemptID, account.AttemptStateFailed,
		string(account.ReasonHubAborted))
	require.NoError(t, err)
	require.True(t, ended)

	require.WithinDuration(t, transfer.SelfTestCountEnd(first), countEndOf(t, world, kept), time.Millisecond,
		"the count ends with the try's window, not at the node's own end")

	limit, err := transfer.SelfTestCap(world.Current.AccessRule, kept.ID)
	require.NoError(t, err)
	exec(t, kept, "UPDATE transfer_self_test_counts SET started = $1 WHERE account_id = $2 AND key_epoch = 1",
		limit, world.Account.ID.UUID())

	// Past the short window, the next try of the key epoch meets the cap
	// reached under it.
	long := world.Manifest(1)
	long.ExpiresAtUnixMs = time.Now().Add(3 * time.Hour).UnixMilli()
	admitManifest(t, transfers, manifestDoor(long, world.Account.Certificate.KeyEpoch))

	moveTo(time.UnixMilli(short.ExpiresAtUnixMs).Add(time.Hour).UTC())
	requireTestRefused(t, admitTest(t, selfTests, request(long, quorums[0])), transfer.ReasonSelfTestLimit)
	require.Equal(t, limit, startedOf(t, world, kept), "a refused self-test moved the count")

	// A count past its own end counts as none: the next self-test starts a
	// count of its own, with the node's end again.
	exec(t, kept, "UPDATE transfer_self_test_counts SET expires_at = $1 WHERE account_id = $2 AND key_epoch = 1",
		clock().Add(-time.Second), world.Account.ID.UUID())

	requireAdopted(t, admitTest(t, selfTests, request(long, quorums[0])))
	require.Equal(t, 1, startedOf(t, world, kept), "a count past its end did not start again")
	require.WithinDuration(t, transfer.SelfTestCountEnd(clock()), countEndOf(t, world, kept), time.Millisecond)
}

// countEndOf is the end of party's count of the self-tests of the world's
// account at key epoch 1.
func countEndOf(t *testing.T, world *transfertest.World, party *transfertest.Party) time.Time {
	t.Helper()

	var end time.Time
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT expires_at FROM transfer_self_test_counts WHERE account_id = $1 AND key_epoch = 1",
		world.Account.ID.UUID()).Scan(&end))

	return end
}
