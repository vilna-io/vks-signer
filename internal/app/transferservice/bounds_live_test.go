package transferservice_test

import (
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// transferEpochWindow is how far above its base and its mark a node admits
// a key epoch: the try rows of one account are bounded by it.
const transferEpochWindow = 16

// A hostile hub cannot grow the transfer state of a node, nor its audit
// chain, by what it sends, nor make it count more accounts than its limit:
// it sends certificates of accounts of a vault the node is not in,
// manifests for one epoch more than the node admits, a hundred tries of one
// epoch under fresh attempts, requests for every seat with every hash under
// fresh attempts, restores of the same facts under fresh attempts, and
// manifests of fifty accounts without state against a limit of ten, each
// refused one redelivered three times under fresh attempts. The tries stay
// within one per account and admitted epoch, the answers within one per seat
// of the node's own version and try, the restored shares within one per
// account; the account count never passes the limit; and the chain holds one
// event per fact, whatever the number of attempts.
func TestAHostileHubCannotGrowTransferState(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)

	foreignCertificatesKeepNothing(t, r)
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

	for range 3 {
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

// epochsStayWithinTheWindow sends N the manifests of one epoch more than it
// admits: one try per admitted epoch is stored.
func epochsStayWithinTheWindow(t *testing.T, r *restoring) {
	t.Helper()

	transfers := r.world.Transfers(t, r.n)

	for epoch := uint64(1); epoch <= transferEpochWindow+1; epoch++ {
		outcome := admitManifest(t, transfers,
			manifestDoor(r.world.Manifest(epoch), r.world.Account.Certificate.KeyEpoch))
		if epoch > transferEpochWindow {
			requireRefused(t, outcome, transfer.ReasonEpochRefused)
		}
	}

	require.Equal(t, transferEpochWindow, tryRows(t, r.n))
}

// replacedTriesLeaveNothing sends N a hundred tries of one epoch under
// fresh attempts: each replaces the last.
func replacedTriesLeaveNothing(t *testing.T, r *restoring) {
	t.Helper()

	transfers := r.world.Transfers(t, r.n)

	for range 100 {
		admitManifest(t, transfers, manifestDoor(r.world.Manifest(1), r.world.Account.Certificate.KeyEpoch))
	}

	require.Equal(t, transferEpochWindow, tryRows(t, r.n), "a replaced try left a row behind")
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

	for range 3 {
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

	for range 2 {
		try := r.open(t, 1)
		require.Empty(t, r.attestationOf(t, restoreWith(t, transfers, r.honest(t, try))).Refusal)
	}

	require.Equal(t, 1, shareEvents(t, r.n), "a restore of the same facts was recorded again")
	require.Equal(t, 1, count(t, r.n, "SELECT count(*) FROM restored_shares"))
	require.Equal(t, transferEpochWindow, tryRows(t, r.n))
}

// requireTheLimitHolds sends a node that joined a vault of others the
// manifests of fifty accounts it keeps as history, against a limit of ten,
// and redelivers each refused one three times under fresh attempts: ten are
// admitted, the count never passes the limit, and each refusal is recorded
// once.
func requireTheLimitHolds(t *testing.T) {
	t.Helper()

	const (
		accounts = 50
		limit    = 10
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

		for range 3 {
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
