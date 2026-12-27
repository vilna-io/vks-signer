package transferservice_test

import (
	"context"
	"crypto/rand"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// The self-test of a transfer try for one quorum, on real nodes: A and B
// keep their seats, N restored L's seat, and the try at key epoch 1 is
// admitted by A and restored by N. Every request is judged against the
// node's own rows; what a test reads back is the rows and the answer.

// selfTestDeadline is how far ahead a request's deadline is set, the hub's
// attempt lifetime.
const selfTestDeadline = 2 * time.Minute

// activationNonceBytes is the length of a challenge's nonce.
const activationNonceBytes = 32

// selfTesting is the default world of a self-test: the try N restored and
// A admitted.
type selfTesting struct {
	*restoring

	try opened
}

func newSelfTesting(t *testing.T) *selfTesting {
	t.Helper()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	require.Empty(t, r.attestationOf(t, restoreWith(t, r.world.Transfers(t, r.n), r.honest(t, try))).Refusal)

	made := &selfTesting{restoring: r, try: try}
	made.admitOn(t, r.a)

	return made
}

// admitOn has party admit the try through its manifest door.
func (st *selfTesting) admitOn(t *testing.T, party *transfertest.Party) {
	t.Helper()

	admission := manifestDoor(st.try.manifest, st.world.Account.Certificate.KeyEpoch)
	admission.AttemptID = st.try.attemptID
	outcome := admitManifest(t, st.world.Transfers(t, party), admission)
	require.Nil(t, outcome.Refusal, "party %s refused the try", party.ID)
}

// liveAttempts is a process's registry of live attempts as a test sets it.
type liveAttempts struct {
	mu         sync.Mutex
	registered map[ids.AttemptID]bool
	deadlines  map[ids.AttemptID]time.Time
}

func newLiveAttempts() *liveAttempts {
	return &liveAttempts{
		mu: sync.Mutex{}, registered: map[ids.AttemptID]bool{}, deadlines: map[ids.AttemptID]time.Time{},
	}
}

func (l *liveAttempts) Registered(attemptID ids.AttemptID) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.registered[attemptID]
}

func (l *liveAttempts) LiveDeadline(attemptID ids.AttemptID) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	deadline, held := l.deadlines[attemptID]

	return deadline, held
}

func (l *liveAttempts) register(attemptID ids.AttemptID, registered bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.registered[attemptID] = registered
}

func (l *liveAttempts) hold(attemptID ids.AttemptID, deadline time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.deadlines[attemptID] = deadline
}

// clock is a node's clock, which a test moves ahead.
type clock struct {
	mu    sync.Mutex
	ahead time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return time.Now().UTC().Add(c.ahead)
}

func (c *clock) move(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.ahead += by
}

// selfTestSeams are what a test may put in place of party's own stores.
type selfTestSeams struct {
	live      transferservice.LiveAttempts
	vaults    transferservice.VaultLocker
	tries     transferservice.TryStore
	selfTests transferservice.SelfTestStore
	now       func() time.Time
}

// selfTestsOf composes party's self-tests as the signer process does, over
// what seams sets.
func selfTestsOf(t *testing.T, party *transfertest.Party, seams selfTestSeams) *transferservice.SelfTests {
	t.Helper()

	if seams.live == nil {
		seams.live = newLiveAttempts()
	}

	if seams.selfTests == nil {
		seams.selfTests = postgres.NewSelfTestRepo(party.Worker)
	}

	if seams.vaults == nil {
		seams.vaults = postgres.NewVaultRepo(party.Worker)
	}

	if seams.tries == nil {
		seams.tries = postgres.NewTransferRepo(party.Worker)
	}

	if seams.now == nil {
		seams.now = func() time.Time { return time.Now().UTC() }
	}

	selfTests, err := transferservice.NewSelfTests(transferservice.SelfTestsParams{
		Manager:      postgres.NewManager(party.Worker),
		Vaults:       seams.vaults,
		Versions:     postgres.NewVaultVersionRepo(party.Worker),
		Accounts:     postgres.NewAccountRepo(party.Worker),
		Materials:    postgres.NewMaterialRepo(party.Worker),
		Certificates: postgres.NewCertificateRepo(party.Worker),
		Histories:    postgres.NewHistoryRepo(party.Worker),
		Tries:        seams.tries,
		Restores:     postgres.NewTransferRepo(party.Worker),
		SelfTests:    seams.selfTests,
		Lifecycle:    postgres.NewSelfTestRepo(party.Worker),
		Ceremonies:   postgres.NewCeremonyAttemptRepo(party.Worker),
		Live:         seams.live,
		Signer:       party.Custodian,
		Now:          seams.now,
	})
	require.NoError(t, err)

	return selfTests
}

// challengeOf is a fresh challenge under attemptID of the try of manifest,
// as an honest hub names it: the try's account, manifest hash and key epoch
// and the base certificate's key.
func (st *selfTesting) challengeOf(
	t *testing.T, manifest artifacts.AccountManifest, attemptID ids.AttemptID,
) *artifacts.ActivationChallenge {
	t.Helper()

	nonce := make([]byte, activationNonceBytes)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	return &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: st.world.Account.ID.UUID(),
		AccountManifestHash: manifest.Hash(), KeyEpoch: manifest.KeyEpoch, AttemptID: attemptID.UUID(),
		PublicKey: st.world.Account.Certificate.PublicKey, Nonce: nonce,
	}
}

// requestFor is a fresh request of the try's self-test for quorum, in the
// order given, with the challenge change leaves.
func (st *selfTesting) requestFor(
	t *testing.T, quorum []ids.SignerID, change func(*artifacts.ActivationChallenge),
) transferservice.SelfTestRequest {
	t.Helper()

	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	challenge := st.challengeOf(t, st.try.manifest, attemptID)

	if change != nil {
		change(challenge)
	}

	return transferservice.SelfTestRequest{
		AttemptID: attemptID, Challenge: challenge.Canonical(), Quorum: quorum,
		DeadlineUnixMs: time.Now().Add(selfTestDeadline).UnixMilli(),
	}
}

// quorums are the target's minimal quorums that contain party, each in id
// order.
func (st *selfTesting) quorums(t *testing.T, party *transfertest.Party) [][]ids.SignerID {
	t.Helper()

	minimal, err := st.world.Current.AccessRule.MinimalQuorums()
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

	require.Len(t, quorums, 2, "party %s is not in two minimal quorums of the target", party.ID)

	return quorums
}

func admitTest(
	t *testing.T, selfTests *transferservice.SelfTests, req transferservice.SelfTestRequest,
) transferservice.SelfTestAdmitted {
	t.Helper()

	admitted, err := selfTests.Admit(t.Context(), req)
	require.NoError(t, err)

	return admitted
}

func requireAdopted(t *testing.T, admitted transferservice.SelfTestAdmitted) *account.Attempt {
	t.Helper()

	require.Nil(t, admitted.Refusal, "the self-test was refused")
	require.Empty(t, admitted.Silent, "the self-test was left unanswered")
	require.NotNil(t, admitted.Attempt, "no self-test was adopted")

	return admitted.Attempt
}

func requireTestRefused(t *testing.T, admitted transferservice.SelfTestAdmitted, reason transfer.Reason) {
	t.Helper()

	require.Nil(t, admitted.Attempt, "a refused self-test was adopted")
	require.Empty(t, admitted.Silent)
	require.Equal(t, &transfer.Refusal{Expired: reason == transfer.ReasonExpired, Reason: reason}, admitted.Refusal)
}

func requireTestSilent(t *testing.T, admitted transferservice.SelfTestAdmitted, reason transfer.Reason) {
	t.Helper()

	require.Equal(t, transferservice.SelfTestAdmitted{Silent: reason}, admitted)
}

// storedSelfTest reads party's self-test under attemptID as it was adopted.
func storedSelfTest(t *testing.T, party *transfertest.Party, attemptID ids.AttemptID) (*transfer.SelfTest, bool) {
	t.Helper()

	stored, found, err := postgres.NewSelfTestRepo(party.Owner).SelfTest(t.Context(), attemptID)
	require.NoError(t, err)

	return stored, found
}

func selfTestRows(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM transfer_self_tests")
}

// started is party's count of the self-tests of the world's account at key
// epoch 1; zero when it holds none.
func (st *selfTesting) started(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party,
		"SELECT COALESCE(sum(started), 0) FROM transfer_self_test_counts WHERE account_id = $1 AND key_epoch = 1",
		st.world.Account.ID.UUID())
}

// everyRow is every row of every table of party's database, rendered
// whole, by table.
func everyRow(t *testing.T, party *transfertest.Party) map[string][]string {
	t.Helper()

	rows, err := party.Database.Owner.Query(t.Context(),
		"SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename")
	require.NoError(t, err)

	var tables []string

	for rows.Next() {
		var table string
		require.NoError(t, rows.Scan(&table))

		tables = append(tables, table)
	}

	require.NoError(t, rows.Err())
	rows.Close()

	every := make(map[string][]string, len(tables))

	for _, table := range tables {
		rendered, err := party.Database.Owner.Query(t.Context(),
			"SELECT to_jsonb(row)::text AS value FROM "+table+" AS row ORDER BY value")
		require.NoError(t, err)

		for rendered.Next() {
			var value string
			require.NoError(t, rendered.Scan(&value))

			every[table] = append(every[table], value)
		}

		require.NoError(t, rendered.Err())
		rendered.Close()
	}

	return every
}

// ── adoption and repeats ─────────────────────────────────────────────────

// A request for a minimal quorum of the target that contains the node is
// adopted pending, by a kept holder and by the new holder alike: the row
// holds the quorum sorted, the try's attempt and the deadlines capped at
// the parent, which is the try's window capped at the longest a self-test
// stays open; the count of the account and key epoch is one.
func TestASelfTestOfATryIsAdoptedForAQuorumThatContainsTheNode(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)

	for _, party := range []*transfertest.Party{trial.n, trial.a} {
		quorum := slices.Clone(trial.quorums(t, party)[0])
		slices.Reverse(quorum)

		req := trial.requestFor(t, quorum, nil)
		req.DeadlineUnixMs = time.Now().Add(time.Hour).UnixMilli()

		before := time.Now().UTC()
		admitted := admitTest(t, selfTestsOf(t, party, selfTestSeams{}), req)
		attempt := requireAdopted(t, admitted)
		after := time.Now().UTC()

		require.Equal(t, req.AttemptID, attempt.AttemptID)
		require.Equal(t, account.AttemptStatePending, attempt.State)
		require.Equal(t, account.AttemptKindActivation, attempt.Kind)
		require.Equal(t, int64(1), attempt.KeyEpoch)

		stored, found := storedSelfTest(t, party, req.AttemptID)
		require.True(t, found)
		require.Equal(t, slices.SortedFunc(slices.Values(quorum), ids.SignerID.Compare), stored.Quorum,
			"the quorum is not stored as a set in id order")
		require.Equal(t, stored.Quorum, admitted.Quorum, "the adoption names another quorum than it stored")
		require.Equal(t, trial.try.attemptID, stored.TryAttemptID)
		require.Equal(t, req.Challenge, stored.RequestBytes)

		window := storedTry(t, party, trial.world.Account.ID, 1).ExpiresAt
		require.False(t, stored.ParentExpiresAt.After(window), "the parent outlives the try's window")
		require.False(
			t,
			stored.ParentExpiresAt.Before(before.Add(transfer.MaxSelfTestLifetime).Truncate(time.Millisecond)),
		)
		require.False(t, stored.ParentExpiresAt.After(after.Add(transfer.MaxSelfTestLifetime)))
		require.Equal(t, stored.ParentExpiresAt, stored.ExpiresAt, "a deadline past the parent is not capped")

		require.Equal(t, 1, trial.started(t, party))
	}
}

// The same request again -- the same attempt, challenge and quorum set,
// whatever its deadline and the order of its quorum -- is answered from the
// row it was adopted as, and counts nothing more.
func TestARepeatedRequestIsAnsweredFromItsRow(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	selfTests := selfTestsOf(t, trial.n, selfTestSeams{})

	req := trial.requestFor(t, trial.quorums(t, trial.n)[0], nil)
	first := requireAdopted(t, admitTest(t, selfTests, req))
	rows := everyRow(t, trial.n)

	again := req
	again.Quorum = slices.Clone(req.Quorum)
	slices.Reverse(again.Quorum)
	again.DeadlineUnixMs = time.Now().Add(time.Minute).UnixMilli()

	repeated := admitTest(t, selfTests, again)
	require.Equal(t, first, requireAdopted(t, repeated), "a repeat is not the stored row")
	require.Equal(t, slices.SortedFunc(slices.Values(req.Quorum), ids.SignerID.Compare), repeated.Quorum,
		"a repeat names the quorum in the frame's order rather than as stored")
	require.Equal(t, rows, everyRow(t, trial.n), "a repeat changed a row")
	require.Equal(t, 1, trial.started(t, trial.n))
}

// A request the node cannot judge yet is left unanswered and changes no row
// of any table: one that names no try the node stores, one that names
// another manifest of the try's key epoch, and one that reaches the new
// holder before its restore is stored. The same request sent again once the
// manifest and then the restore are stored is adopted.
func TestASelfTestBeforeItsTryOrShareCostsNothing(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	trial := &selfTesting{restoring: r, try: opened{}}
	selfTests := selfTestsOf(t, r.n, selfTestSeams{})

	manifest := r.world.Manifest(1)
	admission := manifestDoor(manifest, r.world.Account.Certificate.KeyEpoch)
	trial.try = opened{
		manifest: manifest, attemptID: admission.AttemptID, deadline: time.Now().Add(10 * time.Minute).UnixMilli(),
	}

	quorum := trial.quorums(t, r.n)[0]
	req := trial.requestFor(t, quorum, nil)

	rows := everyRow(t, r.n)
	requireTestSilent(t, admitTest(t, selfTests, req), transfer.ReasonTryNotYet)
	require.Equal(t, rows, everyRow(t, r.n), "a request ahead of its try changed a row")

	requireAnswersNothing(t, admitManifest(t, r.world.Transfers(t, r.n), admission), "")

	other := r.world.Manifest(1)
	other.CreatedAtUnixMs--
	require.NotEqual(t, manifest.Hash(), other.Hash())

	otherAttempt := ids.AttemptID(uuid.Must(uuid.NewV7()))
	elsewhere := transferservice.SelfTestRequest{
		AttemptID: otherAttempt, Challenge: trial.challengeOf(t, other, otherAttempt).Canonical(), Quorum: quorum,
		DeadlineUnixMs: req.DeadlineUnixMs,
	}

	rows = everyRow(t, r.n)
	requireTestSilent(t, admitTest(t, selfTests, elsewhere), transfer.ReasonTryNotYet)
	requireTestSilent(t, admitTest(t, selfTests, req), transfer.ReasonShareNotYet)
	require.Equal(t, rows, everyRow(t, r.n), "a request ahead of its restore changed a row")

	require.Empty(t, r.attestationOf(t, restoreWith(t, r.world.Transfers(t, r.n), r.honest(t, trial.try))).Refusal)

	requireAdopted(t, admitTest(t, selfTests, req))
}

// ── refusals ─────────────────────────────────────────────────────────────

// selfTestCase is one request the node refuses or leaves unanswered: on
// party, after prepare changed the world, request is the frame, and reason
// what it comes to.
type selfTestCase struct {
	name    string
	party   func(trial *selfTesting) *transfertest.Party
	prepare func(t *testing.T, trial *selfTesting)
	request func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest
	reason  transfer.Reason
	silent  bool
}

func onN(trial *selfTesting) *transfertest.Party { return trial.n }

func onA(trial *selfTesting) *transfertest.Party { return trial.a }

// nQuorum is a fresh request on N for its first quorum, with change applied
// to the challenge.
func nQuorum(
	change func(*artifacts.ActivationChallenge),
) func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
	return func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
		t.Helper()

		return trial.requestFor(t, trial.quorums(t, trial.n)[0], change)
	}
}

// exec runs query on party's database as its owner.
func exec(t *testing.T, party *transfertest.Party, query string, args ...any) {
	t.Helper()

	_, err := party.Database.Owner.Exec(t.Context(), query, args...)
	require.NoError(t, err)
}

func selfTestCases() []selfTestCase {
	return []selfTestCase{
		{
			name: "a challenge naming another attempt", party: onN,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				req := trial.requestFor(t, trial.quorums(t, trial.n)[0], nil)
				req.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))

				return req
			},
			reason: transfer.ReasonAttemptMismatch,
		},
		{
			name: "the id of a ceremony attempt", party: onA,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				req := trial.requestFor(t, trial.quorums(t, trial.a)[0], nil)
				trial.seedCeremony(t, req.AttemptID)

				return req
			},
			reason: transfer.ReasonAttemptReused,
		},
		{
			name: "the id of a try", party: onN,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				return trial.requestUnder(t, trial.quorums(t, trial.n)[0], trial.try.attemptID)
			},
			reason: transfer.ReasonAttemptReused,
		},
		{
			name: "the id of a self-test with other bytes", party: onN,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				first := trial.requestFor(t, trial.quorums(t, trial.n)[0], nil)
				requireAdopted(t, admitTest(t, selfTestsOf(t, trial.n, selfTestSeams{}), first))

				return trial.requestUnder(t, first.Quorum, first.AttemptID)
			},
			reason: transfer.ReasonAttemptReused,
		},
		{
			name: "the id of a self-test with its challenge and another quorum", party: onN,
			request: func(t *testing.T, st *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				quorums := st.quorums(t, st.n)
				first := st.requestFor(t, quorums[0], nil)
				requireAdopted(t, admitTest(t, selfTestsOf(t, st.n, selfTestSeams{}), first))

				again := first
				again.Quorum = quorums[1]

				return again
			},
			reason: transfer.ReasonAttemptReused,
		},
		{
			name: "a key epoch no column holds", party: onN,
			request: nQuorum(func(challenge *artifacts.ActivationChallenge) {
				challenge.KeyEpoch = math.MaxInt64 + 1
			}),
			reason: transfer.ReasonChallengeInvalid,
		},
		{
			name: "a vault marked restored", party: onN,
			prepare: func(t *testing.T, trial *selfTesting) { t.Helper(); trial.markRestored(t, true) },
			request: nQuorum(nil), reason: transfer.ReasonRestoredVault,
		},
		{
			name: "a later version final", party: onN,
			prepare: func(t *testing.T, trial *selfTesting) { t.Helper(); trial.world.Replace(t, trial.b) },
			request: nQuorum(nil), reason: transfer.ReasonVersionNotCurrent,
		},
		{
			name: "a try whose window ended", party: onN,
			prepare: func(t *testing.T, trial *selfTesting) {
				t.Helper()
				exec(t, trial.n, "UPDATE transfer_tries SET expires_at = now() - interval '1 second', "+
					"admitted_at = now() - interval '1 hour' WHERE account_id = $1", trial.world.Account.ID.UUID())
			},
			request: nQuorum(nil), reason: transfer.ReasonExpired,
		},
		{
			name: "a frame deadline that has passed", party: onN,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				req := trial.requestFor(t, trial.quorums(t, trial.n)[0], nil)
				req.DeadlineUnixMs = time.Now().Add(-time.Second).UnixMilli()

				return req
			},
			reason: transfer.ReasonExpired,
		},
		{
			name: "a try whose restore was refused", party: onN,
			prepare: func(t *testing.T, trial *selfTesting) { t.Helper(); trial.refuseRestore(t) },
			request: nQuorum(nil), reason: transfer.ReasonNoRestoredShare,
		},
		{
			name: "a restored try without the key attestation of its share", party: onN,
			prepare: func(t *testing.T, trial *selfTesting) {
				t.Helper()
				exec(t, trial.n, "UPDATE transfer_tries SET key_attestation_canonical = NULL, "+
					"key_attestation_signature = NULL, key_attested_at = NULL WHERE account_id = $1",
					trial.world.Account.ID.UUID())
			},
			request: nQuorum(nil), reason: transfer.ReasonNoRestoredShare,
		},
		{
			// A later try of the account replaces this one with its share
			// and attestations, so a request of this try finds no try.
			name: "a try another try of the account replaced", party: onN,
			prepare: func(t *testing.T, trial *selfTesting) {
				t.Helper()

				second := trial.open(t, 2)
				require.Empty(t, trial.attestationOf(t,
					restoreWith(t, trial.world.Transfers(t, trial.n), trial.honest(t, second))).Refusal)
			},
			request: nQuorum(nil), reason: transfer.ReasonTryNotYet, silent: true,
		},
		{
			name: "a kept holder whose share moved", party: onA,
			prepare: func(t *testing.T, trial *selfTesting) {
				t.Helper()
				exec(t, trial.a, "UPDATE key_material SET public_key = set_byte(public_key, 1, "+
					"(get_byte(public_key, 1) + 1) % 256) WHERE account_id = $1", trial.world.Account.ID.UUID())
			},
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				return trial.requestFor(t, trial.quorums(t, trial.a)[0], nil)
			},
			reason: transfer.ReasonBaseMoved,
		},
		{
			name: "a challenge naming another key", party: onN,
			request: nQuorum(func(challenge *artifacts.ActivationChallenge) {
				challenge.PublicKey = slices.Clone(challenge.PublicKey)
				challenge.PublicKey[1] ^= 0x01
			}),
			reason: transfer.ReasonChallengeInvalid,
		},
		{
			name: "a 31-byte nonce", party: onN,
			request: nQuorum(func(challenge *artifacts.ActivationChallenge) {
				challenge.Nonce = challenge.Nonce[:activationNonceBytes-1]
			}),
			reason: transfer.ReasonChallengeInvalid,
		},
		{
			name: "a quorum without the node", party: onN,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				return trial.requestFor(t, []ids.SignerID{trial.a.ID, trial.b.ID}, nil)
			},
			reason: transfer.ReasonQuorumInvalid,
		},
		{
			name: "a set that is not minimal", party: onN,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				return trial.requestFor(t, []ids.SignerID{trial.n.ID, trial.a.ID, trial.b.ID}, nil)
			},
			reason: transfer.ReasonQuorumInvalid,
		},
		{
			name: "a set the target does not authorize", party: onN,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				return trial.requestFor(t, []ids.SignerID{trial.n.ID, trial.l.ID}, nil)
			},
			reason: transfer.ReasonQuorumInvalid,
		},
		{
			name: "a second attempt for a tested quorum", party: onN,
			request: func(t *testing.T, trial *selfTesting) transferservice.SelfTestRequest {
				t.Helper()

				quorum := trial.quorums(t, trial.n)[0]
				requireAdopted(
					t,
					admitTest(t, selfTestsOf(t, trial.n, selfTestSeams{}), trial.requestFor(t, quorum, nil)),
				)

				return trial.requestFor(t, quorum, nil)
			},
			reason: transfer.ReasonQuorumUsed,
		},
		{
			name: "a count at its cap", party: onN,
			prepare: func(t *testing.T, trial *selfTesting) {
				t.Helper()

				limit, err := transfer.SelfTestCap(trial.world.Current.AccessRule, trial.n.ID)
				require.NoError(t, err)
				exec(t, trial.n, "INSERT INTO transfer_self_test_counts (account_id, key_epoch, started, expires_at, "+
					"updated_at) VALUES ($1, 1, $2, now() + interval '1 hour', now())", trial.world.Account.ID.UUID(), limit)
			},
			request: nQuorum(nil), reason: transfer.ReasonSelfTestLimit,
		},
	}
}

// Every refusal is the error frame for its reason, and leaves the node's
// self-tests and its count as they were; a request the node cannot judge
// yet is unanswered and leaves them too.
func TestTrySelfTestRefusals(t *testing.T) {
	t.Parallel()

	for _, tc := range selfTestCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			trial := newSelfTesting(t)
			if tc.prepare != nil {
				tc.prepare(t, trial)
			}

			party := tc.party(trial)
			req := tc.request(t, trial)

			rows, started := selfTestRows(t, party), trial.started(t, party)
			admitted := admitTest(t, selfTestsOf(t, party, selfTestSeams{}), req)

			if tc.silent {
				requireTestSilent(t, admitted, tc.reason)
			} else {
				requireTestRefused(t, admitted, tc.reason)
			}

			require.Equal(t, rows, selfTestRows(t, party), "a refused request stored a self-test")
			require.Equal(t, started, trial.started(t, party), "a refused request was counted")
		})
	}
}

// requestUnder is a fresh challenge for quorum under attemptID.
func (st *selfTesting) requestUnder(
	t *testing.T, quorum []ids.SignerID, attemptID ids.AttemptID,
) transferservice.SelfTestRequest {
	t.Helper()

	return transferservice.SelfTestRequest{
		AttemptID:      attemptID,
		Challenge:      st.challengeOf(t, st.try.manifest, attemptID).Canonical(),
		Quorum:         quorum,
		DeadlineUnixMs: time.Now().Add(selfTestDeadline).UnixMilli(),
	}
}

// seedCeremony stores on A a ceremony attempt of the account under
// attemptID.
func (st *selfTesting) seedCeremony(t *testing.T, attemptID ids.AttemptID) {
	t.Helper()

	request := []byte("a ceremony's request")

	attempt, err := account.NewAttempt(account.AttemptParams{
		AttemptID: attemptID, AccountID: st.world.Account.ID, KeyEpoch: 0, Kind: account.AttemptKindSigning,
		RequestBytes: request, RequestHash: artifact.Hash(request), ExpiresAt: time.Now().Add(time.Hour),
	}, time.Now().UTC())
	require.NoError(t, err)

	require.NoError(t, postgres.NewManager(st.a.Owner).Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := postgres.NewCeremonyAttemptRepo(st.a.Owner).Insert(ctx, attempt)

		return insertErr
	}))
}

// refuseRestore replaces the world's try on N with one whose restore N
// refused in a signed attestation.
func (st *selfTesting) refuseRestore(t *testing.T) {
	t.Helper()

	partial := make([]byte, 96)
	_, err := rand.Read(partial)
	require.NoError(t, err)

	st.try = st.open(t, 1)
	corrupted := st.bundle(
		t,
		st.try,
		st.part(t, st.a, st.try),
		st.sealedBy(t, st.b, st.try, nil, st.sealToN(st.try), partial),
	)
	require.NotEmpty(t, st.attestationOf(t, restoreWith(t, st.world.Transfers(t, st.n), corrupted)).Refusal)
}

// ── one at a time, the count, and the try's end ──────────────────────────

// A try runs one self-test at a time: a second quorum's request while the
// first is pending is unanswered, and adopted once the first succeeded.
func TestOneSelfTestRunsPerTry(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	selfTests := selfTestsOf(t, trial.n, selfTestSeams{})
	quorums := trial.quorums(t, trial.n)

	first := trial.requestFor(t, quorums[0], nil)
	requireAdopted(t, admitTest(t, selfTests, first))

	second := trial.requestFor(t, quorums[1], nil)
	requireTestSilent(t, admitTest(t, selfTests, second), transfer.ReasonSelfTestBusy)
	require.Equal(t, 1, selfTestRows(t, trial.n))

	require.NoError(t, selfTests.Begin(t.Context(), first.AttemptID))
	succeeded, err := selfTests.Succeed(t.Context(), first.AttemptID, testResponse())
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, succeeded.State)

	requireAdopted(t, admitTest(t, selfTests, second))
	require.Equal(t, 2, trial.started(t, trial.n))
}

func testResponse() artifact.Response {
	return artifact.Response{
		Canonical: []byte("an activation attestation"), IdentitySignature: []byte("its signature"),
		QuorumSignature: nil,
	}
}

// The count of an account and key epoch outlives the try that took it: a
// manifest under another attempt replaces the try and its self-tests, and
// the count keeps its value.
func TestTheCountSurvivesAReplacedTry(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	requireAdopted(
		t,
		admitTest(t, selfTestsOf(t, trial.n, selfTestSeams{}), trial.requestFor(t, trial.quorums(t, trial.n)[0], nil)),
	)
	require.Equal(t, 1, trial.started(t, trial.n))

	replacement := trial.open(t, 1)
	require.NotEqual(t, trial.try.attemptID, replacement.attemptID)

	require.Zero(t, selfTestRows(t, trial.n), "the replaced try's self-tests stayed")
	require.Equal(t, 1, trial.started(t, trial.n), "the replacement reset the count")
}

// A try aborted between the start of its self-test and its success takes
// the self-test with it: the success is transfer.ErrTryGone, and nothing is
// stored.
func TestASelfTestOfAnAbortedTryCannotSucceed(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	selfTests := selfTestsOf(t, trial.n, selfTestSeams{})

	req := trial.requestFor(t, trial.quorums(t, trial.n)[0], nil)
	requireAdopted(t, admitTest(t, selfTests, req))
	require.NoError(t, selfTests.Begin(t.Context(), req.AttemptID))

	require.NoError(t, trial.world.Transfers(t, trial.n).Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID:           trial.try.attemptID,
		AccountID:           trial.world.Account.ID,
		AccountManifestHash: trial.try.manifest.Hash(),
	}))

	_, err := selfTests.Succeed(t.Context(), req.AttemptID, testResponse())
	require.ErrorIs(t, err, transfer.ErrTryGone)
	require.Zero(t, selfTestRows(t, trial.n))
	require.Zero(t, count(t, trial.n, "SELECT count(*) FROM transfer_tries"))
}

// A live self-test this process does not run -- its run ended without
// ending its row -- blocks the try only until its deadline: before it, and
// while a run is registered or its lease is held later, another quorum's
// request is unanswered, and a repeat of its own request begins its running
// row again; after it, the other quorum's request expires the row and is
// adopted.
func TestAnOverdueUnregisteredRowDoesNotBlockItsTry(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	live := newLiveAttempts()
	moved := &clock{mu: sync.Mutex{}, ahead: 0}
	selfTests := selfTestsOf(t, trial.n, selfTestSeams{
		live: live, vaults: nil, tries: nil, selfTests: nil, now: moved.now,
	})
	quorums := trial.quorums(t, trial.n)

	stuck := trial.requestFor(t, quorums[0], nil)
	requireAdopted(t, admitTest(t, selfTests, stuck))
	require.NoError(t, selfTests.Begin(t.Context(), stuck.AttemptID))

	other := trial.requestFor(t, quorums[1], nil)
	other.DeadlineUnixMs = time.Now().Add(3 * selfTestDeadline).UnixMilli()
	requireTestSilent(t, admitTest(t, selfTests, other), transfer.ReasonSelfTestBusy)

	again := admitTest(t, selfTests, stuck)
	require.Equal(t, account.AttemptStateRunning, requireAdopted(t, again).State)
	require.NoError(t, selfTests.Begin(t.Context(), stuck.AttemptID))

	moved.move(selfTestDeadline + time.Second)

	live.register(stuck.AttemptID, true)
	requireTestSilent(t, admitTest(t, selfTests, other), transfer.ReasonSelfTestBusy)
	live.register(stuck.AttemptID, false)

	live.hold(stuck.AttemptID, moved.now().Add(time.Minute))
	requireTestSilent(t, admitTest(t, selfTests, other), transfer.ReasonSelfTestBusy)
	live.hold(stuck.AttemptID, time.Time{})

	requireAdopted(t, admitTest(t, selfTests, other))

	ended, _, found, err := selfTests.Attempt(t.Context(), stuck.AttemptID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, account.AttemptStateExpired, ended.State)
}

// A restart marks every live self-test lost and leaves every other row of
// the transfer as it was: the tries and their attestations, the restored
// share, the count, the cached shares and the self-tests that ended. A
// repeat of a lost self-test's request is answered from its row.
func TestRestartMarksLiveSelfTestsLostAndLeavesTheRestAlone(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	selfTests := selfTestsOf(t, trial.n, selfTestSeams{})
	quorums := trial.quorums(t, trial.n)

	done := trial.requestFor(t, quorums[0], nil)
	requireAdopted(t, admitTest(t, selfTests, done))
	require.NoError(t, selfTests.Begin(t.Context(), done.AttemptID))
	_, err := selfTests.Succeed(t.Context(), done.AttemptID, testResponse())
	require.NoError(t, err)

	pending := trial.requestFor(t, quorums[1], nil)
	requireAdopted(t, admitTest(t, selfTests, pending))

	before := everyRow(t, trial.n)

	require.NoError(t, restartCeremonies(trial.n.Worker, trial.n.Custodian).ReconcileNativeState(t.Context()))

	after := everyRow(t, trial.n)
	for table, rows := range before {
		if table != "transfer_self_tests" {
			require.Equalf(t, rows, after[table], "a restart changed %s", table)
		}
	}

	lost := requireAdopted(t, admitTest(t, selfTests, pending))
	require.Equal(t, account.AttemptStateNativeStateLost, lost.State)
	require.Equal(t, account.ReasonNativeStateLost, lost.ErrorCode.Val)

	kept, _, _, err := selfTests.Attempt(t.Context(), done.AttemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, kept.State, "a restart rewrote a self-test that ended")
}

// A try manifest the node stored and can no longer decode is the node's own
// failure, not a judgement of the frame: the request is handled again from
// the start, and nothing is stored.
func TestAStoredManifestThatDoesNotDecodeIsTheNodesFailure(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	exec(t, trial.n, "UPDATE transfer_tries SET manifest_canonical = '\\x00'::bytea WHERE account_id = $1",
		trial.world.Account.ID.UUID())

	_, err := selfTestsOf(t, trial.n, selfTestSeams{}).Admit(t.Context(),
		trial.requestFor(t, trial.quorums(t, trial.n)[0], nil))
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Zero(t, selfTestRows(t, trial.n))
}

// vanishingSelfTests answers the adoption's insert as a row another unit
// stored under the attempt meanwhile, and deletes the try before the
// request is read back, as an abort between the two would.
type vanishingSelfTests struct {
	transferservice.SelfTestStore

	mu       sync.Mutex
	put      bool
	vanish   func()
	vanished bool
}

func (v *vanishingSelfTests) Put(context.Context, transfer.SelfTest) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.put = true

	return false, nil
}

func (v *vanishingSelfTests) SelfTest(ctx context.Context, attemptID ids.AttemptID) (*transfer.SelfTest, bool, error) {
	v.mu.Lock()
	if v.put && !v.vanished {
		v.vanished = true
		v.vanish()
	}
	v.mu.Unlock()

	return v.SelfTestStore.SelfTest(ctx, attemptID)
}

// A request whose row another unit stored meanwhile, and which is gone with
// its try by the time it is read back, is judged as a request after that
// row's end is: its try is not stored, and it is left unanswered.
func TestARowGoneBeforeItsRepeatIsJudgedAgain(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	vanishing := &vanishingSelfTests{
		SelfTestStore: postgres.NewSelfTestRepo(trial.n.Worker), mu: sync.Mutex{}, put: false, vanished: false,
		vanish: func() {
			exec(t, trial.n, "DELETE FROM transfer_tries WHERE account_id = $1", trial.world.Account.ID.UUID())
		},
	}

	selfTests := selfTestsOf(t, trial.n, selfTestSeams{
		live: nil, vaults: nil, tries: nil, selfTests: vanishing, now: nil,
	})
	admitted := admitTest(t, selfTests, trial.requestFor(t, trial.quorums(t, trial.n)[0], nil))

	require.True(t, vanishing.vanished, "the try was not deleted before the read back")
	requireTestSilent(t, admitted, transfer.ReasonTryNotYet)
}

// A request whose row another unit stored meanwhile, and which went with a
// try replaced under the same manifest by the time it is read back, would be
// adopted again under the replacement: it is left unanswered instead, and
// nothing is stored, for the hub's repeat to adopt.
func TestARowGoneWithAReplacedTryIsLeftForTheRepeat(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	vanishing := &vanishingSelfTests{
		SelfTestStore: postgres.NewSelfTestRepo(trial.a.Worker), mu: sync.Mutex{}, put: false, vanished: false,
		vanish: func() {
			replacement := manifestDoor(trial.try.manifest, trial.world.Account.Certificate.KeyEpoch)
			outcome := admitManifest(t, trial.world.Transfers(t, trial.a), replacement)
			require.Nil(t, outcome.Refusal, "the replacement try was refused")
		},
	}

	selfTests := selfTestsOf(t, trial.a, selfTestSeams{
		live: nil, vaults: nil, tries: nil, selfTests: vanishing, now: nil,
	})
	admitted := admitTest(t, selfTests, trial.requestFor(t, trial.quorums(t, trial.a)[0], nil))

	require.True(t, vanishing.vanished, "the try was not replaced before the read back")
	requireTestSilent(t, admitted, transfer.ReasonTryNotYet)
	require.Zero(t, selfTestRows(t, trial.a), "a request left for the repeat stored a self-test")
}
