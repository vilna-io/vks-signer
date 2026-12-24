package cbmpc_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

// callLabel names the caller of a library call in its context, so an
// observer can tell a ceremony's hold of the gate from a backup call's.
type callLabel struct{}

func labelled(ctx context.Context, label string) context.Context {
	return context.WithValue(ctx, callLabel{}, label)
}

func labelOf(ctx context.Context) string {
	label, ok := ctx.Value(callLabel{}).(string)
	if !ok {
		return ""
	}

	return label
}

const (
	ceremonyCall = "ceremony"
	backupCall   = "backup"
)

// holderCount is an observer that counts the gate's holders and remembers
// the most it ever saw at once.
type holderCount struct {
	inside, most, holds atomic.Int64
}

func (c *holderCount) backend() *cbmpc.Backend {
	return cbmpc.NewObserved(cbmpc.Observer{
		Waiting: nil,
		Held: func(context.Context) {
			c.holds.Add(1)

			now := c.inside.Add(1)
			for {
				seen := c.most.Load()
				if now <= seen || c.most.CompareAndSwap(seen, now) {
					break
				}
			}
		},
		Released: func(context.Context) { c.inside.Add(-1) },
		Scalar:   nil,
	})
}

func TestOnlyOneLibraryCallRunsAtATime(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	material := vault.shares[vault.roster[0]].Material

	var count holderCount

	backend := count.backend()

	const callers = 100

	errs := make([]error, callers)

	var workers sync.WaitGroup

	for i := range callers {
		workers.Go(func() {
			if i%2 == 0 {
				_, errs[i] = backend.OwnPublicShare(t.Context(), material)

				return
			}

			_, private, err := backend.GenerateRecoveryKey(t.Context())
			if err == nil {
				private.Zero()
			}

			errs[i] = err
		})
	}

	// A ceremony's computing steps run on the same gate meanwhile, every
	// party on this one backend.
	runDKGOn(t, demoRoster(), demoVersion(), func() *cbmpc.Backend { return backend })

	workers.Wait()

	for i, err := range errs {
		require.NoErrorf(t, err, "caller %d", i)
	}

	require.Greater(t, count.holds.Load(), int64(callers))
	require.Equal(t, int64(1), count.most.Load(), "two library steps ran at once")
}

func TestWaitingForTheGateHonoursTheContext(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	backend := cbmpc.New()
	made := vault.encrypt(t, backend, vault.roster[0], vault.keySet(t, backend))

	release, err := backend.HoldForTest(t.Context())
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	err = backend.VerifyShare(ctx, vault.verifyRequest(made))
	release()

	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotErrorIs(t, err, mpc.ErrShareRefused, "the node's own wait was reported as a verdict on the copy")

	// The refused wait left nothing behind.
	require.NoError(t, backend.VerifyShare(t.Context(), vault.verifyRequest(made)))
}

func TestACeremonyWaitingForItsPeerDoesNotHoldTheGate(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	made := vault.encrypt(t, cbmpc.New(), vault.roster[0], vault.keySet(t, cbmpc.New()))
	backend := cbmpc.New()

	// A two-party key generation whose peer never answers.
	stalled := newStalledTransport()
	ceremonyDone := startStalledKeygen(t.Context(), t, backend, stalled)

	<-stalled.waiting

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	require.NoError(t, backend.VerifyShare(ctx, vault.verifyRequest(made)),
		"a backup call did not run while a ceremony waited for its peer")

	_, private, err := backend.GenerateRecoveryKey(ctx)
	require.NoError(t, err, "a recovery key was not generated while a ceremony waited for its peer")
	private.Zero()

	stalled.endLease()

	select {
	case err := <-ceremonyDone:
		require.ErrorIs(t, err, cbmpc.ErrTransport)
	case <-time.After(time.Minute):
		require.FailNow(t, "the ceremony did not end with its lease")
	}
}

func TestOverlappingCeremoniesStartedInOppositeOrdersBothComplete(t *testing.T) {
	t.Parallel()

	first, second := ids.NewSignerID(), ids.NewSignerID()
	roster := []ids.SignerID{first, second}
	version := versionOf(accessrule.Rule{Required: twoAscending(first, second), Optional: nil, Threshold: 0})
	ceremonies := map[string]map[ids.SignerID]*mesh{"x": newMesh(roster), "y": newMesh(roster)}

	type node struct {
		self    ids.SignerID
		backend *cbmpc.Backend
		entered map[string]chan struct{}
	}

	newNode := func(self ids.SignerID) *node {
		entered := map[string]chan struct{}{"x": make(chan struct{}), "y": make(chan struct{})}
		once := map[string]*sync.Once{"x": {}, "y": {}}

		return &node{self: self, entered: entered, backend: cbmpc.NewObserved(cbmpc.Observer{
			Waiting: nil,
			Held:    nil,
			// A ceremony's first release of the gate is its first transport
			// call: by then it is inside the library.
			Released: func(ctx context.Context) {
				label := labelOf(ctx)
				once[label].Do(func() { close(entered[label]) })
			},
			Scalar: nil,
		})}
	}

	nodes := []*node{newNode(first), newNode(second)}
	done := make(chan error, 4)

	start := func(party *node, label string) {
		go func() {
			result, err := party.backend.CreateShare(labelled(t.Context(), label), cbmpc.CreateShareRequest{
				Self:    party.self,
				Roster:  roster,
				Version: version,
				Suite:   builtSuite,
			}, ceremonies[label][party.self])
			if err == nil {
				result.Material.Zero()
			}

			done <- err
		}()
	}

	// The first node starts x and then y, the second y and then x; each
	// second start waits until the first is inside the library and has made
	// its first transport call.
	orders := [][]string{{"x", "y"}, {"y", "x"}}

	for i, party := range nodes {
		go func() {
			start(party, orders[i][0])
			<-party.entered[orders[i][0]]
			start(party, orders[i][1])
		}()
	}

	// Well before any lease ends: the mesh gives up on a silent peer after a
	// minute.
	deadline := time.After(meshTimeout / 2)

	for range 4 {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-deadline:
			require.FailNow(t, "two ceremonies started in opposite orders waited for each other")
		}
	}
}

func TestPartiesSharingOneBackendCompleteACeremony(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	members := make([]uuid.UUID, len(roster))

	for i, id := range roster {
		members[i] = id.UUID()
	}

	version := versionOf(accessrule.Rule{Required: nil, Optional: members, Threshold: 2})

	var count holderCount

	shared := count.backend()
	one := func() *cbmpc.Backend { return shared }

	shares := runDKGOn(t, roster, version, one)
	run := runSignOn(t, shares, roster[:2], version, oneRequest("parties on one backend"), one)

	for i, err := range run.errs {
		require.NoErrorf(t, err, "SignDigests(%s)", roster[i])
	}

	require.Len(t, run.sigs[0], 1, "the receiving party got no signature")
	require.Equal(t, int64(1), count.most.Load(), "two library steps ran at once")
}

func TestAWaitingBackupCallHoldsNoCustodyGate(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	made := vault.encrypt(t, cbmpc.New(), vault.roster[0], vault.keySet(t, cbmpc.New()))
	custody := newMaterialCustody(t)
	binding := domainsigner.MaterialBinding{
		AccountID:      ids.AccountID(vault.accountID),
		KeyEpoch:       1,
		Suite:          builtSuite,
		BackendVersion: cbmpc.BackendVersion,
	}

	sealed, err := custody.Seal(t.Context(), binding, secret.WrapBuf([]byte("a share this signer holds")))
	require.NoError(t, err)

	backend := cbmpc.New()

	release, err := backend.HoldForTest(t.Context())
	require.NoError(t, err)

	backupDone := make(chan error, 1)

	go func() { backupDone <- backend.VerifyShare(t.Context(), vault.verifyRequest(made)) }()

	opened := make(chan error, 1)

	go func() {
		material, openErr := custody.Open(t.Context(), binding, sealed)
		if openErr == nil {
			material.Zero()
		}

		opened <- openErr
	}()

	select {
	case err := <-opened:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		release()
		require.FailNow(t, "custody was blocked while a backup call waited for the gate")
	}

	select {
	case err := <-backupDone:
		release()
		require.FailNow(t, "a backup call ran while the gate was held", "it returned %v", err)
	default:
	}

	release()
	require.NoError(t, <-backupDone)
}

func TestTheGateIsTakenAgainAfterACancelledReceive(t *testing.T) {
	t.Parallel()

	type event struct {
		label string
		kind  string
	}

	var (
		mu     sync.Mutex
		events []event
	)

	record := func(ctx context.Context, kind string) {
		mu.Lock()
		defer mu.Unlock()

		events = append(events, event{label: labelOf(ctx), kind: kind})
	}

	backend := cbmpc.NewObserved(cbmpc.Observer{
		Waiting:  nil,
		Held:     func(ctx context.Context) { record(ctx, "held") },
		Released: func(ctx context.Context) { record(ctx, "released") },
		Scalar:   nil,
	})

	ctx, cancel := context.WithCancel(labelled(t.Context(), ceremonyCall))
	defer cancel()

	stalled := newStalledTransport()
	ceremonyDone := startStalledKeygen(ctx, t, backend, stalled)

	<-stalled.waiting

	// The test takes the gate while the ceremony waits for its peer; then
	// the context ends and the peer's wait returns.
	release, err := backend.HoldForTest(labelled(t.Context(), backupCall))
	require.NoError(t, err)

	cancel()
	stalled.endLease()

	select {
	case err := <-ceremonyDone:
		release()
		require.FailNow(t, "the ceremony returned without holding the gate again", "it returned %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	release()

	select {
	case err := <-ceremonyDone:
		require.ErrorIs(t, err, cbmpc.ErrTransport)
	case <-time.After(time.Minute):
		require.FailNow(t, "the ceremony did not end after the gate came free")
	}

	// The gate is free once the call returned.
	free, cancelFree := context.WithTimeout(t.Context(), time.Second)
	defer cancelFree()

	again, err := backend.HoldForTest(free)
	require.NoError(t, err, "the ceremony left the gate taken")
	again()

	mu.Lock()
	defer mu.Unlock()

	// Every library step of the ceremony ran between a hold and a release
	// of its own, and it took the gate again only after the test let go.
	holding := false
	testReleased := false

	for _, seen := range events {
		switch {
		case seen.label == backupCall && seen.kind == "released":
			testReleased = true
		case seen.label == ceremonyCall && seen.kind == "held":
			require.False(t, holding, "the ceremony took the gate twice")
			holding = true
		case seen.label == ceremonyCall && seen.kind == "released":
			require.True(t, holding, "the ceremony gave up a gate it did not hold")
			holding = false
		default:
		}
	}

	require.False(t, holding, "the ceremony returned holding the gate")
	require.True(t, testReleased)

	last := indexOfLast(events, event{label: ceremonyCall, kind: "held"})
	require.Greater(t, last, indexOf(events, event{label: backupCall, kind: "released"}),
		"the ceremony resumed before the test gave the gate up")
}

func TestAPanickingTransportLeavesTheGateBalanced(t *testing.T) {
	t.Parallel()

	for name, panicsOnSend := range map[string]bool{"in Receive": false, "in Send": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var count holderCount

			backend := count.backend()
			done := startKeygen(t.Context(), t, backend, panickingTransport{onSend: panicsOnSend})

			select {
			case err := <-done:
				require.Error(t, err)
			case <-time.After(30 * time.Second):
				require.FailNow(t, "the ceremony never returned after its transport panicked")
			}

			free, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()

			release, err := backend.HoldForTest(free)
			require.NoError(t, err, "the gate was left taken")
			release()

			require.Equal(t, int64(1), count.most.Load(), "two holders held the gate at once")
		})
	}
}

// A ceremony checks its request before it asks for the gate, so a refusal is
// answered as itself even when the context has already ended.
func TestARefusedCeremonyAnswersWithItsRefusalUnderAnEndedContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	roster := demoRoster()

	_, err := cbmpc.New().CreateShare(ctx, cbmpc.CreateShareRequest{
		Self:    roster[owner],
		Roster:  roster,
		Version: demoVersion(),
		Suite:   unbuiltSuite,
	}, refusingTransport{t: t})
	require.ErrorIs(t, err, mpc.ErrSuiteUnsupported)
	require.NotErrorIs(t, err, cbmpc.ErrTransport)

	_, err = cbmpc.New().SignDigests(ctx, cbmpc.SignDigestsRequest{
		Self:          roster[owner],
		Quorum:        roster[:2],
		Version:       demoVersion(),
		Suite:         builtSuite,
		MaterialSuite: unbuiltSuite,
		Requests:      oneRequest("an ended context"),
	}, nil, refusingTransport{t: t})
	require.ErrorIs(t, err, mpc.ErrManifestMismatch)
	require.NotErrorIs(t, err, cbmpc.ErrTransport)
}

// panickingTransport panics in Send or in Receive; the other call succeeds.
type panickingTransport struct{ onSend bool }

func (p panickingTransport) Send(ids.SignerID, []byte) error {
	if p.onSend {
		panic("the transport broke while sending")
	}

	return nil
}

func (p panickingTransport) Receive(ids.SignerID) ([]byte, error) {
	if !p.onSend {
		panic("the transport broke while receiving")
	}

	return nil, errLeaseEnded
}

// startStalledKeygen starts a two-party key generation on backend whose peer
// is stalled, and returns where its error arrives.
func startStalledKeygen(
	ctx context.Context, t *testing.T, backend *cbmpc.Backend, stalled *stalledTransport,
) <-chan error {
	t.Helper()

	return startKeygen(ctx, t, backend, stalled)
}

// startKeygen starts a two-party key generation on backend over transport,
// and returns where its error arrives.
func startKeygen(
	ctx context.Context, t *testing.T, backend *cbmpc.Backend, transport cbmpc.Transport,
) <-chan error {
	t.Helper()

	self, peer := ids.NewSignerID(), ids.NewSignerID()
	done := make(chan error, 1)

	go func() {
		_, err := backend.CreateShare(ctx, cbmpc.CreateShareRequest{
			Self:    self,
			Roster:  []ids.SignerID{self, peer},
			Version: versionOf(accessrule.Rule{Required: twoAscending(self, peer), Optional: nil, Threshold: 0}),
			Suite:   builtSuite,
		}, transport)
		done <- err
	}()

	return done
}

func TestACeremonyWaitsAtMostOneLibraryCall(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	holder, peer := vault.roster[0], vault.roster[1]
	set := vault.keySet(t, cbmpc.New())

	type event struct {
		label string
		kind  string
	}

	var (
		mu     sync.Mutex
		events []event
	)

	record := func(ctx context.Context, kind string) {
		mu.Lock()
		defer mu.Unlock()

		events = append(events, event{label: labelOf(ctx), kind: kind})
	}

	firstBackupHeld := make(chan struct{})
	resume := make(chan struct{})
	ceremonyWaiting := make(chan struct{})

	var paused atomic.Bool

	backend := cbmpc.NewObserved(cbmpc.Observer{
		Waiting: func(ctx context.Context) {
			record(ctx, "waiting")

			if labelOf(ctx) == ceremonyCall {
				close(ceremonyWaiting)
			}
		},
		Held: func(ctx context.Context) {
			record(ctx, "held")

			// The first backup call stays inside the library until the
			// ceremony is queued behind it.
			if labelOf(ctx) == backupCall && paused.CompareAndSwap(false, true) {
				close(firstBackupHeld)
				<-resume
			}
		},
		Released: func(ctx context.Context) { record(ctx, "released") },
		Scalar:   nil,
	})

	encryptDone := make(chan error, 1)
	label := vault.label(t, holder, set)

	go func() {
		_, err := backend.EncryptShare(labelled(t.Context(), backupCall), mpc.EncryptShareRequest{
			Leaves: mpc.BackupLeaves{Version: vault.version, KeySet: set},
			Label:  label,
		}, vault.shares[holder].Material)
		encryptDone <- err
	}()

	<-firstBackupHeld

	quorum := []ids.SignerID{holder, peer}
	wire := newMesh(quorum)
	requests := oneRequest("a ceremony behind a backup")
	signed := make([]error, len(quorum))

	var signing sync.WaitGroup

	for i, id := range quorum {
		party := cbmpc.New()
		ctx := t.Context()

		if i == 0 {
			party, ctx = backend, labelled(ctx, ceremonyCall)
		}

		signing.Go(func() {
			_, signed[i] = party.SignDigests(ctx, cbmpc.SignDigestsRequest{
				Self:          id,
				Quorum:        quorum,
				Version:       vault.version,
				Suite:         builtSuite,
				MaterialSuite: builtSuite,
				Requests:      requests,
			}, vault.shares[id].Material, wire[id])
		})
	}

	<-ceremonyWaiting
	// Waiting runs just before the ceremony queues on the gate; give it the
	// moment it needs to get there.
	time.Sleep(50 * time.Millisecond)
	close(resume)

	signing.Wait()
	require.NoError(t, <-encryptDone)

	for i, err := range signed {
		require.NoErrorf(t, err, "SignDigests(%s)", quorum[i])
	}

	mu.Lock()
	defer mu.Unlock()

	// From the moment the ceremony asked for the gate, exactly one backup
	// call -- the one already running -- finished before the ceremony held it.
	asked := indexOf(events, event{label: ceremonyCall, kind: "waiting"})
	took := indexOf(events, event{label: ceremonyCall, kind: "held"})
	require.Positive(t, took)

	var finished, started int

	for _, e := range events[asked:took] {
		if e.label != backupCall {
			continue
		}

		switch e.kind {
		case "released":
			finished++
		case "held":
			started++
		default:
		}
	}

	require.Equal(t, 1, finished, "the ceremony waited for %d backup library calls", finished)
	require.Zero(t, started, "a backup library call started while the ceremony waited")
}

func indexOf[T comparable](values []T, value T) int {
	for i, v := range values {
		if v == value {
			return i
		}
	}

	return -1
}

func indexOfLast[T comparable](values []T, value T) int {
	for i, v := range slices.Backward(values) {
		if v == value {
			return i
		}
	}

	return -1
}

func twoAscending(a, b ids.SignerID) []uuid.UUID {
	ua, ub := a.UUID(), b.UUID()
	if ua.String() > ub.String() {
		ua, ub = ub, ua
	}

	return []uuid.UUID{ua, ub}
}

// stalledTransport is a peer that never answers: whatever is sent is dropped,
// and a Receive waits until the lease ends.
type stalledTransport struct {
	waiting chan struct{}
	once    sync.Once
	lease   chan struct{}
}

var errLeaseEnded = errors.New("the lease ended")

func newStalledTransport() *stalledTransport {
	return &stalledTransport{waiting: make(chan struct{}), once: sync.Once{}, lease: make(chan struct{})}
}

func (*stalledTransport) Send(ids.SignerID, []byte) error { return nil }

func (s *stalledTransport) Receive(ids.SignerID) ([]byte, error) {
	s.once.Do(func() { close(s.waiting) })
	<-s.lease

	return nil, errLeaseEnded
}

func (s *stalledTransport) endLease() { close(s.lease) }

// newMaterialCustody is a real material custodian over a fresh master key.
func newMaterialCustody(t *testing.T) *keyprotector.MaterialCustodian {
	t.Helper()

	custodian, err := keyprotector.OpenSigner(t.Context(), filepath.Join(t.TempDir(), "signer"), &identityStore{
		mu: sync.Mutex{}, bundle: nil,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custodian.Close(context.WithoutCancel(t.Context()))) })

	return custodian.Material()
}

// identityStore keeps a signer identity in memory.
type identityStore struct {
	mu     sync.Mutex
	bundle *domainsigner.Bundle
}

func (s *identityStore) Get(context.Context) (*domainsigner.Bundle, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.bundle.Clone(), s.bundle != nil, nil
}

func (s *identityStore) Insert(_ context.Context, bundle *domainsigner.Bundle) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.bundle != nil {
		return false, nil
	}

	s.bundle = bundle.Clone()

	return true, nil
}
