package announcementresponder_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The bounded lane, the strands and the worker are three pieces the composed
// runtime is the first to put together. The tests in this file drive the REAL
// worker through a real session, because everything else in this package
// proves the lane's behaviour against a double that answers instantly.

// A worker's committed answer reaches the Hub. Nothing else in this package
// could show it: the seam returns a frame, and the session is what sends it.
func TestAWorkerAnswerReachesTheHub(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.controls.reply = &pairing.SignerFrame{
			Kind: pairing.SignerFrameResponse,
			Response: &pairing.ControlResponse{
				Class: pairing.ResponseVaultAcceptance,
				Artifact: pairing.SignedArtifact{
					Canonical: []byte("the committed acceptance"), IdentitySignature: []byte("the signature"),
				},
				QuorumSignature: nil,
			},
		}

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, controlFrame(pairing.ControlVaultInvitation, ids.AttemptID{}))

		answered := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameResponse
		}, "a worker's answer never reached the Hub")

		require.Equal(t, pairing.ResponseVaultAcceptance, answered.Response.Class)
		require.Equal(t, []byte("the committed acceptance"), answered.Response.Artifact.Canonical)
	})
}

// A worker names the announcement it refuses; the SESSION names itself. The
// worker has no transport to learn its own generation from, so a refusal that
// carried neither would reach the Hub without the correlation the relay contract
// asks for.
func TestAWorkerRefusalCarriesThisSessionsIdentity(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		attempt := ids.AttemptID(uuid.New())

		self.controls.reply = &pairing.SignerFrame{
			Kind: pairing.SignerFrameError,
			Error: &pairing.ProtocolError{
				Code: pairing.ErrorNativeStateLost, Message: "native state did not survive a restart",
				AttemptID: attempt,
			},
		}

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, controlFrame(pairing.ControlAccountManifest, attempt))

		refusal := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameError && frame.Error.Code == pairing.ErrorNativeStateLost
		}, "a worker's refusal never reached the Hub")

		require.Equal(t, attempt, refusal.Error.AttemptID, "the refusal lost the attempt the worker named")
		require.Equal(t, self.identity.meta.SignerID, refusal.Error.SignerID,
			"the refusal names no signer")
		require.NotZero(t, refusal.Error.SessionGeneration, "the refusal names no session generation")
	})
}

// A reaction that reports an error says nothing on the wire: the control stays
// due on the Hub, which is what an unanswered control already means.
func TestAFailedReactionAnswersNothing(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		// A reply AND a failure: a reaction that did not finish must say nothing,
		// even when it left an answer behind. Without the reply the test would
		// pass for a reaction that simply had nothing to send.
		self.controls.reply = &pairing.SignerFrame{
			Kind: pairing.SignerFrameResponse,
			Response: &pairing.ControlResponse{
				Class:           pairing.ResponseVaultAcceptance,
				Artifact:        pairing.SignedArtifact{Canonical: []byte("unsent"), IdentitySignature: []byte("x")},
				QuorumSignature: nil,
			},
		}
		self.controls.failing = errDialRefused

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, controlFrame(pairing.ControlVaultInvitation, ids.AttemptID{}))

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the announcement never reached the worker")

		require.Never(t, func() bool {
			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameResponse || frame.Kind == pairing.SignerFrameError {
					return true
				}
			}

			return false
		}, 20*tick, tick, "a failed reaction was answered on the wire")
	})
}

// Exact duplicates coalesce to ONE call of the worker. The Hub re-announces a
// due control on every reconciliation pass, so a signer that ran its reaction
// per frame would run one ceremony per tick.
func TestExactDuplicatesCoalesceToOneWorkerCall(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		attempt := ids.AttemptID(uuid.New())
		for range 8 {
			stream.push(t, controlFrame(pairing.ControlAccountManifest, attempt))
		}

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the announcement never reached the worker")

		require.Never(t, func() bool { return len(self.controls.announced()) > 1 },
			20*tick, tick, "one due control was worked more than once")

		close(self.controls.block)
	})
}

// A full lane of DISTINCT keys refuses without the worker seeing them at all:
// no local mutation, and the retryable overload on the wire.
// Both strands are busy throughout, which is the state the
// bound is about.
func TestAFullLaneRefusesWithoutTheWorkerSeeingIt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			c.ControlQueueCapacity = 2
		})
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		const announced = 12

		for range announced {
			stream.push(t, controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New())))
		}

		refusal := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameError && frame.Error.Code == pairing.ErrorControlOverload
		}, "a refused control was never answered on the wire")
		require.Equal(t, pairing.ErrorControlOverload, refusal.Error.Code)

		// Two strands hold one each; the lane holds what its capacity allows. What
		// must NOT have happened is the worker seeing all twelve.
		require.Less(t, len(self.controls.announced()), announced,
			"a full lane handed every announcement to the worker anyway")

		close(self.controls.block)
	})
}

// The real worker, wired into the real strands, answering a real session: the
// three pieces the composed runtime first puts together, proved once end to
// end.
func TestTheRealWorkerAnswersAnAnnouncementThroughTheSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		stored := artifact.Signed{
			Canonical: []byte("the committed vault acceptance"), IdentitySignature: []byte("the signature"),
		}.Encode()

		manifest := fakevault.Manifest()

		decided := &vault.Vault{
			VaultID: ids.VaultID(manifest.VaultID),
			State:   vault.StateAccepted,
			Acceptance: &vault.StoredAcceptance{
				Source:        vault.DecisionSourceManager,
				ArtifactBytes: stored, ArtifactHash: artifact.Hash(stored),
				DecidedAt: time.Now(),
			},
		}

		worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
			Vaults:       &decidedVaults{value: decided},
			Ceremonies:   unusedPorts{},
			Transactions: unusedPorts{},
			Evidence:     unusedPorts{},
			Execution:    workersannouncementresponder.UnimplementedExecution{},
			Now:          time.Now,
		})

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.useControlReactions(worker)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, vaultAnnouncement(manifest))

		answered := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameResponse
		}, "the worker's committed answer never reached the Hub")

		require.Equal(t, pairing.ResponseVaultAcceptance, answered.Response.Class)
		require.Equal(t, []byte("the committed vault acceptance"), answered.Response.Artifact.Canonical,
			"the answer is not the bytes the decision was committed as")
		require.Equal(t, []byte("the signature"), answered.Response.Artifact.IdentitySignature)
	})
}

// Overload must reject work before the real worker calls application ports.
func TestAFullLaneRefusesWithoutTheRealWorkerTouchingAnything(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ports := &blockingVaults{released: make(chan struct{})}

		worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
			Vaults:       ports,
			Ceremonies:   unusedPorts{},
			Transactions: unusedPorts{},
			Evidence:     ports,
			Execution:    workersannouncementresponder.UnimplementedExecution{},
			Now:          time.Now,
		})

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.useControlReactions(worker)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// The lane's own capacity, filled with distinct keys while both strands
		// sit inside a handler that will not return.
		manifests := make([]*artifacts.VaultManifest, announcementresponder.NormativeControlQueueCapacity)
		for index := range manifests {
			manifests[index] = fakevault.Manifest()
			stream.push(t, vaultAnnouncement(manifests[index]))
		}

		requireSettled(t, func() bool {
			return ports.reached() == announcementresponder.NormativeControlConcurrency
		}, "the strands never reached the real worker")

		// One more distinct key than the lane can hold.
		refused := fakevault.Manifest()
		stream.push(t, vaultAnnouncement(refused))

		overload := awaitFrame(t, stream, func(frame pairing.SignerFrame) bool {
			return frame.Kind == pairing.SignerFrameError && frame.Error.Code == pairing.ErrorControlOverload
		}, "a control the lane could not admit was never refused on the wire")
		require.Equal(t, pairing.ErrorControlOverload, overload.Error.Code)

		require.NotContains(t, ports.announced(), refused.Hash(),
			"a refused control reached the worker and its application port")
		require.Empty(t, ports.events(), "a refused control wrote audit evidence")

		close(ports.released)
	})
}

// A deadline extension that arrives while a reaction is running reaches that
// reaction: the accessor the strand hands it reads what the lane HOLDS, which
// a coalesced re-announcement updates.
func TestAnExtensionReachesAReactionThatIsAlreadyRunning(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		attempt := ids.AttemptID(uuid.New())
		firstMs := time.Now().Add(time.Minute).UnixMilli()
		extendedMs := time.Now().Add(time.Hour).UnixMilli()

		stream.push(t, controlAnnouncement(pairing.ControlAccountManifest, attempt, firstMs))

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the announcement never reached the worker seam")

		// The same due control, restamped: it coalesces into the one being worked
		// and the lane adopts the later deadline.
		stream.push(t, controlAnnouncement(pairing.ControlAccountManifest, attempt, extendedMs))

		requireSettled(t, func() bool {
			read, ok := self.controls.liveDeadline(0, attempt)

			return ok && read == extendedMs
		}, "the running reaction still reads the deadline it was dispatched with")

		close(self.controls.block)
	})
}

// liveDeadline reads the deadline accessor one recorded reaction was handed,
// which is how a test observes an extension reaching a running handler.
func (f *fakeControls) liveDeadline(index int, attempt ids.AttemptID) (int64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if index >= len(f.deadlines) {
		return 0, false
	}

	return f.deadlines[index](attempt)
}

// controlAnnouncement is one control naming an attempt, with a chosen
// deadline.
func controlAnnouncement(class pairing.ControlClass, attempt ids.AttemptID, deadline int64) pairing.HubFrame {
	frame := controlFrame(class, attempt)
	frame.Control.DeadlineUnixMs = deadline

	return frame
}

// vaultAnnouncement is the frame the Hub sends for one vault manifest.
func vaultAnnouncement(manifest *artifacts.VaultManifest) pairing.HubFrame {
	return pairing.HubFrame{
		Kind: pairing.HubFrameControl,
		Control: &pairing.Control{
			Class: pairing.ControlVaultInvitation, Canonical: manifest.Canonical(),
		},
	}
}

// decidedVaults answers every announcement with one already-decided vault,
// which is what makes the worker's resend path reachable without a database.
type decidedVaults struct{ value *vault.Vault }

func (d *decidedVaults) Announce(
	context.Context,
	artifacts.VaultManifest,
) (*vault.Vault, error) {
	return d.value, nil
}

// blockingVaults is a real application port that never returns, which is what
// puts both strands inside a handler while the lane fills. It is also the
// audit port, because a refused control writing evidence is exactly the local
// mutation this test exists to exclude.
type blockingVaults struct {
	mu       sync.Mutex
	hashes   []string
	recorded []audit.EventType
	released chan struct{}
}

func (b *blockingVaults) Announce(
	ctx context.Context,
	manifest artifacts.VaultManifest,
) (*vault.Vault, error) {
	b.mu.Lock()
	b.hashes = append(b.hashes, manifest.Hash())
	b.mu.Unlock()

	select {
	case <-b.released:
	case <-ctx.Done():
	}

	//nolint:nilnil // no vault to answer with; the control stays due.
	return nil, nil
}

func (b *blockingVaults) Record(
	_ context.Context,
	_ audit.Subject,
	eventType audit.EventType,
	_ string,
	_ time.Time,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.recorded = append(b.recorded, eventType)

	return nil
}

func (b *blockingVaults) reached() int {
	b.mu.Lock()
	defer b.mu.Unlock()

	return len(b.hashes)
}

func (b *blockingVaults) announced() []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return append([]string(nil), b.hashes...)
}

func (b *blockingVaults) events() []audit.EventType {
	b.mu.Lock()
	defer b.mu.Unlock()

	return append([]audit.EventType(nil), b.recorded...)
}

// unusedPorts satisfies the worker's other seams and refuses every call. A
// test that reaches one of them is testing something it did not mean to.
type unusedPorts struct{}

func (unusedPorts) Start(
	context.Context,
	workersannouncementresponder.Foundation,
	workersannouncementresponder.Adoption,
) (*account.Attempt, error) {
	panic("unused")
}

func (unusedPorts) Adopt(context.Context, workersannouncementresponder.Adoption) (*account.Attempt, error) {
	panic("unused")
}

func (unusedPorts) Attempt(context.Context, ids.AttemptID) (*account.Attempt, bool, error) {
	panic("unused")
}

func (unusedPorts) Begin(context.Context, ids.AttemptID) error { panic("unused") }

func (unusedPorts) Succeed(context.Context, workersannouncementresponder.Outcome) (*account.Attempt, error) {
	panic("unused")
}

func (unusedPorts) Fail(context.Context, ids.AttemptID, account.AttemptState, string) (bool, error) {
	panic("unused")
}

func (unusedPorts) Accept(
	context.Context,
	workersannouncementresponder.CertificateAcceptance,
) (*account.Certificate, error) {
	panic("unused")
}

func (unusedPorts) Activate(context.Context, workersannouncementresponder.Activation) error {
	panic("unused")
}

func (unusedPorts) Epoch(context.Context, ids.AccountID, int64) (*account.Epoch, bool, error) {
	panic("unused")
}

func (unusedPorts) QuarantinePendingMaterial(context.Context) error { panic("unused") }

func (unusedPorts) Announce(
	context.Context,
	*transactiondomain.Transaction,
) (*transactiondomain.Transaction, error) {
	panic("unused")
}

func (unusedPorts) Get(context.Context, ids.IntentID) (*transactiondomain.Transaction, bool, error) {
	panic("unused")
}

func (unusedPorts) AdoptSigning(
	context.Context,
	workersannouncementresponder.SigningAdoption,
) (*account.Attempt, error) {
	panic("unused")
}

func (unusedPorts) BeginSigning(context.Context, ids.AttemptID) error { panic("unused") }

func (unusedPorts) CompleteParticipation(context.Context, ids.IntentID, ids.AttemptID) error {
	panic("unused")
}

func (unusedPorts) CompleteSigning(context.Context, workersannouncementresponder.SigningCompletion) error {
	panic("unused")
}

func (unusedPorts) FailSigning(
	context.Context, ids.AttemptID, account.AttemptState, string,
) (bool, error) {
	panic("unused")
}

func (unusedPorts) Record(context.Context, audit.Subject, audit.EventType, string, time.Time) error {
	panic("unused")
}

// While the self-test of a transfer try runs on one control strand, the
// other strand stays free for signing: the real worker runs one such
// self-test at a time and leaves every other self-test request at once, so
// a signing control sent behind a run and a burst of further self-test
// requests is taken by the other strand while the run still holds its own.
//
// The run is a fake that holds its strand until the test releases it, which
// it does only after the signing control was taken, at the test's end.
// Were a second self-test to take the other strand, the signing control
// would wait behind runs that are still held once the bubble settled.
func TestASelfTestLeavesAControlStrandForSigning(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		running, release := make(chan struct{}, 8), make(chan struct{})
		t.Cleanup(func() { close(release) })

		worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
			Ceremonies:       unusedPorts{},
			Transactions:     unusedPorts{},
			Evidence:         unusedPorts{},
			Execution:        heldTrySelfTests{running: running, release: release},
			TrySelfTests:     &adoptingSelfTests{},
			Relay:            workersannouncementresponder.NewRelay(nil, nil, time.Now),
			Now:              time.Now,
			RestoreAnnounced: true,
		})

		signing := make(chan time.Time, 1)
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.useControlReactions(signingSeam{worker: worker, signing: signing})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, trySelfTestRequest(t))
		waitFor(t, running, "the first self-test never ran")

		for range announcementresponder.NormativeControlConcurrency * 4 {
			stream.push(t, trySelfTestRequest(t))
		}

		sent := time.Now()
		stream.push(t, controlFrame(pairing.ControlSigningAttempt, ids.AttemptID(uuid.New())))

		taken := takeSettled(t, signing, "the signing control waited behind the self-test of a try")
		t.Logf("the signing control was taken %v after it was sent", taken.Sub(sent))

		require.Empty(t, running, "a second self-test of a try ran beside the first")
	})
}

// trySelfTestRequest is the hub's request of a self-test of a try at key
// epoch one under a fresh attempt.
func trySelfTestRequest(t *testing.T) pairing.HubFrame {
	t.Helper()

	attemptID := ids.AttemptID(uuid.New())
	challenge := artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: uuid.New(),
		AccountManifestHash: "sha256:" + strings.Repeat("ab", 32), KeyEpoch: 1, AttemptID: attemptID.UUID(),
		PublicKey: bytes.Repeat([]byte{2}, 33), Nonce: bytes.Repeat([]byte{7}, 32),
	}

	frame := controlFrame(pairing.ControlActivationRequest, attemptID)
	frame.Control.Canonical = challenge.Canonical()
	frame.Control.QuorumSignerIDs = []ids.SignerID{ids.SignerID(uuid.New()), ids.SignerID(uuid.New())}
	frame.Control.DeadlineUnixMs = time.Now().Add(time.Hour).UnixMilli()

	return frame
}

func waitFor(t *testing.T, signal <-chan struct{}, message string) {
	t.Helper()

	takeSettled(t, signal, message)
}

// signingSeam hands every control to the real worker but a signing
// attempt, whose arrival it reports and answers with nothing.
type signingSeam struct {
	worker  *workersannouncementresponder.Worker
	signing chan<- time.Time
}

func (s signingSeam) Announce(
	ctx context.Context, control pairing.Control, deadline pairing.Deadline,
) (*pairing.SignerFrame, error) {
	if control.Class == pairing.ControlSigningAttempt {
		s.signing <- time.Now()

		return nil, nil //nolint:nilnil // the signing control's arrival is all the test reads.
	}

	return s.worker.Announce(ctx, control, deadline)
}

// adoptingSelfTests adopts every self-test request of a try as a new
// pending self-test, and lets each begin.
type adoptingSelfTests struct{}

func (*adoptingSelfTests) Admit(
	_ context.Context, req workersannouncementresponder.TrySelfTestRequest,
) (workersannouncementresponder.TrySelfTestAdmission, error) {
	challenge, err := artifacts.DecodeActivationChallenge(req.Challenge)
	if err != nil {
		return workersannouncementresponder.TrySelfTestAdmission{}, err
	}

	expires := time.UnixMilli(req.DeadlineUnixMs).UTC()

	attempt := &account.Attempt{
		AttemptID: req.AttemptID, AccountID: ids.AccountID(challenge.AccountID), KeyEpoch: 1,
		Kind: account.AttemptKindActivation, State: account.AttemptStatePending,
		RequestBytes: req.Challenge, RequestHash: challenge.Hash(), ExpiresAt: expires,
	}

	return workersannouncementresponder.TrySelfTestAdmission{
		Attempt: attempt, ParentExpiresAt: expires, Quorum: req.Quorum, Refusal: nil, Silent: "",
	}, nil
}

//nolint:revive // the port's own shape: the attempt, its cap, whether it is stored, and the failure.
func (*adoptingSelfTests) Attempt(context.Context, ids.AttemptID) (*account.Attempt, time.Time, bool, error) {
	return nil, time.Time{}, false, nil
}

func (*adoptingSelfTests) Begin(context.Context, ids.AttemptID) error { return nil }

func (*adoptingSelfTests) Succeed(
	context.Context, ids.AttemptID, artifact.Response,
) (*account.Attempt, error) {
	return nil, errors.New("a held self-test never succeeds")
}

func (*adoptingSelfTests) Fail(context.Context, ids.AttemptID, account.AttemptState, string) (bool, error) {
	return true, nil
}

// heldTrySelfTests is an execution whose self-test of a try reports that
// it runs and holds its strand until release is closed.
type heldTrySelfTests struct {
	workersannouncementresponder.UnimplementedExecution

	running chan<- struct{}
	release <-chan struct{}
}

func (h heldTrySelfTests) RunTrySelfTest(
	ctx context.Context, _ workersannouncementresponder.ActivationRequest,
) (workersannouncementresponder.ActivationResult, func(), error) {
	h.running <- struct{}{}

	select {
	case <-h.release:
	case <-ctx.Done():
	}

	return workersannouncementresponder.ActivationResult{}, nil, errors.New("the held self-test was released")
}
