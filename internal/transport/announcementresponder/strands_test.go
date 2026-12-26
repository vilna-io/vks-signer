package announcementresponder_test

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/report"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// errorAnswers returns every error frame of the given code the stream has
// recorded so far.
func errorAnswers(stream *fakeStream, code pairing.ErrorCode) []pairing.SignerFrame {
	var found []pairing.SignerFrame

	for _, frame := range stream.written() {
		if frame.Kind == pairing.SignerFrameError && frame.Error != nil && frame.Error.Code == code {
			found = append(found, frame)
		}
	}

	return found
}

// awaitErrorAnswers waits until stream has recorded count error frames with
// the given code. Like awaitFrame, it asserts on frames that eventually
// appear on the writer's record rather than on positions, which would be an
// assertion about scheduling.
func awaitErrorAnswers(
	t *testing.T,
	stream *fakeStream,
	count int,
	code pairing.ErrorCode,
	message string,
) {
	t.Helper()

	require.Eventually(t, func() bool {
		return len(errorAnswers(stream, code)) >= count
	}, patience, tick/2, message)
}

// reoffer pushes control until the named count of answers is on the wire, and
// returns every answer of that code recorded by then.
//
// The answer to a delivery being on the wire is NOT the lane's done: the
// strand writes the answer and only then releases the key, so an offer the
// loop made one tick earlier can be admitted right after it -- and an offer
// that lands once the key is free is NOT coalesced, it is the Hub's ordinary
// re-announcement of a still-due control, and it is answered too. Each
// admitted delivery answers exactly once, so what the loop guarantees is a
// LOWER bound: at least count answers, never exactly count. That is why the
// tests below pin the exact per-control semantics on the deterministic side
// of the seam -- the memory unit tests, which run no lane and no writer -- and
// assert here only the counts the lane's own behaviour fixes. No sleeping,
// and no assumption about scheduling.
func reoffer(
	t *testing.T,
	stream *fakeStream,
	control pairing.HubFrame,
	count int,
	code pairing.ErrorCode,
	message string,
) []pairing.SignerFrame {
	t.Helper()

	require.Eventually(t, func() bool {
		stream.push(t, control)

		return len(errorAnswers(stream, code)) >= count
	}, patience, tick/2, message)

	return errorAnswers(stream, code)
}

// A terminal refusal is replayed from session memory without rerunning the
// reaction for identical control bytes, even under repeated hostile redelivery.
func TestARedeliveredControlIsAnsweredFromMemory(t *testing.T) {
	t.Parallel()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, nil)
	self.pairings.appear()
	self.expectMaybeSessions(t)

	self.controls.reply = &pairing.SignerFrame{
		Kind: pairing.SignerFrameError,
		Error: &pairing.ProtocolError{
			Code: pairing.ErrorIntentInvalid, Message: "the announced intent did not decode",
		},
	}

	self.start(t)

	stream := dialer.stream(t, 0)
	self.handshake(t, stream)
	self.awaitStatus(t, announcementresponder.StatusConnected)

	control := controlFrame(pairing.ControlSigningAttempt, ids.AttemptID(uuid.New()))

	stream.push(t, control)
	awaitErrorAnswers(t, stream, 1, pairing.ErrorIntentInvalid, "the first refusal never reached the Hub")

	reoffer(t, stream, control, 2, pairing.ErrorIntentInvalid, "the first redelivery was never answered")
	answers := reoffer(t, stream, control, 3, pairing.ErrorIntentInvalid,
		"the second redelivery was never answered")

	// The wire count is a lower bound: the loop keeps offering until three
	// answers are out, and offers the lane admitted just before that are
	// answered after it, each from memory. What is EXACT is the reaction side,
	// and that is the property under test -- whatever the Hub pushed at this
	// session, the reaction ran once.
	require.GreaterOrEqual(t, len(answers), 3)
	require.Len(t, self.controls.announced(), 1,
		"a redelivered control re-ran its reaction instead of being answered from memory")

	// Replay identity, the whole protocol error and not merely its code, over
	// EVERY answer on the wire: the replayed answer must be the refusal this
	// session already gave -- same words, same correlation -- or a replay that
	// lost either would pass a code-only comparison.
	for _, replayed := range answers {
		require.Equal(t, answers[0].Error, replayed.Error,
			"a redelivery was not answered with the refusal this session had already given")
	}
}

// CONTROL_OVERLOAD asks the Hub to RETRY, so it is not a terminal refusal: a
// later redelivery must reach the reaction again and may get a different
// answer, because the previous attempt has finished by then.
func TestControlOverloadIsNotRemembered(t *testing.T) {
	t.Parallel()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, nil)
	self.pairings.appear()
	self.expectMaybeSessions(t)

	self.controls.reply = &pairing.SignerFrame{
		Kind: pairing.SignerFrameError,
		Error: &pairing.ProtocolError{
			Code: pairing.ErrorControlOverload, Message: "the control lane is full",
		},
	}

	self.start(t)

	stream := dialer.stream(t, 0)
	self.handshake(t, stream)
	self.awaitStatus(t, announcementresponder.StatusConnected)

	control := controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New()))

	stream.push(t, control)
	awaitErrorAnswers(t, stream, 1, pairing.ErrorControlOverload, "the first overload never reached the Hub")

	reoffer(t, stream, control, 2, pairing.ErrorControlOverload, "the redelivered overload was never answered")

	// The exact side of the not-remembered property: the retry reached the
	// REACTION again. How many of the offered redeliveries the lane admitted
	// beyond that first retry is the lane's own scheduling, and every admitted
	// one re-runs the reaction -- CONTROL_OVERLOAD asks the Hub to retry, so a
	// reaction per admitted redelivery is the answer doing its job, not a
	// second working of one announcement.
	require.GreaterOrEqual(t, len(self.controls.announced()), 2,
		"an overload refusal was remembered: the Hub's retry never reached the reaction again")
}

// A refusal of local, MUTABLE state is retryable, and the memory must not
// keep it. A decision announced while this participant's local activation is
// still queued can be refused STALE_ATTEMPT ("not activated") -- a fact about
// this signer's state, not about the announced bytes. A memory that
// remembered that answer would replay it on every later redelivery: the
// transaction would never reach this signer's manager, no approval would be
// possible, and it would die at its window after the state had long moved.
// So: the state changes, the Hub redelivers the same control, and the
// reaction must run AGAIN and its new answer go out.
func TestAStateDependentRefusalReachesTheReactionAgainOnceTheStateMoved(t *testing.T) {
	t.Parallel()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, nil)
	self.pairings.appear()
	self.expectMaybeSessions(t)

	self.controls.reply = &pairing.SignerFrame{
		Kind: pairing.SignerFrameError,
		Error: &pairing.ProtocolError{
			Code: pairing.ErrorStaleAttempt, Message: "the account is not activated yet",
		},
	}

	self.start(t)

	stream := dialer.stream(t, 0)
	self.handshake(t, stream)
	self.awaitStatus(t, announcementresponder.StatusConnected)

	control := controlFrame(pairing.ControlTransactionDecision, ids.AttemptID(uuid.New()))

	stream.push(t, control)
	awaitErrorAnswers(t, stream, 1, pairing.ErrorStaleAttempt, "the stale refusal never reached the Hub")

	// The state the refusal described has moved; the Hub reconciles and
	// redelivers the same control, and the reaction now succeeds.
	self.controls.reply = &pairing.SignerFrame{
		Kind: pairing.SignerFrameResponse,
		Response: &pairing.ControlResponse{
			Class: pairing.ResponseTransactionApproval,
			Artifact: pairing.SignedArtifact{
				Canonical: []byte("the approval"), IdentitySignature: []byte("the signature"),
			},
		},
	}

	var committed *pairing.SignerFrame

	require.Eventually(t, func() bool {
		stream.push(t, control)

		for _, frame := range stream.written() {
			if frame.Kind == pairing.SignerFrameResponse {
				committed = new(pairing.SignerFrame)
				*committed = frame

				return true
			}
		}

		return false
	}, patience, tick/2, "the redelivered control was never answered after the state moved")

	require.NotNil(t, committed)
	require.Equal(t, pairing.ResponseTransactionApproval, committed.Response.Class,
		"the redelivery was not answered with what the changed state deserves")

	// Every committed answer on the wire is the recovered approval: the state
	// had moved before any of these offers was admitted, so each reaction the
	// lane ran read the new state and answered with what it deserves.
	for _, frame := range stream.written() {
		if frame.Kind == pairing.SignerFrameResponse {
			require.Equal(t, pairing.ResponseTransactionApproval, frame.Response.Class,
				"an answer given after the state moved still carried the stale refusal")
		}
	}

	// The exact side of the not-remembered property: the moved state reached
	// the REACTION again. Extra admitted offers re-run it the same way and
	// answer with the same approval, so the count is a lower bound -- the
	// lane admits whatever lands after the key releases, which is the Hub's
	// own reconciliation behaviour, not a second working of one announcement.
	require.GreaterOrEqual(t, len(self.controls.announced()), 2,
		"the state-dependent refusal was remembered: the Hub's retry never reached the reaction again")
}

// followedAcceptance is a reaction's answer of a stored acceptance followed
// by a refusal of the attempt, the follower carrying follow of its own.
func followedAcceptance(attemptID ids.AttemptID, follow *pairing.SignerFrame) *pairing.SignerFrame {
	return &pairing.SignerFrame{
		Kind: pairing.SignerFrameResponse,
		Response: &pairing.ControlResponse{
			Class: pairing.ResponseCertificateAcceptance,
			Artifact: pairing.SignedArtifact{
				Canonical: []byte("the stored acceptance"), IdentitySignature: []byte("the signature"),
			},
		},
		Follow: &pairing.SignerFrame{
			Kind: pairing.SignerFrameError,
			Error: &pairing.ProtocolError{
				Code: pairing.ErrorStaleAttempt, Message: "the key epoch is refused", AttemptID: attemptID,
			},
			Follow: follow,
		},
	}
}

// A reaction answering a frame with a follower makes the session send the
// frame and then the follower, stamped like any refusal the session sends;
// a follower with a follower of its own is the node's defect: the first two
// frames are sent, the third is not, and the defect is reported once.
// Serial: the reporter is process-wide.
//
//nolint:paralleltest // registers the process-wide reporter
func TestAFollowingFrameIsSentAfterTheFirst(t *testing.T) {
	var (
		mu       sync.Mutex
		reported []error
	)

	report.Register(func(_ context.Context, err error, _ string) {
		mu.Lock()
		defer mu.Unlock()

		reported = append(reported, err)
	})
	t.Cleanup(func() { report.Register(nil) })

	for name, nested := range map[string]*pairing.SignerFrame{
		"a follower": nil,
		"a follower with its own": {
			Kind:  pairing.SignerFrameError,
			Error: &pairing.ProtocolError{Code: pairing.ErrorControlOverload, Message: "never sent"},
		},
	} {
		mu.Lock()
		reported = nil
		mu.Unlock()

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		attemptID := ids.AttemptID(uuid.New())
		self.controls.reply = followedAcceptance(attemptID, nested)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		control := controlFrame(pairing.ControlAccountManifest, attemptID)
		stream.push(t, control)
		require.Eventually(t, func() bool { return len(errorAnswers(stream, pairing.ErrorStaleAttempt)) == 1 },
			patience, tick/2, "%s: the follower never reached the Hub", name)

		// A marker the lane sends only after the first reaction settled: the
		// same control again, answered by a run that starts once the first
		// one released its key, so every frame the first settling sent,
		// a wrongly sent third one included, is on the wire before it.
		self.controls.reply = &pairing.SignerFrame{
			Kind: pairing.SignerFrameResponse,
			Response: &pairing.ControlResponse{
				Class: pairing.ResponseTransactionApproval,
				Artifact: pairing.SignedArtifact{
					Canonical: []byte("the marker"), IdentitySignature: []byte("the signature"),
				},
			},
		}

		var answers []pairing.SignerFrame

		require.Eventually(t, func() bool {
			stream.push(t, control)

			answers = answers[:0]

			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameResponse &&
					frame.Response.Class == pairing.ResponseTransactionApproval {
					return true
				}

				if frame.Kind == pairing.SignerFrameResponse || frame.Kind == pairing.SignerFrameError {
					answers = append(answers, frame)
				}
			}

			return false
		}, patience, tick/2, "%s: the marker never reached the Hub", name)

		require.Len(t, answers, 2, name)
		require.Equal(t, pairing.SignerFrameResponse, answers[0].Kind, "%s: the follower went first", name)
		require.Nil(t, answers[0].Follow, "%s: the first frame was sent with its follower", name)
		require.Equal(t, pairing.SignerFrameError, answers[1].Kind, name)
		require.Nil(t, answers[1].Follow, "%s: the follower was sent with a follower", name)
		require.Equal(t, self.identity.meta.SignerID, answers[1].Error.SignerID, "%s: the follower is unstamped", name)
		require.Equal(t, uint64(self.pairings.generation), answers[1].Error.SessionGeneration, name)
		require.Equal(t, attemptID, answers[1].Error.AttemptID, name)

		mu.Lock()
		defects := len(reported)
		mu.Unlock()

		if nested == nil {
			require.Zero(t, defects, "%s: an ordinary follower was reported", name)
		} else {
			require.Equal(t, 1, defects, "%s: the nested follower was not reported once", name)
		}

		require.NoError(t, self.stop(t))
	}
}
