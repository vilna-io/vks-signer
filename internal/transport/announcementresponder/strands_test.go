package announcementresponder_test

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/report"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// frameMatch selects the frames a test counts.
type frameMatch func(pairing.SignerFrame) bool

// withCode matches a stream error of the given code.
func withCode(code pairing.ErrorCode) frameMatch {
	return func(frame pairing.SignerFrame) bool {
		return frame.Kind == pairing.SignerFrameError && frame.Error != nil && frame.Error.Code == code
	}
}

// refusedWith matches an answer refusing its subject for the given reason.
func refusedWith(reason pairing.RefusalReason) frameMatch {
	return func(frame pairing.SignerFrame) bool {
		return frame.Kind == pairing.SignerFrameAnswer && frame.Answer != nil &&
			frame.Answer.Verdict == pairing.Refused(reason)
	}
}

// intentRefusal is a worker's answer refusing an intent for the given reason,
// marked as the bytes' own when fromBytesAlone.
func intentRefusal(reason pairing.RefusalReason, fromBytesAlone bool) *pairing.SignerFrame {
	subject, err := pairing.IntentSubject(ids.AccountID(uuid.New()), ids.IntentID(uuid.New()))
	if err != nil {
		panic(err)
	}

	return &pairing.SignerFrame{
		Kind: pairing.SignerFrameAnswer,
		Answer: &pairing.Answer{
			Subject: subject, Verdict: pairing.Refused(reason), Stored: nil, FromBytesAlone: fromBytesAlone,
		},
	}
}

// framesMatching returns every frame the stream has recorded so far that
// match selects.
func framesMatching(stream *fakeStream, match frameMatch) []pairing.SignerFrame {
	var found []pairing.SignerFrame

	for _, frame := range stream.written() {
		if match(frame) {
			found = append(found, frame)
		}
	}

	return found
}

// awaitMatching waits until stream has recorded count frames match selects.
// Like awaitFrame, it asserts on frames that eventually appear on the
// writer's record rather than on positions, which would be an assertion about
// scheduling.
func awaitMatching(
	t *testing.T,
	stream *fakeStream,
	count int,
	match frameMatch,
	message string,
) {
	t.Helper()

	requireSettled(t, func() bool {
		return len(framesMatching(stream, match)) >= count
	}, message)
}

// reoffer offers control again once the bubble has settled, and returns every
// frame match selects once it settled again.
//
// The answer to a delivery being on the wire is NOT the lane's done: the
// strand writes the answer and only then releases the key, so an offer made
// before the strand let go would be coalesced into the delivery still held.
// Once the bubble settled the key is free, and an offer then is the Hub's
// ordinary re-announcement of a still-due control, answered exactly once: so
// the count after it is exact.
func reoffer(
	t *testing.T,
	stream *fakeStream,
	control pairing.HubFrame,
	count int,
	match frameMatch,
	message string,
) []pairing.SignerFrame {
	t.Helper()

	synctest.Wait()
	stream.push(t, control)
	synctest.Wait()

	answers := framesMatching(stream, match)
	require.Len(t, answers, count, message)

	return answers
}

// A terminal refusal is replayed from session memory without rerunning the
// reaction for identical control bytes, even under repeated hostile redelivery.
func TestARedeliveredControlIsAnsweredFromMemory(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.controls.reply = intentRefusal(pairing.RefusalReasonCheckFailed, true)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		control := controlFrame(pairing.ControlSigningAttempt, ids.AttemptID(uuid.New()))

		stream.push(t, control)
		invalid := refusedWith(pairing.RefusalReasonCheckFailed)
		awaitMatching(t, stream, 1, invalid, "the first refusal never reached the Hub")

		reoffer(t, stream, control, 2, invalid, "the first redelivery was never answered")
		answers := reoffer(t, stream, control, 3, invalid, "the second redelivery was never answered")

		// Three deliveries, three answers, and the property under test is the
		// reaction side: whatever the Hub pushed at this session, the reaction
		// ran once.
		require.Len(t, answers, 3)
		require.Len(t, self.controls.announced(), 1,
			"a redelivered control re-ran its reaction instead of being answered from memory")

		// Replay identity, the whole answer and not merely its verdict, over
		// EVERY answer on the wire: the replayed answer must be the refusal this
		// session already gave -- same subject, same verdict -- or a replay that
		// lost either would pass a verdict-only comparison.
		for _, replayed := range answers {
			require.Equal(t, answers[0].Answer, replayed.Answer,
				"a redelivery was not answered with the refusal this session had already given")
		}
	})
}

// CONTROL_OVERLOAD asks the Hub to RETRY, so it is not a terminal refusal: a
// later redelivery must reach the reaction again and may get a different
// answer, because the previous attempt has finished by then.
func TestControlOverloadIsNotRemembered(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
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
		awaitMatching(t, stream, 1, withCode(pairing.ErrorControlOverload), "the first overload never reached the Hub")

		reoffer(t, stream, control, 2, withCode(pairing.ErrorControlOverload),
			"the redelivered overload was never answered")

		// The not-remembered property: the one retry reached the REACTION
		// again. CONTROL_OVERLOAD asks the Hub to retry, so a reaction per
		// redelivery is the answer doing its job, not a second working of one
		// announcement.
		require.Len(t, self.controls.announced(), 2,
			"an overload refusal was remembered: the Hub's retry never reached the reaction again")
	})
}

// A refusal of local, MUTABLE state is retryable, and the memory must not
// keep it. A decision announced while this participant's local activation is
// still queued is refused not_participant ("not activated") -- a fact about
// this signer's state, not about the announced bytes. A memory that
// remembered that answer would replay it on every later redelivery: the
// transaction would never reach this signer's manager, no approval would be
// possible, and it would die at its window after the state had long moved.
// So: the state changes, the Hub redelivers the same control, and the
// reaction must run AGAIN and its new answer go out.
func TestAStateDependentRefusalReachesTheReactionAgainOnceTheStateMoved(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.controls.reply = intentRefusal(pairing.RefusalReasonNotParticipant, false)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		control := controlFrame(pairing.ControlTransactionDecision, ids.AttemptID(uuid.New()))

		stream.push(t, control)
		awaitMatching(t, stream, 1, refusedWith(pairing.RefusalReasonNotParticipant),
			"the state-dependent refusal never reached the Hub")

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

		synctest.Wait()
		stream.push(t, control)

		requireSettled(t, func() bool {
			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameResponse {
					committed = new(pairing.SignerFrame)
					*committed = frame

					return true
				}
			}

			return false
		}, "the redelivered control was never answered after the state moved")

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

		// The not-remembered property: the one redelivery, offered after the
		// key was released, reached the REACTION again under the moved state.
		require.Len(t, self.controls.announced(), 2,
			"the state-dependent refusal was remembered: the Hub's retry never reached the reaction again")
	})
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
				Code: pairing.ErrorControlOverload, Message: "retry the attempt", AttemptID: attemptID,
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
	synctest.Test(t, func(t *testing.T) {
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
			synctest.Wait()
			require.Len(t, framesMatching(stream, withCode(pairing.ErrorControlOverload)), 1,
				"%s: the follower never reached the Hub", name)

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

			synctest.Wait()
			stream.push(t, control)

			requireSettled(t, func() bool {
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
			}, "%s: the marker never reached the Hub", name)

			require.Len(t, answers, 2, name)
			require.Equal(t, pairing.SignerFrameResponse, answers[0].Kind, "%s: the follower went first", name)
			require.Nil(t, answers[0].Follow, "%s: the first frame was sent with its follower", name)
			require.Equal(t, pairing.SignerFrameError, answers[1].Kind, name)
			require.Nil(t, answers[1].Follow, "%s: the follower was sent with a follower", name)
			require.NotNil(t, answers[1].Error.SessionGeneration, "%s: the follower is unstamped", name)
			require.Equal(t, uint64(self.pairings.generation), *answers[1].Error.SessionGeneration, name)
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
	})
}
