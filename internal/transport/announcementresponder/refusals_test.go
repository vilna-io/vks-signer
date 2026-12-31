//nolint:testpackage // exercises the unexported refusalMemory (remember, remembered, memoryKey, refusalsCapacity).
package announcementresponder

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The ceiling is the design, not a corner of it. A session refusal memory
// that evicted would answer a redelivered control with a refusal the session
// no longer holds, and one that stayed silent about being full would make the
// fail-open invisible. The relay plane's replay set holds the same two
// properties; this is its shape at session scope.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestRefusalMemoryFailsOpenAtCapacity(t *testing.T) {
	previous := log.Logger

	out := &bytes.Buffer{}
	log.Logger = zerolog.New(out)
	t.Cleanup(func() { log.Logger = previous })

	memory := refusalMemory{}
	refusal := invalidIntentAnswer(t)

	// Distinct canonical bytes under one class: every control is a distinct
	// entry, because the identity digest the memory key carries covers the
	// bytes.
	control := func(canonical string) pairing.Control {
		return pairing.Control{
			Class:     pairing.ControlAccountClosed,
			Canonical: []byte(canonical),
		}
	}

	for index := range refusalsCapacity {
		memory.remember(control(fmt.Sprintf("control-%d", index)), refusal)
	}

	require.Len(t, memory.answers, refusalsCapacity, "the memory did not fill to its ceiling")

	_, known := memory.remembered(control("control-0"))
	require.True(t, known, "a refusal the ceiling admitted was forgotten anyway")

	// One past the ceiling, and then one more: neither is stored, nothing was
	// evicted to make room, and the memory says so exactly once.
	memory.remember(control("one-too-many"), refusal)
	memory.remember(control("another-too-many"), refusal)

	require.Len(t, memory.answers, refusalsCapacity, "the ceiling did not hold")

	_, known = memory.remembered(control("one-too-many"))
	require.False(t, known, "the refusal past the ceiling was remembered")

	require.Equal(t, 1, strings.Count(out.String(), "terminal refusals are no longer remembered"),
		"the ceiling said so more than once")
}

// Only an answer the worker marked as the bytes' own is remembered, and the
// session never infers the mark: an unmarked check_failed about an intent --
// conflicting bytes under a stored intent id, a closed window, a refused
// intent, an unsupported network -- is not remembered, and neither is any
// stream error or any other unmarked answer.
func TestOnlyAnAnswerMarkedAsTheBytesOwnIsRemembered(t *testing.T) {
	t.Parallel()

	for _, code := range pairing.ErrorCodes() {
		frame := pairing.SignerFrame{
			Kind:  pairing.SignerFrameError,
			Error: &pairing.ProtocolError{Code: code, Message: "the words do not matter here, the class does"},
		}

		require.False(t, isRememberedRefusal(frame), "stream code %s was remembered", code)
	}

	for _, kind := range pairing.AnswerSubjectKindValues() {
		subject := pairing.AnswerSubject{Kind: kind}

		for _, reason := range pairing.RefusalReasonValues() {
			require.False(t, isRememberedRefusal(answerFrameFor(subject, pairing.Refused(reason))),
				"unmarked refused %s about a %s was remembered", reason, kind)
		}

		for _, reason := range pairing.NotYetReasonValues() {
			require.False(t, isRememberedRefusal(answerFrameFor(subject, pairing.NotYet(reason))),
				"unmarked not yet %s about a %s was remembered", reason, kind)
		}
	}

	require.True(t, isRememberedRefusal(invalidIntentAnswer(t)), "the marked answer was not remembered")
}

// answerFrameFor is an answer frame about subject, as the worker builds it.
func answerFrameFor(subject pairing.AnswerSubject, verdict pairing.Verdict) pairing.SignerFrame {
	return pairing.SignerFrame{
		Kind:   pairing.SignerFrameAnswer,
		Answer: &pairing.Answer{Subject: subject, Verdict: verdict, Stored: nil},
	}
}

// invalidIntentAnswer is the kind of answer the memory keeps: check_failed
// about an intent that fails its own validation, marked by the worker as the
// bytes' own.
func invalidIntentAnswer(t *testing.T) pairing.SignerFrame {
	t.Helper()

	subject, err := pairing.IntentSubject(ids.AccountID(uuid.New()), ids.IntentID(uuid.New()))
	require.NoError(t, err)

	frame := answerFrameFor(subject, pairing.Refused(pairing.RefusalReasonCheckFailed))
	frame.Answer.FromBytesAlone = true

	return frame
}

// The memory key is the lane key PLUS the identity digest. The lane key for an
// attempt-bearing announcement is the attempt id alone, and an attempt id says
// nothing about the bytes announced under it: the same attempt re-announced
// with different bytes must MISS, so the reaction runs again and is where the
// identifier-reuse contradiction gets recorded.
func TestTheSameAttemptWithDifferentBytesIsNotAnsweredFromMemory(t *testing.T) {
	t.Parallel()

	attempt := ids.AttemptID(uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"))

	first := pairing.Control{
		Class: pairing.ControlSigningAttempt, AttemptID: attempt, Canonical: []byte("the first bytes"),
	}
	second := pairing.Control{
		Class: pairing.ControlSigningAttempt, AttemptID: attempt, Canonical: []byte("the second bytes"),
	}

	require.Equal(t, first.Key(), second.Key(),
		"the premise held no more: one lane key for both, so the digest is doing no work")

	memory := refusalMemory{}
	refusal := invalidIntentAnswer(t)
	memory.remember(first, refusal)

	_, known := memory.remembered(first)
	require.True(t, known, "the exact announcement that was answered was forgotten")

	_, known = memory.remembered(second)
	require.False(t, known,
		"different bytes under one attempt id were answered from the first bytes' memory")

	// The identity digest is what separates them, so the same bytes again --
	// under any restamping of the timing the digest excludes -- still hit.
	restamped := first
	restamped.StartsAtUnixMs = first.StartsAtUnixMs + 1
	restamped.DeadlineUnixMs = first.DeadlineUnixMs + 1

	_, known = memory.remembered(restamped)
	require.True(t, known, "a restamped redelivery of the same bytes missed the memory")
}

// The attempt-less half of the memory key. An announcement without an attempt
// has a lane key built OUT of the identity digest (Control.Key's
// "artifact:<hex>" shape), so the memory key IS the lane key: appending the
// digest again would carry the same bytes twice in one stored key. What must
// not change with the shorter key is the discrimination -- different bytes
// miss, because they hash to a different lane key, and the same bytes under
// any restamping the digest excludes hit.
func TestAnAttemptLessControlIsKeyedOnItsOwnDigestAlone(t *testing.T) {
	t.Parallel()

	first := pairing.Control{
		Class:     pairing.ControlVaultInvitation,
		Canonical: []byte("the invitation's manifest bytes"),
	}
	second := pairing.Control{
		Class:     pairing.ControlVaultInvitation,
		Canonical: []byte("a re-announced invitation with different bytes"),
	}

	require.NotEqual(t, first.Key(), second.Key(),
		"the premise held no more: the lane key itself separated the bytes")

	// The key shapes, both branches of memoryKey beside each other: the
	// attempt-less control's memory key is its lane key exactly -- no second
	// copy of the digest -- and the attempt-bearing one's is the lane key with
	// the digest appended, because there the lane key (the attempt id) says
	// nothing about the bytes.
	firstDigest := first.IdentityDigest()
	require.Equal(t, first.Key(), memoryKey(first),
		"an attempt-less control's memory key is not its own lane key")
	require.NotEqual(t,
		pairing.ControlKey(string(first.Key())+":"+hex.EncodeToString(firstDigest[:])),
		memoryKey(first),
		"the identity digest was carried twice in the attempt-less key")

	attempt := ids.AttemptID(uuid.MustParse("cccccccc-cccc-4ccc-8ccc-cccccccccccc"))
	bearing := pairing.Control{
		Class: pairing.ControlSigningAttempt, AttemptID: attempt, Canonical: []byte("the attempt's bytes"),
	}
	bearingDigest := bearing.IdentityDigest()
	require.Equal(t,
		pairing.ControlKey(string(bearing.Key())+":"+hex.EncodeToString(bearingDigest[:])),
		memoryKey(bearing),
		"an attempt-bearing control's memory key lost the digest beside the attempt id")

	memory := refusalMemory{}
	refusal := invalidIntentAnswer(t)
	memory.remember(first, refusal)

	_, known := memory.remembered(first)
	require.True(t, known, "the exact attempt-less announcement that was answered was forgotten")

	_, known = memory.remembered(second)
	require.False(t, known,
		"different bytes under the attempt-less class were answered from the first bytes' memory")

	restamped := first
	restamped.StartsAtUnixMs = first.StartsAtUnixMs + 1
	restamped.DeadlineUnixMs = first.DeadlineUnixMs + 1

	_, known = memory.remembered(restamped)
	require.True(t, known, "a restamped redelivery of the same attempt-less bytes missed the memory")
}
