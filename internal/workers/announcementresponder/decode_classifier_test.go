//nolint:testpackage // exercises the unexported intentDecodeClass decode classifier and the handlers it gates.
package announcementresponder

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/faketransaction"
)

// hubChosenSubstring marks hostile input that decode errors may quote.
// Neither relay responses nor logs may reflect those peer-controlled bytes.
const hubChosenSubstring = "HOSTILE-INTENT-CHOSEN-BY-THE-HUB"

// refusedFrameBound is the ceiling on the serialised refusal this signer
// answers with and its session may RETAIN: the subject is fixed-width
// identifiers, the verdict one enum value. A Hub-chosen string travelling
// inside it would blow past it -- a check_failed answer about an intent is
// the one answer the session's refusal memory files away for its whole life,
// 512 entries of it -- so the bound is what stops a hostile announcement from
// renting this signer's memory with its own megabytes.
const refusedFrameBound = 1024

// An announced intent the gate refuses is never answered with anything the
// peer wrote. Unparseable bytes name no subject and are dropped; a decoded but
// invalid intent is refused check_failed about the subject it names.
//
// Nil ports ensure both entrypoints reject before reaching application services.
func TestAnIntentTheGateRefusesIsDroppedOrRefusedAboutItsSubject(t *testing.T) {
	t.Parallel()

	// The factory's valid Sepolia transfer is the base the hostile shapes are
	// cut from: a real intent's bytes, so only the Hub-chosen mutation is
	// doing any work in each case below.
	base := *faketransaction.Intent()

	longChosen := base
	longChosen.ChainGID = strings.Repeat(hubChosenSubstring, 24)

	brokenField := base
	brokenField.Payload = []byte(hubChosenSubstring)
	brokenField.ExpiresAtUnixMs = brokenField.CreatedAtUnixMs // the window inverts

	// The manifest hash is the one intent field a refusal's correlation would
	// echo back verbatim, and the parser puts no ceiling on its length -- the
	// frame limit is all that bounds it. Both hostile shapes parse, fail
	// Validate on the hash alone, and must leave the axis out of the answer
	// rather than copy the rejected field into it.
	longHash := base
	longHash.AccountManifestHash = "sha256:" + strings.Repeat("a", 64*1024)

	foreignAlphabetHash := base
	foreignAlphabetHash.AccountManifestHash = "sha256:" + strings.Repeat(hubChosenSubstring, 8)

	hostile := []struct {
		name      string
		canonical []byte
		// intent is what the gate read out of the bytes before rejecting
		// them: nil for the shape that never parsed.
		intent *artifacts.TransactionIntent
	}{
		{
			name:      "bytes that do not decode at all",
			canonical: []byte("not canonical: " + hubChosenSubstring),
			intent:    nil,
		},
		{
			name:      "a long chain gid the Hub chose",
			canonical: longChosen.Canonical(),
			intent:    &longChosen,
		},
		{
			name:      "an intent that fails its own checks",
			canonical: brokenField.Canonical(),
			intent:    &brokenField,
		},
		{
			name:      "a manifest hash of impossible length",
			canonical: longHash.Canonical(),
			intent:    &longHash,
		},
		{
			name:      "a manifest hash outside the hex alphabet",
			canonical: foreignAlphabetHash.Canonical(),
			intent:    &foreignAlphabetHash,
		},
	}

	attempt := ids.AttemptID(uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"))

	callers := []struct {
		name string
		// react is the caller under test, handed the announcement it would
		// receive from the session's dispatch.
		react func(context.Context, *Worker, announcement) (*pairing.SignerFrame, error)
		// control builds the announcement's control class: the decision
		// request declares no correlation axis at all, the signing attempt
		// names its attempt and nothing else.
		control func(canonical []byte) pairing.Control
		// attemptID is the attempt the frame itself declares, which a refusal
		// built before any artifact was read may still name.
		attemptID ids.AttemptID
	}{
		{
			name: "the decision caller",
			react: func(ctx context.Context, w *Worker, ann announcement) (*pairing.SignerFrame, error) {
				return w.transactionDecision(ctx, ann)
			},
			control: func(canonical []byte) pairing.Control {
				return pairing.Control{Class: pairing.ControlTransactionDecision, Canonical: canonical}
			},
			attemptID: ids.AttemptID{},
		},
		{
			name: "the signing caller",
			react: func(ctx context.Context, w *Worker, ann announcement) (*pairing.SignerFrame, error) {
				return w.signingAttempt(ctx, ann, nil)
			},
			control: func(canonical []byte) pairing.Control {
				return pairing.Control{
					Class: pairing.ControlSigningAttempt, Canonical: canonical, AttemptID: attempt,
				}
			},
			attemptID: attempt,
		},
	}

	worker := New(Dependencies{})

	for _, hostileCase := range hostile {
		t.Run(hostileCase.name, func(t *testing.T) {
			t.Parallel()

			for _, caller := range callers {
				t.Run(caller.name, func(t *testing.T) {
					t.Parallel()

					hostileAnnouncement := announced(caller.control(hostileCase.canonical))

					frame, err := caller.react(t.Context(), worker, hostileAnnouncement)

					require.NoError(t, err)

					if hostileCase.intent == nil {
						// Nothing was read out of the bytes, so they name no
						// subject to answer about: the frame is dropped.
						require.Nil(t, frame, "bytes that never parsed were answered about a subject")

						return
					}

					// The gate read the intent before rejecting it, so the
					// refusal names the subject the frame and the intent
					// together name: the intent for a decision request, the
					// session for a signing attempt.
					answer := frame.Answer
					require.NotNil(t, answer)
					require.Equal(t, pairing.Refused(pairing.RefusalReasonCheckFailed), answer.Verdict)
					require.True(t, answer.FromBytesAlone,
						"an intent that fails its own validation was not marked the bytes' own")
					require.Equal(t, ids.AccountID(hostileCase.intent.AccountID), answer.Subject.AccountID,
						"the refusal named the wrong account")

					if caller.attemptID.IsZero() {
						require.Equal(t, pairing.AnswerSubjectKindIntent, answer.Subject.Kind)
						require.Equal(t, ids.IntentID(hostileCase.intent.IntentID), answer.Subject.IntentID)
					} else {
						require.Equal(t, pairing.AnswerSubjectKindAttempt, answer.Subject.Kind)
						require.Equal(t, caller.attemptID, answer.Subject.AttemptID)
					}

					// The bound on what the session retains: a check_failed
					// answer about an intent is the value isRememberedRefusal
					// files away for the session's whole life, so its
					// serialised self stays under a small constant whatever
					// the Hub packed into the announcement -- and none of the
					// Hub's own text rides anywhere in it.
					rendered := fmt.Sprintf("%+v", *answer)
					require.Less(t, len(rendered), refusedFrameBound,
						"the retained refusal frame grew with the Hub's own bytes")
					require.NotContains(t, rendered, hubChosenSubstring)
				})
			}
		})
	}
}

// The decode classifier names the two halves against the sentinels they
// actually raise: the artifact validate class -- the one Validate wraps that
// survives a successful decode -- through the domain's invalid-intent
// vocabulary, and the parser's own classes as the undecodable residual. The
// InvalidIntent branch firing here is what the closed vocabulary promises;
// before the class took the artifact sentinel in, every validation refusal
// was logged as canonical_undecodable and an operator was misdirected.
func TestTheDecodeClassifierNamesTheSentinelTheFailureCarries(t *testing.T) {
	t.Parallel()

	parse := werr.Wrapf(
		werr.Wrapf(artifacts.ErrInvalid, "reading key_epoch"),
		"decoding the announced intent: bad length prefix",
	)
	require.Equal(t, "transaction.canonical_undecodable", intentDecodeClass(parse),
		"a parse failure was not named as the undecodable residual")

	foreignVersion := werr.Wrapf(
		werr.Wrapf(artifacts.ErrUnsupported, "transaction intent version 9, want 1"),
		"decoding the announced intent: transaction intent version 9",
	)
	require.Equal(t, "transaction.canonical_undecodable", intentDecodeClass(foreignVersion),
		"the parser's version refusal is a parse failure, not a validate one")

	validate := werr.Wrapf(
		werr.Wrapf(artifacts.ErrIntentInvalid, "kind is required"),
		"validating the announced intent: kind is required",
	)
	require.Equal(t, "transaction.intent_invalid", intentDecodeClass(validate),
		"the artifact validate class did not reach the invalid-intent vocabulary")

	family := werr.Wrapf(chain.ErrInputForeign, "preparing the transaction for signing")
	require.Equal(t, "chain.input_foreign", intentDecodeClass(family),
		"a family refusal was not named by its own class")
}
