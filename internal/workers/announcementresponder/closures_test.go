package announcementresponder_test

import (
	"bytes"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// AccountClosed delegates state changes to the account service. Successful
// closure, an already-terminal account and an unknown account need no response.
// A conflicting manifest hash returns ACCOUNT_STATE_INVALID rather than treating
// the announcement as consent to close different work.

// accountClosedControl is the Hub's terminal statement about this fixture's
// own account, over the manifest hash a test names. The reason is the one
// word every test puts in the Hub's mouth: a hub retiring an account.
func (f *fixture) accountClosedControl(manifestHash string) pairing.Control {
	return pairing.Control{
		Class:               pairing.ControlAccountClosed,
		AccountID:           ids.AccountID(f.accountID),
		AccountManifestHash: manifestHash,
		Reason:              "hub_retired_the_account",
	}
}

// The statement reaches the service whole: the account the frame names, the
// manifest hash it binds the closure to and the Hub's own reason, unaltered --
// the reason is the Hub's word for why, and this signer has no better one.
func TestAnAccountClosedAnnouncementClosesTheAccountTheFrameNames(t *testing.T) {
	t.Parallel()

	closure := newFixture(t)
	h := newHarness(t)

	hash := closure.accountM.Hash()

	h.announce(t, closure.accountClosedControl(hash))

	require.Equal(t, []closureCall{{
		accountID:    ids.AccountID(closure.accountID),
		manifestHash: hash,
		reason:       "hub_retired_the_account",
	}}, h.closer.calls)
}

// A retirement answers nothing. The announcement is idempotent and the Hub
// re-announces it on its own reconciliation ticks; anything this signer sent
// back would be a reply to a statement, not to a question.
func TestARetiredClosureAnswersNothing(t *testing.T) {
	t.Parallel()

	closure := newFixture(t)
	h := newHarness(t)
	h.closer.outcome = workersannouncementresponder.ClosureRetired

	frame := h.announce(t, closure.accountClosedControl(closure.accountM.Hash()))

	require.Nil(t, frame, "a retirement earned a frame")
}

// An account that was already terminal here is the same silence: the Hub's
// statement and the local state agree, and the only thing worth writing down
// is the log line a repeated announcement produces every tick.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestAnAlreadyTerminalClosureAnswersNothingAndSaysSoAtDebug(t *testing.T) {
	closure := newFixture(t)
	h := newHarness(t)
	h.closer.outcome = workersannouncementresponder.ClosureAlreadyTerminal

	out := captureWorkerLogs(t)

	frame := h.announce(t, closure.accountClosedControl(closure.accountM.Hash()))

	require.Nil(t, frame, "an already-terminal account earned a frame")

	line := out.String()
	require.Contains(t, line, "\"level\":\"debug\"")
	require.Contains(t, line, closure.accountID.String())
}

// An account this signer never held is also silence: the Hub may close an
// account whose manifest never reached this signer, and that is agreement by
// absence, not an error to retry.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestAnUnknownClosureAnswersNothingAndSaysSoAtDebug(t *testing.T) {
	closure := newFixture(t)
	h := newHarness(t)
	h.closer.outcome = workersannouncementresponder.ClosureUnknown

	out := captureWorkerLogs(t)

	frame := h.announce(t, closure.accountClosedControl(closure.accountM.Hash()))

	require.Nil(t, frame, "an unknown account earned a frame")

	line := out.String()
	require.Contains(t, line, "\"level\":\"debug\"")
	require.Contains(t, line, closure.accountID.String())
}

// The one contradiction the Hub hears about: the closure names a manifest
// hash — or a state — this signer cannot close under, and the answer is the
// code whose action is "this closure does not apply", correlated to the
// account and nothing else.
//
// The absence of every other axis is asserted as hard as the account's
// presence: the frame's own manifest hash is the Hub's claim, echoing it back
// would label the refusal with a value this signer did not verify, and the
// ProtocolError field's own rule is that only an envelope refusal fills it.
func TestAClosureTheServiceRefusesIsAnsweredWithAccountStateInvalid(t *testing.T) {
	t.Parallel()

	closure := newFixture(t)
	h := newHarness(t)
	h.closer.err = werr.Wrapf(errorz.AccountStateInvalid, "closing the account")

	frame := h.announce(t, closure.accountClosedControl("sha256:another"))

	refusal := requireRefusal(t, frame, pairing.ErrorAccountStateInvalid)

	requireCorrelation(t, refusal, wireCorrelation{
		accountID:  closure.accountID,
		attemptID:  ids.AttemptID{},
		resourceID: uuid.Nil,
	})
}

// Any other failure of the service — a storage fault above all — is not an
// answer at all: the error goes back up, the runtime logs it, and the control
// stays due for the Hub's own retry.
func TestAFailingClosureLeavesTheControlDue(t *testing.T) {
	t.Parallel()

	closure := newFixture(t)
	h := newHarness(t)
	h.closer.err = errStorage

	_, err := h.worker.Announce(t.Context(), closure.accountClosedControl(closure.accountM.Hash()), nil)

	require.ErrorIs(t, err, errStorage)
}

// captureWorkerLogs points the worker package's logger at a buffer for one
// test and restores it on cleanup. The tests that use it are serial: the
// writer is global.
func captureWorkerLogs(t *testing.T) *bytes.Buffer {
	t.Helper()

	previous := log.Logger

	out := &bytes.Buffer{}

	log.Logger = zerolog.New(out)
	t.Cleanup(func() { log.Logger = previous })

	return out
}
