package announcementresponder_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The intent decode gate is the first step of both intent handlers. Whatever
// intent bytes the hub sends -- not decoding, of another version, or breaking
// each rule the intent's own validation checks -- the handler neither panics
// nor fails: bytes that name no subject are dropped, and an intent that names
// one is refused check_failed about it.
func TestEveryIntentTheHubCanSendIsRefusedOrDropped(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 10, 12, 0, 0, 0, time.UTC)
	valid := func() *artifacts.TransactionIntent {
		return &artifacts.TransactionIntent{
			Version: artifacts.IntentVersion, IntentID: uuid.New(), AccountID: uuid.New(),
			AccountManifestHash: "sha256:" + hexRun(64),
			KeyEpoch:            0, ChainGID: "eip155:1", Kind: "transfer", Payload: []byte("payload"),
			CreatedAtUnixMs: now.UnixMilli(), ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
		}
	}
	require.NoError(t, valid().Validate(), "the cases below must each break one rule of a valid intent")

	broken := func(mutate func(*artifacts.TransactionIntent)) []byte {
		intent := valid()
		mutate(intent)

		return intent.Canonical()
	}

	cases := map[string][]byte{
		"bytes that do not decode": []byte("not an intent"),
		"another intent version": broken(func(i *artifacts.TransactionIntent) {
			i.Version = artifacts.IntentVersion + 1
		}),
		"no account":                broken(func(i *artifacts.TransactionIntent) { i.AccountID = uuid.Nil }),
		"no intent id":              broken(func(i *artifacts.TransactionIntent) { i.IntentID = uuid.Nil }),
		"a malformed manifest hash": broken(func(i *artifacts.TransactionIntent) { i.AccountManifestHash = "x" }),
		"a deadline before creation": broken(
			func(i *artifacts.TransactionIntent) { i.ExpiresAtUnixMs = i.CreatedAtUnixMs },
		),
		"no kind":                     broken(func(i *artifacts.TransactionIntent) { i.Kind = "" }),
		"no payload":                  broken(func(i *artifacts.TransactionIntent) { i.Payload = nil }),
		"a chain id outside CAIP-2":   broken(func(i *artifacts.TransactionIntent) { i.ChainGID = "not a chain" }),
		"a chain family nobody knows": broken(func(i *artifacts.TransactionIntent) { i.ChainGID = "foobar:1" }),
	}

	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{})

	for name, canonicalBytes := range cases {
		for _, class := range []pairing.ControlClass{pairing.ControlTransactionDecision, pairing.ControlSigningAttempt} {
			t.Run(name+" in a "+class.String(), func(t *testing.T) {
				t.Parallel()

				control := pairing.Control{
					Class: class, Canonical: canonicalBytes, AttemptID: ids.AttemptID(uuid.New()),
					DeadlineUnixMs: now.Add(time.Hour).UnixMilli(),
				}

				var (
					frame *pairing.SignerFrame
					err   error
				)

				require.NotPanics(t, func() { frame, err = worker.Announce(t.Context(), control, nil) })
				require.NoError(t, err)

				if frame == nil {
					return
				}

				require.Equal(t, pairing.SignerFrameAnswer, frame.Kind)
				require.Equal(t, pairing.Refused(pairing.RefusalReasonCheckFailed), frame.Answer.Verdict)
			})
		}
	}
}

func hexRun(length int) string {
	run := make([]byte, length)
	for index := range run {
		run[index] = 'a'
	}

	return string(run)
}
