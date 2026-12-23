package announcementresponder_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// Every value a handler hands the relay-code resolver is classified: the
// fixed sentinels of the refusal sites resolve without the resolver's
// unclassified-failure panic, each to the code its site means.
func TestEverySentinelARefusalSiteResolvesIsClassified(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]struct {
		sentinel error
		want     pairing.ErrorCode
	}{
		"an account manifest announced again with other bytes": {
			errorz.AccountImmutableMismatch, pairing.ErrorStaleAttempt,
		},
		"a certificate that contradicts the stored one": {errorz.AccountCertificateConflict, pairing.ErrorStaleAttempt},
		"a vault announced again with other bytes":      {errorz.VaultImmutableMismatch, pairing.ErrorStaleAttempt},
		"an intent identifier reused with other bytes":  {errorz.TransactionImmutableMismatch, pairing.ErrorStaleAttempt},
		"an intent that does not decode":                {transactiondomain.ErrIntentInvalid, pairing.ErrorIntentInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NotPanics(t, func() {
				require.Equal(t, row.want, workersannouncementresponder.ProtocolCodeForTest(row.sentinel))
			})
		})
	}
}

// The two refusal sites that hand the resolver a cause rather than a fixed
// sentinel do so behind the intent decode gate, the first step of both intent
// handlers. Whatever intent bytes the hub sends -- not decoding, of another
// version, or breaking each rule the intent's own validation checks -- the
// handler answers INTENT_INVALID and never reaches the resolver's panic.
func TestEveryIntentTheHubCanSendIsRefusedWithAClassifiedCode(t *testing.T) {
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
				require.NotNil(t, frame)
				require.Equal(t, pairing.SignerFrameError, frame.Kind)
				require.Equal(t, pairing.ErrorIntentInvalid, frame.Error.Code)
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
