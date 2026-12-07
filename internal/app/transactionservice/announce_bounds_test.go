package transactionservice_test

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// absent is read's opposite: the row the identifier names does not exist, and
// the read itself succeeded in saying so.
func (l *liveTransactions) absent(t *testing.T, intentID ids.IntentID) *transactiondomain.Transaction {
	t.Helper()

	value, _, err := l.repo.GetByIntentID(t.Context(), intentID)
	require.NoError(t, err)

	return value
}

// EVM values exposed as int64 by the signer API must remain representable
// through announcement, database storage and API decoding. Otherwise one stored
// view could make the transaction list fail.
//
// Start from valid published family vectors and mutate one numeric field per
// case. Exercise the real family and database rather than a stubbed refusal.

// delegationVector is the half of chain/evm's own view_delegation vector an
// intent is built from: a revocation carries a chain id and one field, the
// account nonce its authorization tuple will be signed for.
type delegationVector struct {
	Tx delegationVectorTx `json:"tx"`
}

type delegationVectorTx struct {
	ChainID      string `json:"chain_id"`
	AccountNonce string `json:"account_nonce"`
}

// sponsoredVector is the half of chain/evm's own view_sponsored vector an
// intent is built from: a transfer whose gas a sponsor pays, carrying the
// delegate nonce and the authorization hint that ride a sponsored payment.
type sponsoredVector struct {
	Tx sponsoredVectorTx `json:"tx"`
}

type sponsoredVectorTx struct {
	ChainID       string                       `json:"chain_id"`
	To            string                       `json:"to"`
	Value         string                       `json:"value"`
	Sponsor       string                       `json:"sponsor"`
	DelegateNonce string                       `json:"delegate_nonce"`
	Authorization sponsoredVectorAuthorization `json:"authorization"`
}

type sponsoredVectorAuthorization struct {
	Delegate     string `json:"delegate"`
	AccountNonce string `json:"account_nonce"`
}

func loadDelegationVector(t *testing.T) delegationVector {
	t.Helper()

	var vector delegationVector

	raw, err := os.ReadFile(filepath.Join("testdata", "core-evm-view-delegation.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &vector))
	require.Equal(t, "11155111", vector.Tx.ChainID,
		"this fixture announces on the one network the live account's format admits")

	return vector
}

func loadSponsoredVector(t *testing.T) sponsoredVector {
	t.Helper()

	var vector sponsoredVector

	raw, err := os.ReadFile(filepath.Join("testdata", "core-evm-view-sponsored.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &vector))
	require.NotEmpty(t, vector.Tx.Sponsor, "the vector carries no sponsor to pay the gas")

	return vector
}

// vectorUint64 parses one of the core vector files' decimal-string int64
// fields back into the domain's uint64 for intent encoding; the vector
// mirrors the writer's strings (chain/evm v0.6.0), the payload still
// carries uint64.
func vectorUint64(t *testing.T, value string) uint64 {
	t.Helper()

	parsed, err := strconv.ParseUint(value, 10, 64)
	require.NoError(t, err, "vector field %q is not a decimal uint64", value)

	return parsed
}

// delegationIntent encodes a revocation payload with accountNonce in place of
// the vector's own — the one bent value.
func delegationIntent(t *testing.T, vector delegationVector, accountNonce uint64) []byte {
	t.Helper()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID:      vectorUint64(t, vector.Tx.ChainID),
		Action:       evm.ActionDelegation,
		AccountNonce: accountNonce,
	})
	require.NoError(t, err)

	return payload
}

// sponsoredIntent encodes a sponsored transfer payload with delegateNonce in
// place of the vector's own — the one bent value.
func sponsoredIntent(t *testing.T, vector sponsoredVector, delegateNonce uint64) []byte {
	t.Helper()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: vectorUint64(t, vector.Tx.ChainID),
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Self: nil, Sponsored: &evm.SponsoredPayment{
			Sponsor:       vector.Tx.Sponsor,
			DelegateNonce: delegateNonce,
			Authorization: &evm.Authorization{
				Delegate:     vector.Tx.Authorization.Delegate,
				AccountNonce: vectorUint64(t, vector.Tx.Authorization.AccountNonce),
			},
		}},
		To:    vector.Tx.To,
		Value: vector.Tx.Value,
	})
	require.NoError(t, err)

	return payload
}

// boundsCandidate wraps an already-encoded payload the way the hub does: a
// canonical intent over it, and a row whose duplicated axes agree with the
// bytes, so what answers below is the family or the door and never the
// reconciliation.
func boundsCandidate(
	t *testing.T, action evm.Action, payload []byte, intentID uuid.UUID,
) *transactiondomain.Transaction {
	t.Helper()

	received := testNow().Add(-time.Hour)

	intent := artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            intentID,
		AccountID:           testAccountID().UUID(),
		AccountManifestHash: testAccountManifestHash,
		KeyEpoch:            5,
		ChainGID:            sepoliaEnvelopeChainGID,
		Kind:                action.Kind(),
		Payload:             payload,
		CreatedAtUnixMs:     received.UnixMilli(),
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, intent.Validate())

	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(intentID),
		AccountID:   testAccountID(),
		KeyEpoch:    5,
		Kind:        action.Kind(),
		ChainGID:    sepoliaEnvelopeChainGID,
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: intent.Canonical(),
		IntentHash:  intent.Hash(),
		ReceivedAt:  received,
		ExpiresAt:   time.UnixMilli(intent.ExpiresAtUnixMs).UTC(),
		CreatedAt:   received,
		UpdatedAt:   received,
	}
}

// A number the contracts' int64 cannot hold is refused terminally, and the
// refusal is recorded rather than rolled back — the same four facts every
// hostile announcement is held to, plus the redelivery a hostile hub gets for
// free.
//
// Each case is one bent value over a published vector whose UNBENT form is
// accepted by the test below, so the refusal is the number and not the shape.
// The two numbers are the two ends of the defect: 2^63 is the SMALLEST value
// int64 cannot hold, and 2^64-2 is a value the old EIP-7702 rule let through
// because it aimed at 2^64-1 alone.
func TestAnnounceRefusesANumberTheContractsCannotHold(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		action   evm.Action
		payload  func(t *testing.T) []byte
		refusal  string
		intentID uuid.UUID
	}{
		{
			name:   "a revocation's account nonce is the first value int64 cannot hold",
			action: evm.ActionDelegation,
			payload: func(t *testing.T) []byte {
				t.Helper()

				return delegationIntent(t, loadDelegationVector(t), uint64(math.MaxInt64)+1)
			},
			refusal:  "authorization nonce 9223372036854775808 exceeds the canonical int64 range",
			intentID: uuid.MustParse("01993c3c-0000-7000-8000-000000000631"),
		},
		{
			name:   "a sponsored payment's delegate nonce is one below the EIP-7702 rule's own value",
			action: evm.ActionTransfer,
			payload: func(t *testing.T) []byte {
				t.Helper()

				return sponsoredIntent(t, loadSponsoredVector(t), math.MaxUint64-1)
			},
			refusal:  "payment.delegate_nonce 18446744073709551614 exceeds the canonical int64 range",
			intentID: uuid.MustParse("01993c3c-0000-7000-8000-000000000632"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			payload := tc.payload(t)
			candidate := boundsCandidate(t, tc.action, payload, tc.intentID)

			// Which check refused is asserted at the seam itself, with the
			// family's own message: the announce path answers from the row
			// and deliberately does not carry the cause, so a bend that
			// tripped some OTHER check would be indistinguishable from this
			// one.
			decoded, decodeErr := artifacts.DecodeTransactionIntent(candidate.IntentBytes)
			require.NoError(t, decodeErr)

			chainAccount, accountErr := chain.NewAccount(protocol.AddressFormatEVM, generatorPoint())
			require.NoError(t, accountErr)

			_, seamErr := evm.Family{}.View(chainAccount, decoded.ChainIntent())
			require.ErrorIs(t, seamErr, chain.ErrIntentInvalid)
			require.ErrorContains(t, seamErr, tc.refusal,
				"the bend tripped a different check than the one this case is about")

			live := newLiveTransactions(t, nil, testNow)
			views := &atomic.Int64{}
			announcements := sponsoredAnnouncements(t, live, views)

			_, err := announcements.Announce(t.Context(), candidate)
			require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid)

			stored := live.read(t, candidate.IntentID)
			require.Equal(t, transactiondomain.StateFailed, stored.State,
				"an unrepresentable number was left decidable")
			require.Equal(t, transactiondomain.ReasonIntentInvalid, stored.FailureCode.Val)
			require.True(t, stored.RefusedAtIngress())
			require.Nil(t, stored.Decision)
			require.True(t, stored.SigningAttemptID.IsZero())
			require.Empty(t, stored.View.Digests, "a refused intent stored messages to sign")

			events := live.auditEvents(t)
			require.Len(t, events, 1)
			require.Equal(t, string(audit.EventTypeTransactionRefused), events[0].EventType)
			require.Equal(t, candidate.IntentHash, events[0].EventPayloadHash)

			require.Zero(t, live.ceremonyAttempts(t),
				"an unrepresentable number opened an attempt to sign under")

			judged := views.Load()
			require.Equal(t, int64(1), judged, "the family judged the announcement other than once")

			_, err = announcements.Announce(t.Context(),
				boundsCandidate(t, tc.action, payload, tc.intentID))
			require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid,
				"a redelivery of a refused number was not answered from the row")

			require.Equal(t, judged, views.Load(),
				"a redelivery bought the family's judgement a second time")
			require.Len(t, live.auditEvents(t), 1, "a redelivery grew the audit chain")
			require.Zero(t, live.ceremonyAttempts(t))
		})
	}
}

// The bound is exactly int64's own, and the whole path proves it: the family
// views math.MaxInt64, this signer stores the body it rendered, and the
// contract type cmd/api decodes that stored body into reads the number back
// unchanged.
//
// Without this test the refusals above prove nothing — a family that refused
// every nonce would pass all of them. With it, the two together say the bound
// is neither loose (2^63 is refused) nor tight (2^63-1 is stored and
// readable), which is what "the family's bound is the contract's" means.
//
// The oas type is the point rather than an implementation detail: the defect
// this closes was not a wrong number stored, it was a stored number cmd/api
// could not decode at all — a 500 on the whole transaction list. Decoding the
// row's own body here is that failure's own inverse.
func TestAnnounceStoresTheLargestNumberTheContractsCanHold(t *testing.T) {
	t.Parallel()

	vector := loadDelegationVector(t)

	live := newLiveTransactions(t, nil, testNow)
	views := &atomic.Int64{}
	announcements := sponsoredAnnouncements(t, live, views)

	// The vector's own value first: the baseline every bend above is one
	// number away from.
	baseline := boundsCandidate(t, evm.ActionDelegation,
		delegationIntent(t, vector, vectorUint64(t, vector.Tx.AccountNonce)),
		uuid.MustParse("01993c3c-0000-7000-8000-000000000641"))

	_, err := announcements.Announce(t.Context(), baseline)
	require.NoError(t, err, "the published revocation vector was refused")

	// And the boundary itself.
	candidate := boundsCandidate(t, evm.ActionDelegation,
		delegationIntent(t, vector, uint64(math.MaxInt64)),
		uuid.MustParse("01993c3c-0000-7000-8000-000000000642"))

	stored, err := announcements.Announce(t.Context(), candidate)
	require.NoError(t, err, "the largest value the contracts can hold was refused")
	require.Equal(t, transactiondomain.StatePendingDecision, stored.State)

	// Read back from the database rather than from the returned value: what
	// cmd/api decodes is the stored column, not what the family handed the
	// announce path.
	row := live.read(t, candidate.IntentID)
	require.Equal(t, transactiondomain.StatePendingDecision, row.State)

	var decoded oas.EVMTransactionView

	require.NoError(t, json.Unmarshal(row.View.Body, &decoded),
		"the stored body does not decode into the contract type cmd/api reads it as")
	require.Equal(t, oas.EVMDelegationViewEVMActionView, decoded.Action.Type)
	require.Equal(t, strconv.FormatUint(math.MaxInt64, 10),
		decoded.Action.EVMDelegationView.Event.AccountNonce,
		"the boundary value did not survive the family, the column and the contract")
}

// Reject NUL and invalid UTF-8 in intent kinds before database or family work.
// PostgreSQL refuses these parameters before evaluating CHECK constraints, so
// trying to persist the refusal would instead produce a retryable storage error.
// Early rejection gives repeated delivery the same cheap terminal response.
func TestAnnounceRefusesAKindTheColumnCannotHold(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		kind protocol.IntentKind
	}{
		{name: "the kind carries a NUL", kind: "wat\x00"},
		{name: "the kind is not valid UTF-8", kind: "wat\xff"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// The canon admits it, which is why this door has to exist: the
			// intent canon stopped policing a closed kind set, and what is
			// left is "not empty".
			candidate := boundsCandidate(t, evm.ActionDelegation,
				delegationIntent(t, loadDelegationVector(t), 2),
				uuid.MustParse("01993c3c-0000-7000-8000-000000000651"))

			intent, err := artifacts.DecodeTransactionIntent(candidate.IntentBytes)
			require.NoError(t, err)

			intent.Kind = tc.kind
			require.NoError(t, intent.Validate())

			candidate.Kind = tc.kind
			candidate.IntentBytes = intent.Canonical()
			candidate.IntentHash = intent.Hash()

			live := newLiveTransactions(t, nil, testNow)
			views := &atomic.Int64{}
			announcements := sponsoredAnnouncements(t, live, views)

			_, err = announcements.Announce(t.Context(), candidate)

			// The wrapper's own refusal class, not the recorded one: a door
			// that answered INTENT_INVALID without a row would contradict the
			// invariant the recorded refusal is written under.
			require.ErrorIs(t, err, errorz.TransactionIntentRefused)
			require.ErrorIs(t, err, transactiondomain.ErrUnstorableKind)

			require.Nil(t, live.absent(t, candidate.IntentID),
				"an unstorable kind reached the table")
			require.Empty(t, live.auditEvents(t), "an unstorable kind reached the audit chain")
			require.Zero(t, live.ceremonyAttempts(t))
			require.Zero(t, views.Load(),
				"an unstorable kind bought the family's judgement")

			// The redelivery: the same answer, and still nothing read or
			// written to produce it.
			_, err = announcements.Announce(t.Context(), candidate)
			require.ErrorIs(t, err, transactiondomain.ErrUnstorableKind,
				"a redelivery of an unstorable kind was answered differently")
			require.Nil(t, live.absent(t, candidate.IntentID))
			require.Empty(t, live.auditEvents(t))
			require.Zero(t, views.Load())
		})
	}
}
