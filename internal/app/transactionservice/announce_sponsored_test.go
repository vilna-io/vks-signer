package transactionservice_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	dcrsecp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// A sponsor's envelope is the one intent this signer views where the payload
// is another account's already-signed work: the manager's quorum is asked to
// pay gas for an operation somebody else authorised. Every check that makes
// that safe lives in chain/evm's own Prepare, and
// this file drives them through the WHOLE announce path against a real
// database — the one that decides whether a hostile announcement becomes a
// row a manager can approve.
//
// The fixtures are chain/evm's own golden vectors at the tag go.mod pins,
// copied into testdata (see the README beside them). The sponsor in both is
// the secp256k1 generator, which is exactly the key the live fixture's
// account carries, so the account this signer holds IS the envelope's
// sponsor. Nothing here constructs a signature: every hostile case is one
// FIELD of a valid vector bent to a hostile value and re-encoded with the
// core's own codec, so the refusal is the family's judgement of real bytes
// and never a check this test stubbed out.

const sepoliaEnvelopeChainGID = "eip155:11155111"

// envelopeVector is the half of chain/evm's own view vectors an envelope
// intent is built from: the transaction fields and the ingredient it carries.
// The vectors also record the body and the built transaction; those are the
// family's own assertions about itself and are not read here.
type envelopeVector struct {
	Tx envelopeVectorTx `json:"tx"`
}

// envelopeVectorTx is envelopeVector's own "tx" block, declared beside it
// rather than inline: the fields are the envelope's transaction as the vector
// records it, and they map one-for-one onto evm.SelfPayment plus the
// ingredient the envelope carries.
type envelopeVectorTx struct {
	ChainID              string `json:"chain_id"`
	To                   string `json:"to"`
	Nonce                string `json:"nonce"`
	GasLimit             string `json:"gas_limit"`
	MaxFeePerGas         string `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string `json:"max_priority_fee_per_gas"`
	IngredientHex        string `json:"ingredient_hex"`
}

// envelopeViewBody is the part of the family's rendered view this file reads
// back: the two discriminators and the network. The whole shape is the signer
// contract's own and is pinned where the contract's decoder lives
// (transport/api/encode); here it only has to say that the family viewed the
// envelope it was given.
type envelopeViewBody struct {
	Family string             `json:"family"`
	Action envelopeViewAction `json:"action"`
}

type envelopeViewAction struct {
	Kind    string `json:"kind"`
	ChainID string `json:"chain_id"`
}

func loadEnvelopeVector(t *testing.T, name string) envelopeVector {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)

	var vector envelopeVector
	require.NoError(t, json.Unmarshal(raw, &vector))
	require.NotEmpty(t, vector.Tx.IngredientHex, "the vector carries no ingredient to announce")
	require.Equal(t, "11155111", vector.Tx.ChainID,
		"these fixtures announce on the one network chain/evm carries a delegate for")

	return vector
}

func (v envelopeVector) ingredient(t *testing.T) []byte {
	t.Helper()

	raw, err := hex.DecodeString(v.Tx.IngredientHex)
	require.NoError(t, err)

	return raw
}

// sponsorOwnAddress is the address the LIVE fixture's account derives, which
// the vectors were built to be sponsored by. It is computed from the same
// public key the account row carries rather than written down, so a fixture
// whose key changed fails loudly instead of quietly testing another account.
func sponsorOwnAddress(t *testing.T) string {
	t.Helper()

	chainAccount, err := chain.NewAccount(protocol.AddressFormatEVM, generatorPoint())
	require.NoError(t, err)

	address, err := evm.DeriveAddress(chainAccount)
	require.NoError(t, err)

	return address
}

// mutateIngredient decodes a valid published vector, changes one field and
// re-encodes it through the canonical codec. Prepare receives a well-formed
// ingredient containing one hostile value.
func mutateIngredient(t *testing.T, raw []byte, bend func(*evm.Ingredient)) []byte {
	t.Helper()

	ingredient, err := evm.DecodeIngredient(raw)
	require.NoError(t, err, "the vector's own ingredient must decode before anything can be bent in it")

	bend(&ingredient)

	return evm.EncodeIngredient(ingredient)
}

// highSVS returns the packed vs with its own s half replaced by the smallest
// value the low-S rule refuses: half the secp256k1 group order plus one. The
// recovery parity in the top bit is preserved, so what changes is exactly one
// number.
//
// The textbook malleable twin (s' = N - s) cannot be built here and that is a
// property of the encoding, not an omission: the compact form packs s into
// 255 bits with the parity in the 256th, and N minus a small s exceeds 2^255.
// The range this rule actually defends is (N/2, 2^255), and N/2 + 1 is its
// first member.
func highSVS(t *testing.T, packed [32]byte) [32]byte {
	t.Helper()

	halfOrder := new(big.Int).Rsh(dcrsecp256k1.Params().N, 1)
	hostile := new(big.Int).Add(halfOrder, big.NewInt(1))

	var bent [32]byte

	hostile.FillBytes(bent[:])
	require.Zero(t, bent[0]&0x80, "the hostile s must still fit the 255 bits the compact form gives it")

	bent[0] |= packed[0] & 0x80

	return bent
}

// countingEVM is the real family with one addition: it counts the views it
// was asked for. A redelivery that reached the family again would show here,
// which is what "answered from the row" means in practice.
type countingEVM struct {
	evm.Family

	views *atomic.Int64
}

func (f countingEVM) View(account chain.Account, intent chain.Intent) (chain.View, error) {
	f.views.Add(1)

	return f.Family.View(account, intent)
}

// sponsoredAnnouncements is the service under test: the live repositories and
// the REAL EVM family, so every refusal below is chain/evm's own.
func sponsoredAnnouncements(
	t *testing.T, live *liveTransactions, views *atomic.Int64,
) *transactionservice.Announcements {
	t.Helper()

	return transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  live.manager,
		Repo:     live.repo,
		Attempts: postgres.NewCeremonyAttemptRepo(live.handle),
		Accounts: postgres.NewAccountRepo(live.handle),
		//nolint:exhaustive // the fixture account's format resolves to EVM alone.
		Chains:   chain.Set{protocol.FamilyEVM: countingEVM{Family: evm.Family{}, views: views}},
		Identity: live.identity,
		Auditor:  live.audit,
		Now:      testNow,
	})
}

// envelopeCandidate composes the announcement the way the hub does: a
// canonical intent over the envelope payload, and a row whose duplicated axes
// agree with the bytes, so what refuses below is the family and never the
// reconciliation.
//
// The account axis is the live fixture's own (testAccountID at epoch 5),
// because the transactions table's foreign key is over the account epoch this
// signer actually holds.
func envelopeCandidate(
	t *testing.T,
	vector envelopeVector,
	action evm.Action,
	to string,
	ingredient []byte,
	intentID uuid.UUID,
) *transactiondomain.Transaction {
	t.Helper()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: vectorUint64(t, vector.Tx.ChainID),
		Action:  action,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce:                vectorUint64(t, vector.Tx.Nonce),
			GasLimit:             vectorUint64(t, vector.Tx.GasLimit),
			MaxFeePerGas:         vector.Tx.MaxFeePerGas,
			MaxPriorityFeePerGas: vector.Tx.MaxPriorityFeePerGas,
		}},
		To:         to,
		Ingredient: ingredient,
	})
	require.NoError(t, err)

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

// ceremonyAttempts counts every attempt row in the database, of any kind.
//
// It is what "no signing frame exists" reduces to on this side of the seam: a
// signature is computed under an attempt, an attempt is a row, and a hostile
// announcement that created none can produce no frame however the worker is
// driven afterwards.
func (l *liveTransactions) ceremonyAttempts(t *testing.T) int {
	t.Helper()

	var count int

	require.NoError(t, l.pool.QueryRow(t.Context(),
		"SELECT count(*) FROM ceremony_attempts").Scan(&count))

	return count
}

// The baseline every hostile case below is a single bend away from: the
// published envelope vector is ACCEPTED.
//
// Without this test the refusals prove nothing — a family that refused every
// envelope would pass all five of them. What is pinned is the whole announced
// row: the kind the family read back out of the payload, the form its result
// will take (an envelope is a real transaction, not an ingredient), the one
// digest its plan asks for, and a body that is the contract's own object.
func TestAnnounceViewsASponsorEnvelopeThroughItsRealFamily(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	views := &atomic.Int64{}
	announcements := sponsoredAnnouncements(t, live, views)

	vector := loadEnvelopeVector(t, "core-evm-view-envelope.json")
	candidate := envelopeCandidate(t, vector, evm.ActionSponsorEnvelope, vector.Tx.To,
		vector.ingredient(t), uuid.MustParse("01993c3c-0000-7000-8000-000000000601"))

	stored, err := announcements.Announce(t.Context(), candidate)
	require.NoError(t, err, "the published envelope vector was refused")

	require.Equal(t, transactiondomain.StatePendingDecision, stored.State)
	require.Equal(t, evm.ActionSponsorEnvelope.Kind(), stored.View.Kind)
	require.Equal(t, chain.FormTransaction, stored.View.Form,
		"an envelope produces a broadcastable transaction, not an ingredient for a further one")
	require.Len(t, stored.View.Digests, 1, "an envelope signs its own transaction, once")
	require.NotEmpty(t, stored.View.Digests[0])

	var body envelopeViewBody

	require.NoError(t, json.Unmarshal(stored.View.Body, &body))
	require.Equal(t, "evm", body.Family)
	require.Equal(t, "sponsor_envelope", body.Action.Kind)
	require.Equal(t, "11155111", body.Action.ChainID)

	events := live.auditEvents(t)
	require.Len(t, events, 1)
	require.Equal(t, string(audit.EventTypeTransactionReceived), events[0].EventType)

	// An accepted announcement creates no attempt either: a signature waits
	// for a manager's decision, which this row does not carry yet.
	require.Zero(t, live.ceremonyAttempts(t))
}

// The same baseline for the other vector: a revocation's envelope, whose
// ingredient is a bare authorization tuple naming the zero delegate, is
// ACCEPTED. The two hostile cases built on this vector bend that tuple, and
// without this test they would prove only that something about it is refused.
func TestAnnounceViewsASponsorDelegationThroughItsRealFamily(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	views := &atomic.Int64{}
	announcements := sponsoredAnnouncements(t, live, views)

	vector := loadEnvelopeVector(t, "core-evm-view-sponsor-delegation.json")
	candidate := envelopeCandidate(t, vector, evm.ActionSponsorDelegation, vector.Tx.To,
		vector.ingredient(t), uuid.MustParse("01993c3c-0000-7000-8000-000000000602"))

	stored, err := announcements.Announce(t.Context(), candidate)
	require.NoError(t, err, "the published revocation vector was refused")

	require.Equal(t, transactiondomain.StatePendingDecision, stored.State)
	require.Equal(t, evm.ActionSponsorDelegation.Kind(), stored.View.Kind)
	require.Equal(t, chain.FormTransaction, stored.View.Form)
	require.Len(t, stored.View.Digests, 1)
	require.Zero(t, live.ceremonyAttempts(t))
}

// Mutated sponsor envelopes must be refused before signing and persisted as
// terminal outcomes. Cases cover self-sponsorship's nonce ambiguity, high-S
// signatures, authorization for another chain, non-zero revocation targets and
// out-of-range tuple nonces.
//
// Each case changes one field of a valid vector and checks terminal storage,
// one audit event, no signing attempt and replay without reevaluating the family.
func TestAnnounceRefusesHostileSponsoredEnvelopes(t *testing.T) {
	t.Parallel()

	envelope := loadEnvelopeVector(t, "core-evm-view-envelope.json")
	revocation := loadEnvelopeVector(t, "core-evm-view-sponsor-delegation.json")

	cases := []struct {
		name string
		// vector, action and to name the valid baseline; bend is the single
		// field mutation, nil when the bend is in `to` itself.
		vector   envelopeVector
		action   evm.Action
		to       func(t *testing.T) string
		bend     func(t *testing.T, i *evm.Ingredient)
		refusal  string
		intentID uuid.UUID
	}{
		{
			name:     "to is the sponsor's own account",
			vector:   envelope,
			action:   evm.ActionSponsorEnvelope,
			to:       sponsorOwnAddress,
			refusal:  "to must not equal the sponsor's own address",
			intentID: uuid.MustParse("01993c3c-0000-7000-8000-000000000611"),
		},
		{
			name:   "the action signature carries a high s",
			vector: envelope,
			action: evm.ActionSponsorEnvelope,
			bend: func(t *testing.T, i *evm.Ingredient) {
				t.Helper()

				require.NotNil(t, i.Action)
				i.Action.VS = highSVS(t, i.Action.VS)
			},
			refusal:  "action.vs carries a high-S value",
			intentID: uuid.MustParse("01993c3c-0000-7000-8000-000000000612"),
		},
		{
			name:   "the authorization tuple names another chain",
			vector: envelope,
			action: evm.ActionSponsorEnvelope,
			bend: func(t *testing.T, i *evm.Ingredient) {
				t.Helper()

				require.NotNil(t, i.Authorization)
				i.Authorization.ChainID = 1
			},
			refusal:  "does not match the envelope's own chain id",
			intentID: uuid.MustParse("01993c3c-0000-7000-8000-000000000613"),
		},
		{
			name:   "a revocation's tuple names a delegate",
			vector: revocation,
			action: evm.ActionSponsorDelegation,
			bend: func(t *testing.T, i *evm.Ingredient) {
				t.Helper()

				require.NotNil(t, i.Authorization)

				delegate, ok := evm.DelegateFor(11155111)
				require.True(t, ok)

				i.Authorization.Delegate = delegate.Address
			},
			refusal:  "sponsor_delegation's authorization tuple must name the zero delegate",
			intentID: uuid.MustParse("01993c3c-0000-7000-8000-000000000614"),
		},
		{
			name:   "the authorization tuple's nonce is the one EIP-7702 refuses",
			vector: revocation,
			action: evm.ActionSponsorDelegation,
			bend: func(t *testing.T, i *evm.Ingredient) {
				t.Helper()

				require.NotNil(t, i.Authorization)
				i.Authorization.Nonce = ^uint64(0)
			},
			refusal:  "authorization nonce 18446744073709551615 exceeds the canonical int64 range",
			intentID: uuid.MustParse("01993c3c-0000-7000-8000-000000000615"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ingredient := tc.vector.ingredient(t)
			if tc.bend != nil {
				ingredient = mutateIngredient(t, ingredient, func(i *evm.Ingredient) { tc.bend(t, i) })
			}

			to := tc.vector.Tx.To
			if tc.to != nil {
				to = tc.to(t)
			}

			candidate := envelopeCandidate(t, tc.vector, tc.action, to, ingredient, tc.intentID)

			// Which check refused is asserted at the seam itself, with the
			// family's own message: the announce path answers from the row
			// and deliberately does not carry the cause, so a bend that
			// tripped some OTHER check would otherwise be indistinguishable
			// from the one this case is named for.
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
				"a hostile envelope was left decidable")
			require.Equal(t, transactiondomain.ReasonIntentInvalid, stored.FailureCode.Val)
			require.False(t, stored.FailureDetail.Valid, "the refusal echoed the family's cause into stored state")
			require.Nil(t, stored.Decision)
			require.True(t, stored.SigningAttemptID.IsZero())
			require.Empty(t, stored.View.Digests, "a refused envelope stored messages to sign")

			events := live.auditEvents(t)
			require.Len(t, events, 1)
			require.Equal(t, string(audit.EventTypeTransactionRefused), events[0].EventType)
			require.Equal(t, candidate.IntentHash, events[0].EventPayloadHash)

			require.Zero(t, live.ceremonyAttempts(t),
				"a hostile envelope opened an attempt to sign under")

			judged := views.Load()
			require.Equal(t, int64(1), judged, "the family judged the announcement other than once")

			// The redelivery every hostile hub gets for free.
			_, err = announcements.Announce(t.Context(), envelopeCandidate(
				t, tc.vector, tc.action, to, ingredient, tc.intentID))
			require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid,
				"a redelivery of a refused envelope was not answered from the row")

			require.Equal(t, judged, views.Load(),
				"a redelivery bought the family's judgement a second time")
			require.Len(t, live.auditEvents(t), 1, "a redelivery grew the audit chain")
			require.Zero(t, live.ceremonyAttempts(t))
		})
	}
}

// unknownKindCandidate announces a kind no linked family publishes, the way a
// hostile hub does: the wrapper is canonical and hash-consistent, and the one
// word in it that nothing builds is `kind`.
//
// The payload is opaque on purpose. chain/evm refuses the wrapper's kind
// before it decodes anything (rebuildTransaction's Actions() membership check),
// so a real transfer payload underneath would only suggest the refusal came
// from its contents.
func unknownKindCandidate(t *testing.T, kind protocol.IntentKind, intentID uuid.UUID) *transactiondomain.Transaction {
	t.Helper()

	received := testNow().Add(-time.Hour)

	intent := artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            intentID,
		AccountID:           testAccountID().UUID(),
		AccountManifestHash: testAccountManifestHash,
		KeyEpoch:            5,
		ChainGID:            sepoliaEnvelopeChainGID,
		Kind:                kind,
		Payload:             []byte("A PAYLOAD NO FAMILY IS ASKED TO READ"),
		CreatedAtUnixMs:     received.UnixMilli(),
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	// The wrapper is valid canon: since vks-core's intent canon stopped
	// policing a closed kind set, `kind` is any non-empty string the hub
	// chooses, and THAT is what makes the row below reachable at all.
	require.NoError(t, intent.Validate())

	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(intentID),
		AccountID:   testAccountID(),
		KeyEpoch:    5,
		Kind:        kind,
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

// Unsupported kinds must be stored with their terminal refusal so repeated
// delivery reads the outcome. Exercise the real database constraint, retaining
// the announced kind rather than silently rewriting it.
func TestAnnounceRecordsAnIntentWhoseKindNoFamilyBuilds(t *testing.T) {
	t.Parallel()

	const announcedKind protocol.IntentKind = "wat"

	live := newLiveTransactions(t, nil, testNow)
	views := &atomic.Int64{}
	announcements := sponsoredAnnouncements(t, live, views)

	intentID := uuid.MustParse("01993c3c-0000-7000-8000-000000000621")
	candidate := unknownKindCandidate(t, announcedKind, intentID)

	_, err := announcements.Announce(t.Context(), candidate)
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid,
		"an unbuildable kind was not answered as the class the worker maps to INTENT_INVALID")

	stored := live.read(t, candidate.IntentID)
	require.Equal(t, transactiondomain.StateFailed, stored.State,
		"an intent no family builds was left decidable")
	require.Equal(t, transactiondomain.ReasonIntentInvalid, stored.FailureCode.Val)
	require.Equal(t, announcedKind, stored.Kind, "the record renamed the kind the hub announced")
	require.True(t, stored.RefusedAtIngress())
	require.Nil(t, stored.Decision)
	require.True(t, stored.SigningAttemptID.IsZero())
	require.Empty(t, stored.View.Digests, "a refused intent stored messages to sign")

	events := live.auditEvents(t)
	require.Len(t, events, 1, "the refusal recorded no evidence")
	require.Equal(t, string(audit.EventTypeTransactionRefused), events[0].EventType)
	require.Equal(t, candidate.IntentHash, events[0].EventPayloadHash)

	require.Zero(t, live.ceremonyAttempts(t), "an unbuildable kind opened an attempt to sign under")

	judged := views.Load()
	require.Equal(t, int64(1), judged, "the family judged the announcement other than once")

	// The redelivery the loop was about: answered from the row, with the
	// family never asked again and nothing written.
	_, err = announcements.Announce(t.Context(), unknownKindCandidate(t, announcedKind, intentID))
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid,
		"a redelivery of a refused kind was not answered from the row")

	require.Equal(t, judged, views.Load(), "a redelivery bought the family's judgement a second time")
	require.Len(t, live.auditEvents(t), 1, "a redelivery grew the audit chain")
	require.Zero(t, live.ceremonyAttempts(t))
	require.Equal(t, transactiondomain.StateFailed, live.read(t, candidate.IntentID).State)
}
