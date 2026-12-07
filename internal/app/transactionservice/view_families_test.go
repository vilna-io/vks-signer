package transactionservice_test

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	"github.com/vilna-io/vks-core/chain/tron"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
)

// Real families exercise refusal persistence, audit evidence and idempotent
// redelivery. Field-level View encoding belongs to each Core family.

//nolint:exhaustive,gochecknoglobals // only the two real families these tests drive belong here, shared as one fixture by every constructor in the suite.
var realFamilySet = chain.Set{
	protocol.FamilyTron:    tron.Family{},
	protocol.FamilyBitcoin: bitcoin.Family{},
}

// generatorPoint is secp256k1's generator in uncompressed SEC1 form: a public
// key both real families accept, and the one behind bitcoin's most-published
// vectors — its hash160 is 751e76e8199196d454941c45d1b3a323f1433bd6, which
// pins the fixture input's ScriptPubKey and the recipient address to values
// computed outside this repository.
func generatorPoint() []byte {
	return []byte{
		0x04,
		0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
		0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
		0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
		0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
	}
}

// familyAccount is an account row shaped for one of the real families: the
// suite each family's SuiteFor names for the format and a real public key, so
// the family's own account check — the same one the signing path runs —
// passes here rather than being dodged.
func familyAccount(format protocol.AddressFormat) *account.Account {
	return &account.Account{
		AccountID:     testAccountID(),
		State:         account.StateActive,
		AddressFormat: format,
		Suite:         protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey:     generatorPoint(),
	}
}

// familyCandidate composes the announcement the way the hub does: a canonical
// intent over the family's own payload, and a row whose duplicated axes agree
// with the bytes, so the refusal or the rendering below is the family's doing
// and not the reconciliation's.
func familyCandidate(
	t *testing.T,
	chainGID string,
	kind protocol.IntentKind,
	payload []byte,
) *transactiondomain.Transaction {
	t.Helper()

	received := testNow().Add(-time.Hour)

	intent := artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            uuid.MustParse("01993c3c-0000-7000-8000-000000000301"),
		AccountID:           testAccountID().UUID(),
		AccountManifestHash: testAccountManifestHash,
		KeyEpoch:            7,
		ChainGID:            chainGID,
		Kind:                kind,
		Payload:             payload,
		CreatedAtUnixMs:     received.UnixMilli(),
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(intent.IntentID),
		AccountID:   testAccountID(),
		KeyEpoch:    7,
		Kind:        kind,
		ChainGID:    chainGID,
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: intent.Canonical(),
		IntentHash:  intent.Hash(),
		ReceivedAt:  received,
		ExpiresAt:   time.UnixMilli(intent.ExpiresAtUnixMs).UTC(),
		CreatedAt:   received,
		UpdatedAt:   received,
	}
}

// An input whose ScriptPubKey is another account's is refused by the family
// itself, and the refusal is RECORDED rather than rolled back:
// the row is stored terminally under INTENT_INVALID, with its own
// transaction_refused entry, and the caller is answered from what was stored.
// No manager will ever see it -- a refused intent carries no decision and
// reaches no attempt.
func TestAnnounceRefusesABitcoinSpendingAnotherAccountsInput(t *testing.T) {
	t.Parallel()

	foreign, err := hex.DecodeString("0014" + strings.Repeat("cd", 20))
	require.NoError(t, err)

	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: []bitcoin.Input{
			{TxID: strings.Repeat("a", 64), Vout: 0, Amount: 150_000, ScriptPubKey: foreign, Sequence: 0},
		},
		To:     "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
		Amount: 100_000,
	})
	require.NoError(t, err)

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: familyAccount(protocol.AddressFormatP2WPKHTestnet)},
		Chains:   realFamilySet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	candidate := familyCandidate(t, "bip122:00000000da84f2bafbbc53dee25a72ae",
		bitcoin.ActionTransfer.Kind(), payload)

	_, err = announcements.Announce(t.Context(), candidate)
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid,
		"the refusal is not answered as the invalid-intent class the worker maps to INTENT_INVALID")

	stored := repo.item
	require.NotNil(t, stored, "a refused intent was not recorded")
	require.Equal(t, transactiondomain.StateFailed, stored.State)
	require.Equal(t, transactiondomain.ReasonIntentInvalid, stored.FailureCode.Val)
	require.True(t, stored.RefusedAtIngress())
	require.Nil(t, stored.Decision, "a refused intent carries a decision")
	require.Empty(t, stored.View.Body, "a refused intent carries a view the family never produced")
	require.Empty(t, stored.View.Digests, "a refused intent carries digests no plan produced")

	require.Equal(t, 1, repo.insertCalls, "the refusal is one write, and the insert is it")
	require.Len(t, auditor.appends, 1, "the refusal recorded no evidence")
	require.Equal(t, audit.EventTypeTransactionRefused, auditor.appends[0].eventType)
	require.Equal(t, candidate.IntentHash, auditor.appends[0].payloadHash)

	// The redelivery every hostile Hub gets for free: the same control again.
	// It is answered from the row -- the family is not asked to judge the
	// same bytes a second time, nothing is written, and the evidence chain
	// does not grow.
	_, err = announcements.Announce(
		t.Context(), familyCandidate(t, "bip122:00000000da84f2bafbbc53dee25a72ae",
			bitcoin.ActionTransfer.Kind(), payload))
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid)

	require.Equal(t, 1, repo.insertCalls, "a redelivery of a refused intent was inserted again")
	require.Equal(t, stored, repo.item, "a redelivery of a refused intent rewrote the record")
	require.Len(t, auditor.appends, 1, "a redelivery of a refused intent grew the evidence chain")
}

func TestAnnounceRefusesMalformedTronActions(t *testing.T) {
	t.Parallel()
	for _, mismatch := range []bool{true, false} {
		name := "family rejected zero amount"
		if mismatch {
			name = "wrapper payload mismatch"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := tron.TransferParams{
				To: "TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe", Amount: 25000000,
				RefBlockBytes: []byte{1, 2}, RefBlockHash: []byte{3, 4, 5, 6, 7, 8, 9, 10},
				TimestampUnixMs:  testNow().Add(-time.Hour).UnixMilli(),
				ExpirationUnixMs: testNow().Add(time.Hour).UnixMilli(),
			}
			if !mismatch {
				p.Amount = 0
			}
			intent, err := tron.NewIntent("tron:3448148188", p)
			require.NoError(t, err)
			if mismatch {
				intent.Kind = tron.ActionStake.Kind()
			}
			manager := &testManager{}
			repo := &testRepository{manager: manager}
			auditor := &testAuditor{manager: manager}
			announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
				Manager:  manager,
				Repo:     repo,
				Attempts: nil,
				Accounts: &testAccounts{value: familyAccount(protocol.AddressFormatTron)},
				Chains:   realFamilySet,
				Identity: nil,
				Auditor:  auditor,
				Now:      testNow,
			})
			candidate := familyCandidate(t, intent.ChainGID, intent.Kind, intent.Payload)
			_, err = announcements.Announce(t.Context(), candidate)
			require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid)
			stored := repo.item
			require.NotNil(t, stored)
			require.True(t, stored.RefusedAtIngress())
			require.Equal(t, transactiondomain.StateFailed, stored.State)
			require.Equal(t, transactiondomain.ReasonIntentInvalid, stored.FailureCode.Val)
			require.Nil(t, stored.Decision)
			require.Empty(t, stored.View.Body)
			require.Empty(t, stored.View.Digests)
			require.Len(t, auditor.appends, 1)
			require.Equal(t, audit.EventTypeTransactionRefused, auditor.appends[0].eventType)
			_, err = announcements.Announce(
				t.Context(),
				familyCandidate(t, intent.ChainGID, intent.Kind, intent.Payload),
			)
			require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid)
			require.Equal(t, 1, repo.insertCalls)
			require.Equal(t, stored, repo.item)
			require.Len(t, auditor.appends, 1)
		})
	}
}
