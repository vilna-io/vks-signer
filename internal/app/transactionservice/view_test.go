package transactionservice_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// viewBody is the JSON body viewFamily below answers with: a body in the
// shape the signer contract declares, so the fixture exercises what the
// column actually stores rather than an arbitrary blob.
const viewBody = `{"family":"evm","action":{"kind":"transfer",` +
	`"chain_id":"11155111","payment":null,"event":null,"built":null}}`

// viewFamily is a stand-in chain family. The view step is the chain seam's
// consumer, not its implementor, and a fake keeps this package's tests off
// every adapter and its payload grammar. It is keyed under EVM — the family
// of the fixture account's own address format — because the seam's one
// resolver reads the family off the ACCOUNT now, not off the chain id: a set
// that did not carry EVM would refuse the viewed account before any of these
// tests ran.
//
// Every method except View, Actions and Networks panics: the view step makes
// no other call, and a silent zero answer from an unexercised method would
// pass for a result.
type viewFamily struct{}

func (viewFamily) ID() protocol.Family { return protocol.FamilyEVM }

func (viewFamily) Actions() []protocol.IntentKind {
	return []protocol.IntentKind{evm.ActionTransfer.Kind()}
}

func (viewFamily) View(chain.Account, chain.Intent) (chain.View, error) {
	return chain.View{
		Kind:    evm.ActionTransfer.Kind(),
		Form:    chain.FormTransaction,
		Digests: [][]byte{{0x01, 0x02}, {0x03, 0x04}},
		Body:    []byte(viewBody),
	}, nil
}

// Networks is the one method beside View the view step calls, and its three
// answers are what let a test drive every branch of the account/chain-id
// rule. AddressFormatEVM is what the viewed account carries and admits this
// fake's own solana:devnet; AddressFormatTron admits only solana:mainnet, the
// shape of an account handed a chain its format does not serve; anything else
// is a format this family serves no network set for.
func (viewFamily) Networks(format protocol.AddressFormat) (chain.NetworkSet, bool) {
	// An if-ladder rather than a switch: a switch over an address format is
	// held to the whole thirteen-value vocabulary, and this fake answers for
	// three of them on purpose.
	if format == protocol.AddressFormatEVM {
		return chain.NetworkSet{Namespace: "solana", References: []string{"devnet"}}, true
	}

	if format == protocol.AddressFormatTron {
		return chain.NetworkSet{Namespace: "solana", References: []string{"mainnet"}}, true
	}

	return chain.NetworkSet{Namespace: "", References: nil}, false
}

func (viewFamily) DeriveAddress(chain.Account) (string, error) {
	panic("not exercised — the view step makes no other call")
}

func (viewFamily) NewIntent(string, chain.Params) (chain.Intent, error) {
	panic("not exercised — the view step makes no other call")
}

func (viewFamily) Deadline(chain.Intent, int64) (int64, bool) {
	panic("not exercised — the view step makes no other call")
}

func (viewFamily) Prepare(chain.Account, chain.Intent) (chain.SigningPlan, error) {
	panic("not exercised — the view step makes no other call")
}

func (viewFamily) Assemble(chain.Intent, chain.SigningPlan, []chain.Signature) (chain.Assembled, error) {
	panic("not exercised — the view step makes no other call")
}

// refusingViewFamily serves the fixture account's own format and refuses to
// view what it is handed, with the sentinel every family gives an intent it
// cannot build: chain.ErrIntentInvalid. It is what proves the refusal is
// RECORDED rather than merely answered — the row is inserted, failed and read
// back, exactly as an ingress refusal is.
type refusingViewFamily struct{ viewFamily }

func (refusingViewFamily) View(chain.Account, chain.Intent) (chain.View, error) {
	return chain.View{}, werr.Wrapf(chain.ErrIntentInvalid, "this fixture views nothing")
}

// refusingFamily is the family that serves NOTHING: present in the set, so
// resolution reaches it, and answering false for every format's network set —
// the shape of a family a process carries but that can found no account yet.
type refusingFamily struct{}

func (refusingFamily) ID() protocol.Family { return protocol.FamilySolana }

func (refusingFamily) Networks(protocol.AddressFormat) (chain.NetworkSet, bool) {
	return chain.NetworkSet{Namespace: "", References: nil}, false
}

func (refusingFamily) Actions() []protocol.IntentKind {
	panic("not exercised — the view step refuses before it views")
}

func (refusingFamily) View(chain.Account, chain.Intent) (chain.View, error) {
	panic("not exercised — the view step refuses before it views")
}

func (refusingFamily) DeriveAddress(chain.Account) (string, error) {
	panic("not exercised — the view step refuses before it views")
}

func (refusingFamily) NewIntent(string, chain.Params) (chain.Intent, error) {
	panic("not exercised — the view step refuses before it views")
}

func (refusingFamily) Deadline(chain.Intent, int64) (int64, bool) {
	panic("not exercised — the view step refuses before it views")
}

func (refusingFamily) Prepare(chain.Account, chain.Intent) (chain.SigningPlan, error) {
	panic("not exercised — the view step refuses before it views")
}

func (refusingFamily) Assemble(chain.Intent, chain.SigningPlan, []chain.Signature) (chain.Assembled, error) {
	panic("not exercised — the view step refuses before it views")
}

// viewSet is the set every announce test in this package hands the service.
// EVM covers the fixture account's format; solana is present as the refusing
// family so a Solana-format account resolves to A family — and is refused by
// that family's own empty network set — rather than to no family at all.
//
//nolint:exhaustive,gochecknoglobals // deliberately partial (tron, bitcoin absent so the absent-family branch resolves; solana is the refusing family) and a fixture shared by every constructor in this suite.
var viewSet = chain.Set{
	protocol.FamilyEVM:    viewFamily{},
	protocol.FamilySolana: refusingFamily{},
}

// refusingViewSet is viewSet with the EVM slot filled by the family that
// refuses to view: the fixture account resolves exactly as it always does,
// and the refusal comes from View itself rather than from resolution.
//
//nolint:exhaustive,gochecknoglobals // the same deliberately partial fixture as viewSet, with the one family under test swapped.
var refusingViewSet = chain.Set{
	protocol.FamilyEVM:    refusingViewFamily{},
	protocol.FamilySolana: refusingFamily{},
}

// An announced intent is stored WITH the view its chain family computed: the
// manager reads the payload through that view, so a row stored without one is
// a row the surface cannot honestly show. All four fields travel — the kind
// and the form the family stated, the plan's digests in plan order, and the
// family's own JSON body byte for byte.
func TestAnnounceStoresTheFamilyView(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   viewSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	stored, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)

	require.Equal(t, transactiondomain.StoredView{
		Kind:    evm.ActionTransfer.Kind(),
		Form:    chain.FormTransaction,
		Digests: [][]byte{{0x01, 0x02}, {0x03, 0x04}},
		Body:    []byte(viewBody),
	}, stored.View, "the stored row does not carry the family's view")

	require.Equal(t, 1, repo.insertCalls)
	require.Len(t, auditor.appends, 1, "a viewed intent recorded no reception")
}

// A family that refuses to view an intent it cannot build is the
// invalid-intent class, and the class is RECORDED rather than merely
// answered: the row is inserted, moved to failed under intent_invalid and
// read back, so a redelivery of the same bytes is answered from the row and
// never asks the family to judge it again.
func TestAnnounceRefusesWhenViewRefuses(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   refusingViewSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	_, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid,
		"a refused view did not answer the invalid-intent class")
	require.NotErrorIs(t, err, chain.ErrIntentInvalid,
		"the caller's answer is built from the row, so the family's cause does not ride on it")

	stored, readErr := repo.GetByIntentID(t.Context(), pendingTransaction(t).IntentID)
	require.NoError(t, readErr)
	require.NotNil(t, stored, "a refused view stored no row")
	require.Equal(t, transactiondomain.StateFailed, stored.State,
		"a refused view left the row decidable")
	require.True(t, stored.FailureCode.Valid)
	require.Equal(t, transactiondomain.ReasonIntentInvalid, stored.FailureCode.Val)

	require.Len(t, auditor.appends, 1, "a recorded refusal appended no evidence")
}

// An intent naming an account this signer never admitted is refused BEFORE
// the insert, with a typed refusal rather than the foreign key's storage
// error: the schema would refuse the row anyway, but nothing downstream could
// say WHY, and the worker would redeliver a 500 forever.
func TestAnnounceRefusesAnIntentForAnAccountThisSignerNeverHeld(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{},
		Chains:   viewSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	_, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.ErrorIs(t, err, errorz.TransactionIntentRefused)

	require.Equal(t, 0, repo.insertCalls, "an unviewable intent was stored")
	require.Empty(t, auditor.appends, "an unviewable intent recorded evidence")
}

// A chain id no family serves is refused on its own: the resolver reads the
// family off the account's address format, so a format whose family the
// process's set does not carry is the input naming a chain nobody can render —
// not this signer's failure to try.
//
// vks-core's own TransactionIntent.Validate answers the unknown NAMESPACE
// first, so that case arrives as the general intent refusal rather than the
// chain-id one; a format whose FAMILY the set lacks is what reaches this
// service's own branch. viewSet carries EVM only, so a Tron-format account
// is the case as this package meets it.
func TestAnnounceRefusesAChainIDNoFamilyServes(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		chainGID string
		bend     func(*account.Account)
		sentinel error
	}{
		"a namespace no family declares": {
			chainGID: "nochain:1", sentinel: errorz.TransactionIntentRefused,
		},
		"a family this set does not carry": {
			chainGID: "tron:3448148188",
			bend:     func(owner *account.Account) { owner.AddressFormat = protocol.AddressFormatTron },
			sentinel: errorz.TransactionChainGIDUnsupported,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager}
			auditor := &testAuditor{manager: manager}

			owner := describedAccount()
			if tc.bend != nil {
				tc.bend(owner)
			}

			announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
				Manager:  manager,
				Repo:     repo,
				Attempts: nil,
				Accounts: &testAccounts{value: owner},
				Chains:   viewSet,
				Identity: nil,
				Auditor:  auditor,
				Now:      testNow,
			})

			candidate := pendingTransaction(t)
			candidate.ChainGID = tc.chainGID

			// The row and the bytes must agree: the reconciliation refuses a
			// drifted pair before the chain is ever resolved, and this case is
			// about the chain id itself.
			intent := pendingIntent(t)
			intent.ChainGID = tc.chainGID
			candidate.IntentBytes = intent.Canonical()
			candidate.IntentHash = intent.Hash()

			_, err := announcements.Announce(t.Context(), candidate)
			require.ErrorIs(t, err, tc.sentinel)

			require.Equal(t, 0, repo.insertCalls, "an intent no family serves was stored")
			require.Empty(t, auditor.appends)
		})
	}
}

// A chain id outside the network set the ACCOUNT's address format admits is
// refused, and it is refused HERE rather than left to the hub's own check of
// the same rule. A mainnet account handed a testnet chain
// id is exactly the mistake that costs money, and the account is what decides.
func TestAnnounceRefusesAChainOutsideTheAccountsNetworkSet(t *testing.T) {
	t.Parallel()

	// The bent candidate names solana:mainnet on both the row and the signed
	// bytes, so the reconciliation passes it on and the network set is the one
	// thing that refuses it.
	bendChainToMainnet := func(candidate *transactiondomain.Transaction) {
		intent := pendingIntent(t)
		intent.ChainGID = "solana:mainnet"
		candidate.ChainGID = "solana:mainnet"
		candidate.IntentBytes = intent.Canonical()
		candidate.IntentHash = intent.Hash()
	}

	// solanaOwner is an account of the refusing family's own format — a real
	// Ed25519 key, because the describe step builds chain.Account from the
	// format and the key before it resolves, and a key of another suite would
	// be refused a step earlier as malformed rather than as unserved.
	solanaOwner := func(t *testing.T) *account.Account {
		t.Helper()

		public, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)

		owner := describedAccount()
		owner.AddressFormat = protocol.AddressFormatSolana
		owner.Suite = protocol.SuiteCBMPCEddsaMPACv1
		owner.PublicKey = public

		return owner
	}

	cases := map[string]struct {
		owner func(*testing.T) *account.Account
		chain func(*transactiondomain.Transaction)
	}{
		// The fake family admits only solana:devnet for the EVM format, and
		// this candidate is on solana:mainnet.
		"a network the format does not admit": {chain: bendChainToMainnet},
		// And a format whose family serves no network set at all.
		"a format with no network set": {owner: solanaOwner},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager}
			auditor := &testAuditor{manager: manager}

			owner := describedAccount()
			if tc.owner != nil {
				owner = tc.owner(t)
			}

			announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
				Manager:  manager,
				Repo:     repo,
				Attempts: nil,
				Accounts: &testAccounts{value: owner},
				Chains:   viewSet,
				Identity: nil,
				Auditor:  auditor,
				Now:      testNow,
			})

			candidate := pendingTransaction(t)
			if tc.chain != nil {
				tc.chain(candidate)
			}

			_, err := announcements.Announce(t.Context(), candidate)
			require.ErrorIs(t, err, errorz.TransactionChainGIDUnsupported)

			require.Equal(t, 0, repo.insertCalls, "an intent off the account's networks was stored")
			require.Empty(t, auditor.appends)
		})
	}

	// The account whose format DOES admit the fixture's chain still stores.
	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   viewSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	_, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err, "an intent on a network the account admits was refused")
	require.Equal(t, 1, repo.insertCalls)
}

// The row's columns and the canonical intent are two statements the hub
// composes separately and can make disagree in one frame. Every axis the row
// duplicates is reconciled before anything is viewed or stored.
//
// The two shapes that cost the most are in the table: a chain id the manager
// reads that is not the one the signature will be computed for, and a window
// the manager reads as open over an intent that has already lapsed.
func TestAnnounceRefusesARowThatContradictsItsSignedIntent(t *testing.T) {
	t.Parallel()

	for name, drift := range map[string]func(*transactiondomain.Transaction){
		"the row names another intent id": func(c *transactiondomain.Transaction) {
			c.IntentID = ids.IntentID(uuid.MustParse("01993c3c-0000-7000-8000-0000000002ff"))
		},
		"the row names another account": func(c *transactiondomain.Transaction) {
			c.AccountID = ids.AccountID(uuid.MustParse("01993c3c-0000-7000-8000-0000000001ff"))
		},
		"the row names another key epoch": func(c *transactiondomain.Transaction) { c.KeyEpoch = 6 },
		"the row names another kind": func(c *transactiondomain.Transaction) {
			c.Kind = evm.ActionERC20Transfer.Kind()
		},
		"the row names another chain": func(c *transactiondomain.Transaction) {
			c.ChainGID = "solana:mainnet"
		},
		"the row claims a later window": func(c *transactiondomain.Transaction) {
			c.ExpiresAt = c.ExpiresAt.Add(24 * time.Hour)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager}
			auditor := &testAuditor{manager: manager}
			announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
				Manager:  manager,
				Repo:     repo,
				Attempts: nil,
				Accounts: &testAccounts{value: describedAccount()},
				Chains:   viewSet,
				Identity: nil,
				Auditor:  auditor,
				Now:      testNow,
			})

			candidate := pendingTransaction(t)
			drift(candidate)

			_, err := announcements.Announce(t.Context(), candidate)
			require.ErrorIs(t, err, errorz.TransactionIntentRefused)
			require.ErrorIs(t, err, transactiondomain.ErrImmutableMismatch)

			require.Equal(t, 0, repo.insertCalls, "a row contradicting its own intent was stored")
			require.Empty(t, auditor.appends)
		})
	}
}

// Reject overlong kinds before storage, with no row written. A database-only
// bound would turn a permanent input defect into a retryable insert failure.
// Use the same byte limit at ingress and in the column.
func TestAnnounceRefusesAKindLongerThanTheColumnThatStoresIt(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   viewSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	oversized := protocol.IntentKind(strings.Repeat("w", transactiondomain.MaxKindLength+1))

	candidate := pendingTransaction(t)
	intent := pendingIntent(t)
	intent.Kind = oversized
	candidate.Kind = oversized
	candidate.IntentBytes = intent.Canonical()
	candidate.IntentHash = intent.Hash()

	// The canon admits it: the kind is a non-empty string and nothing more,
	// which is why this door has to exist at all.
	require.NoError(t, intent.Validate())

	_, err := announcements.Announce(t.Context(), candidate)
	require.ErrorIs(t, err, errorz.TransactionIntentRefused)

	require.Equal(t, 0, repo.insertCalls, "an unstorable kind reached the insert")
	require.Empty(t, auditor.appends)

	// The kind one character shorter is stored, so the refusal above is the
	// bound and not the string.
	accepted := protocol.IntentKind(strings.Repeat("w", transactiondomain.MaxKindLength))
	intent = pendingIntent(t)
	intent.Kind = accepted
	candidate = pendingTransaction(t)
	candidate.Kind = accepted
	candidate.IntentBytes = intent.Canonical()
	candidate.IntentHash = intent.Hash()

	_, err = announcements.Announce(t.Context(), candidate)
	require.NoError(t, err, "a kind at the bound was refused by the door")
	require.Equal(t, 1, repo.insertCalls, "a kind at the bound was not stored")

	// The unit is BYTES, the same unit migration 000006 counts in
	// (octet_length). MaxKindLength two-byte runes is twice the bound, and the
	// door refuses it exactly as the column does: a door counting characters
	// against a column counting bytes would hand the column a string it cannot
	// hold, which is the failed INSERT this whole guard exists to prevent.
	multibyte := protocol.IntentKind(strings.Repeat("\u00e9", transactiondomain.MaxKindLength))
	require.Len(t, multibyte, 2*transactiondomain.MaxKindLength,
		"this fixture is meant to be at the bound in characters and past it in bytes")

	intent = pendingIntent(t)
	intent.Kind = multibyte
	candidate = pendingTransaction(t)
	candidate.Kind = multibyte
	candidate.IntentBytes = intent.Canonical()
	candidate.IntentHash = intent.Hash()

	_, err = announcements.Announce(t.Context(), candidate)
	require.ErrorIs(t, err, transactiondomain.ErrUnstorableKind,
		"the door counted characters where the column counts bytes")
	require.Equal(t, 1, repo.insertCalls, "a kind past the byte bound reached the insert")
}

// A canonical intent vks-core itself refuses never reaches the family: the
// comparison above is only meaningful against an intent that is well formed,
// and a malformed one would have it compare two arbitrary values.
func TestAnnounceRefusesAMalformedCanonicalIntent(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   viewSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	intent := pendingIntent(t)
	intent.ExpiresAtUnixMs = intent.CreatedAtUnixMs // the window inverts

	candidate := pendingTransaction(t)
	candidate.IntentBytes = intent.Canonical()
	candidate.IntentHash = intent.Hash()
	candidate.ExpiresAt = time.UnixMilli(intent.ExpiresAtUnixMs).UTC()

	_, err := announcements.Announce(t.Context(), candidate)
	require.ErrorIs(t, err, errorz.TransactionIntentRefused)

	require.Equal(t, 0, repo.insertCalls)
	require.Empty(t, auditor.appends)
}

func (viewFamily) DecodeParams(chain.Intent) (chain.Params, error) {
	panic("not exercised by view tests")
}

func (refusingFamily) DecodeParams(chain.Intent) (chain.Params, error) {
	panic("not exercised by view tests")
}
