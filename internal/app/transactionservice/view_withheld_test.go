//nolint:testpackage // exercises the unexported Announcements.viewIntent over a hand-built Announcements, to pin which fields a withheld account's view omits.
package transactionservice

import (
	"context"
	"strings"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// withheldHostilePayload is the payload marker the stub family's refusal
// quotes. A family's error message is written to be read by a developer and
// renders the input it refused -- chain/evm quotes the recipient with %q --
// so the marker stands for the Hub-chosen bytes a rendered cause would print.
const withheldHostilePayload = "HOSTILE-PAYLOAD-CHOSEN-BY-THE-HUB"

// withheldAccountID is the account the withheld fixtures are about.
func withheldAccountID() ids.AccountID {
	return ids.AccountID(uuid.MustParse("77777777-7777-4777-8777-777777777777"))
}

// TestFamilyRefusalCauseIsWithheld: errors.Is keeps every sentinel while the
// rendered text carries the class only -- the family's message quotes the
// payload it refused.
//
// The stub family refuses the view the way the real ones refuse a foreign
// input: chain.ErrInputForeign wrapped around text that names the payload.
// The wrapper the view step puts on the cause must keep the class reachable
// for errors.Is -- the receive step's InvalidIntent judgement and the
// worker's INTENT_INVALID resolution both run over this chain -- without
// letting the refused payload into any Error() text a log could render.
func TestFamilyRefusalCauseIsWithheld(t *testing.T) {
	t.Parallel()

	announcements := &Announcements{
		accounts: &withheldAccounts{value: withheldAccount()},
		//nolint:exhaustive // the fixture account's format resolves to EVM alone.
		chains: chain.Set{
			protocol.FamilyEVM: withheldFamily{},
		},
	}

	intent := withheldIntent()
	candidate := &transactiondomain.Transaction{AccountID: withheldAccountID()}

	err := announcements.viewIntent(t.Context(), candidate, intent)

	require.ErrorIs(t, err, errorz.TransactionIntentRefused)
	require.ErrorIs(t, err, chain.ErrInputForeign)
	require.True(t, transactiondomain.InvalidIntent(err),
		"the withheld cause stopped being classified, so the refusal is no longer recorded terminal")
	require.Equal(t, "chain.input_foreign", transactiondomain.InvalidIntentClass(err))
	require.NotContains(t, err.Error(), withheldHostilePayload)
}

// withheldFamily refuses to view everything it is handed, with the seam's
// own foreign-input sentinel under text quoting the payload. Restated here
// rather than reused from view_test.go because that fixture belongs to the
// external suite; the refusal it answers is the same shape.
type withheldFamily struct{}

func (withheldFamily) ID() protocol.Family { return protocol.FamilyEVM }

func (withheldFamily) Actions() []protocol.IntentKind { return nil }

func (withheldFamily) Networks(protocol.AddressFormat) (chain.NetworkSet, bool) {
	return chain.NetworkSet{Namespace: "solana", References: []string{"devnet"}}, true
}

func (withheldFamily) View(chain.Account, chain.Intent) (chain.View, error) {
	return chain.View{}, werr.Wrapf(
		chain.ErrInputForeign,
		"the input paying %q is not this account's",
		withheldHostilePayload,
	)
}

func (withheldFamily) DeriveAddress(chain.Account) (string, error) {
	panic("not exercised — the view step makes no other call")
}

func (withheldFamily) NewIntent(string, chain.Params) (chain.Intent, error) {
	panic("not exercised — the view step makes no other call")
}

func (withheldFamily) Deadline(chain.Intent, int64) (int64, bool) {
	panic("not exercised — the view step makes no other call")
}

func (withheldFamily) Prepare(chain.Account, chain.Intent) (chain.SigningPlan, error) {
	panic("not exercised — the view step makes no other call")
}

func (withheldFamily) Assemble(chain.Intent, chain.SigningPlan, []chain.Signature) (chain.Assembled, error) {
	panic("not exercised — the view step makes no other call")
}

// withheldAccounts answers the one read the view step makes.
type withheldAccounts struct{ value *account.Account }

func (a *withheldAccounts) GetByAccountID(
	context.Context,
	ids.AccountID,
) (*account.Account, bool, error) {
	return a.value, a.value != nil, nil
}

func (*withheldAccounts) GetShareLock(context.Context, ids.AccountID) (*account.Account, bool, error) {
	panic("the view step takes no lock")
}

// withheldAccount is the active EVM account the intent names, carrying the
// curve's generator as its public key: a real key of the right shape, so the
// chain account the view step builds is refused by the stub family's View
// and not by the key check in front of it.
func withheldAccount() *account.Account {
	return &account.Account{
		AccountID:     withheldAccountID(),
		State:         account.StateActive,
		AddressFormat: protocol.AddressFormatEVM,
		Suite:         protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey:     withheldGeneratorPoint(),
	}
}

// withheldGeneratorPoint is secp256k1's generator in uncompressed SEC1 form —
// the same well-known point the external suite's generatorPoint carries; a
// public constant of the curve, restated here because an internal test file
// cannot read the external suite's fixture.
func withheldGeneratorPoint() []byte {
	return []byte{
		0x04,
		0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
		0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
		0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
		0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
	}
}

// withheldIntent is a structurally valid intent on the chain id the stub
// family's network set admits.
func withheldIntent() *artifacts.TransactionIntent {
	return &artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            uuid.MustParse("01993c3c-0000-7000-8000-000000000301"),
		AccountID:           withheldAccountID().UUID(),
		AccountManifestHash: "sha256:" + strings.Repeat("ab", 32),
		KeyEpoch:            5,
		ChainGID:            "solana:devnet",
		Kind:                "transfer",
		Payload:             []byte(withheldHostilePayload),
		CreatedAtUnixMs:     1759496400000,
		ExpiresAtUnixMs:     1759500000000,
	}
}

func (withheldFamily) DecodeParams(chain.Intent) (chain.Params, error) {
	panic("not exercised by view tests")
}
