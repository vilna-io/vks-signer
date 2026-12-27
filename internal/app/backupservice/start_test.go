package backupservice_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// The step of a round start that hands the frame's certificate to the
// switch, over doubles of what Start reads before it judges the round: the
// node's identity, its account row, the switch, and a store of rounds whose
// first read, the judgement's first, fails with errJudged, so a start that
// went on to judge the round returns errJudged and one that stopped before
// it never does. A switch expected once and judged before it would be left
// uncalled.

var errJudged = errors.New("the round was judged")

// switchStep is Rounds composed over the doubles, for the account of
// accountID, which the node holds as held (nil: no row).
type switchStep struct {
	accountID ids.AccountID
	switcher  *backupservice.MockSwitcher
	rounds    *backupservice.Rounds
}

func newSwitchStep(t *testing.T, accountID ids.AccountID, held *account.Account) switchStep {
	t.Helper()

	switcher := backupservice.NewMockSwitcher(t)

	rounds, err := backupservice.NewRounds(backupservice.RoundsParams{
		Manager:   inlineManager{},
		Vaults:    struct{ backupservice.VaultLocker }{},
		Versions:  struct{ backupservice.Versions }{},
		Keys:      struct{ backupservice.KeyStore }{},
		Backups:   judgedBackups{},
		Copies:    struct{ backupservice.CopyStore }{},
		Results:   struct{ backupservice.ResultStore }{},
		Inventory: struct{ backupservice.InventoryStore }{},
		Accounts:  heldAccount{held: held},
		Library:   struct{ backupservice.Library }{},
		Custody:   struct{ backupservice.Custody }{},
		Signer:    selfSigner{id: ids.SignerID(uuid.Must(uuid.NewV7()))},
		Auditor:   struct{ backupservice.Auditor }{},
		Switches:  switcher,
		Chains:    chains(),
		Now:       time.Now,
	})
	require.NoError(t, err)

	return switchStep{accountID: accountID, switcher: switcher, rounds: rounds}
}

// start runs Start on a round start of the account carrying certificate,
// nil for none.
func (s switchStep) start(t *testing.T, certificate *pairing.CertificateFrame) (backup.Outcome, error) {
	t.Helper()

	return s.rounds.Start(t.Context(), pairing.BackupFrame{
		Class: pairing.BackupClassRoundStart, AccountID: s.accountID, RoundID: ids.RoundID(uuid.Must(uuid.NewV7())),
		Certificate: certificate,
	})
}

// expectTake has the switch answer certificate once with switched, err.
func (s switchStep) expectTake(certificate *pairing.CertificateFrame, switched transfer.Switched, err error) {
	s.switcher.EXPECT().Take(mock.Anything, s.accountID, *certificate).Return(switched, err).Once()
}

// certificateAt is a certificate of accountID at keyEpoch as a frame
// carries it: enough of one to decode, nothing that would verify.
func certificateAt(accountID ids.AccountID, keyEpoch uint64) *pairing.CertificateFrame {
	return &pairing.CertificateFrame{Canonical: (&artifacts.AccountCertificate{
		Version:         artifacts.AccountCertificateVersion2,
		AccountID:       accountID.UUID(),
		KeyEpoch:        keyEpoch,
		VaultManifest:   artifacts.VaultManifest{Version: artifacts.VaultManifestVersion2},
		AccountManifest: artifacts.AccountManifest{Version: artifacts.AccountManifestVersion, KeyEpoch: keyEpoch},
	}).Canonical()}
}

// rowOn is an account row of accountID in state at the key epoch of
// certificate, naming it as its active certificate.
func rowOn(
	t *testing.T, accountID ids.AccountID, state account.State, certificate *pairing.CertificateFrame,
) *account.Account {
	t.Helper()

	decoded, err := artifacts.DecodeAccountCertificate(certificate.Canonical)
	require.NoError(t, err)

	return &account.Account{
		AccountID: accountID, State: state, KeyEpoch: int64(decoded.KeyEpoch),
		ActiveCertificateHash: null.From(decoded.Hash()),
	}
}

// A round start that carries a certificate above key epoch 0 other than the
// active one of an active row is handed to the switch once, before the
// round is judged, and the round is judged after it whatever the switch
// answered. Start reads no outcome, so every outcome, one this build does
// not know included, runs for one row, and each other row runs with one.
func TestARoundStartHandsALaterCertificateToTheSwitchFirst(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	later := certificateAt(accountID, 1)

	cases := []struct {
		name     string
		held     *account.Account
		outcomes []transfer.SwitchOutcome
	}{
		{name: "no row", held: nil, outcomes: append(transfer.SwitchOutcomeValues(), "moved")},
		{
			name:     "an active row on another",
			held:     rowOn(t, accountID, account.StateActive, certificateAt(accountID, 0)),
			outcomes: []transfer.SwitchOutcome{transfer.SwitchOutcomeSwitched},
		},
		{
			name:     "a row that is not active",
			held:     rowOn(t, accountID, account.StateFailed, later),
			outcomes: []transfer.SwitchOutcome{transfer.SwitchOutcomeNotYet},
		},
		{
			name:     "an active row on a sibling",
			held:     rowOn(t, accountID, account.StateActive, certificateAt(accountID, 2)),
			outcomes: []transfer.SwitchOutcome{transfer.SwitchOutcomeHistory},
		},
	}

	for _, tc := range cases {
		for _, outcome := range tc.outcomes {
			t.Run(tc.name+", "+outcome.String(), func(t *testing.T) {
				t.Parallel()

				step := newSwitchStep(t, accountID, tc.held)
				step.expectTake(later, transfer.Switched{Outcome: outcome}, nil)

				_, err := step.start(t, later)
				require.ErrorIs(t, err, errJudged, "the round was not judged after the switch")
			})
		}
	}
}

// A failure of the switch is the node's own: it ends the start, and the
// round is neither judged nor stored.
func TestARoundStartEndsOnAFailureOfTheSwitch(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	later := certificateAt(accountID, 1)
	failed := errors.New("the switch failed")

	step := newSwitchStep(t, accountID, nil)
	step.expectTake(later, transfer.Switched{}, failed)

	_, err := step.start(t, later)
	require.ErrorIs(t, err, failed)
	require.NotErrorIs(t, err, errJudged, "the round was judged past the switch's failure")
}

// A round start with no certificate, with one at key epoch 0, with one that
// does not decode, or with the active certificate of the node's active row
// is judged without the switch.
func TestARoundStartThatCarriesNoLaterCertificateLeavesTheSwitchAlone(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	active := certificateAt(accountID, 1)
	held := rowOn(t, accountID, account.StateActive, active)

	for name, certificate := range map[string]*pairing.CertificateFrame{
		"no certificate":            nil,
		"a certificate at 0":        certificateAt(accountID, 0),
		"a certificate not decoded": {Canonical: []byte("not a certificate")},
		"the active certificate":    active,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := newSwitchStep(t, accountID, held).start(t, certificate)
			require.ErrorIs(t, err, errJudged)
		})
	}
}

// inlineManager runs every unit and read in the caller's context.
type inlineManager struct{}

func (inlineManager) DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error {
	return fn(ctx)
}

func (inlineManager) DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error {
	return fn(ctx)
}

// heldAccount answers the node's account row; nil holds none.
type heldAccount struct {
	backupservice.AccountReader

	held *account.Account
}

func (r heldAccount) GetByAccountID(context.Context, ids.AccountID) (*account.Account, bool, error) {
	return r.held, r.held != nil, nil
}

// judgedBackups fails the read a round's judgement starts with.
type judgedBackups struct{ backupservice.BackupStore }

func (judgedBackups) Round(context.Context, ids.AccountID, ids.RoundID) (backup.Round, bool, error) {
	return backup.Round{}, false, errJudged
}

// selfSigner names the node.
type selfSigner struct {
	backupservice.Signer

	id ids.SignerID
}

func (s selfSigner) Metadata(context.Context) (domainsigner.Identity, error) {
	return domainsigner.Identity{SignerID: s.id}, nil
}
