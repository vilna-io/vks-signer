package backupservice_test

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// Backup rounds of an account whose transfer reached its final certificate,
// over the real services of each node of a transfer world: every node has a
// database of its own, the real library and its own custodian, and its
// rounds take a round start's certificate through its own switch.

// finalRound is a transfer world whose try reached its final certificate:
// every holder of the target accepted the draft, the kept holders still
// stand on the account's first certificate and keep it as history, and the
// new holder holds the share it restored attested. No node has switched.
type finalRound struct {
	world       *transfertest.World
	restoration transfertest.Restoration
	first       *artifacts.AccountCertificate
	final       *artifacts.AccountCertificate
}

func newFinalRound(t *testing.T) finalRound {
	t.Helper()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	restoration := world.RestoreSeat(t, world.Parties[len(world.Parties)-1])
	final := world.Complete(t, world.Draft(t, world.Test(t, restoration)))

	return finalRound{world: world, restoration: restoration, first: world.Account.Certificate, final: final}
}

// startCarrying is the start of a fresh round under the current version
// carrying certificate.
func (f finalRound) startCarrying(t *testing.T, certificate *artifacts.AccountCertificate) pairing.BackupFrame {
	t.Helper()

	frame := f.world.RoundStart(t)
	frame.Certificate = transfertest.CertificateFrame(certificate)

	return frame
}

// start runs party's round start of frame as the signer process composes
// it.
func (f finalRound) start(t *testing.T, party *transfertest.Party, frame pairing.BackupFrame) backup.Outcome {
	t.Helper()

	outcome, err := f.world.Rounds(t, party).Start(t.Context(), frame)
	require.NoError(t, err)

	return outcome
}

// row is party's account row of the world's account; false when it holds
// none.
func (f finalRound) row(t *testing.T, party *transfertest.Party) (*account.Account, bool) {
	t.Helper()

	held, found, err := postgres.NewAccountRepo(party.Owner).GetByAccountID(t.Context(), f.world.Account.ID)
	require.NoError(t, err)

	return held, found
}

// requireOn checks that party's account row is active on certificate.
func (f finalRound) requireOn(t *testing.T, party *transfertest.Party, certificate *artifacts.AccountCertificate) {
	t.Helper()

	held, found := f.row(t, party)
	require.True(t, found, "party %s holds no account row", party.ID)
	require.Equal(t, account.StateActive, held.State)
	require.Equal(t, int64(certificate.KeyEpoch), held.KeyEpoch)
	require.Equal(t, null.From(certificate.Hash()), held.ActiveCertificateHash)
}

// round is the round of roundID party stored; false when it stores none.
func (f finalRound) round(t *testing.T, party *transfertest.Party, roundID ids.RoundID) (backup.Round, bool) {
	t.Helper()

	var (
		round backup.Round
		found bool
	)

	require.NoError(t, postgres.NewManager(party.Owner).DoConsistentRead(t.Context(),
		func(ctx context.Context) error {
			var err error

			round, found, err = postgres.NewBackupRepo(party.Owner).Round(ctx, f.world.Account.ID, roundID)

			return err
		}))

	return round, found
}

// newestRound is the round of the account party stored last.
func (f finalRound) newestRound(t *testing.T, party *transfertest.Party) backup.Round {
	t.Helper()

	var roundID ids.RoundID
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT round_id FROM backup_rounds WHERE account_id = $1 ORDER BY round_id DESC LIMIT 1",
		f.world.Account.ID.UUID()).Scan(&roundID))

	round, found := f.round(t, party, roundID)
	require.True(t, found)

	return round
}

// switchedEvents counts party's account_switched events.
func switchedEvents(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	var counted int
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT count(*) FROM audit_events WHERE event_type = 'account_switched'").Scan(&counted))

	return counted
}

// copySeat is the seat the copy answered names, signed by party.
func copySeat(t *testing.T, party *transfertest.Party, answered *backup.Signed) string {
	t.Helper()

	require.NotNil(t, answered, "party %s answered no copy", party.ID)

	copied, err := artifacts.DecodeShareBackup(answered.Canonical)
	require.NoError(t, err)
	require.Equal(t, party.ID.UUID(), copied.SignerID)

	return copied.Seat
}

// A node on the account's first certificate that holds no certificate the
// round's later one continues cannot take it: the switch leaves it where it
// stands, and the round, under a certificate other than its own active one,
// is refused as not current, with no round stored and nothing answered.
func TestARoundOfAnotherCertificateOfAHeldAccountIsNotAttested(t *testing.T) {
	t.Parallel()

	made := newFinalRound(t)
	kept := made.restoration.Kept[0]

	_, err := kept.Database.Owner.Exec(t.Context(),
		"DELETE FROM account_history WHERE account_id = $1 AND certificate_hash = $2",
		made.world.Account.ID.UUID(), made.first.Hash())
	require.NoError(t, err)

	frame := made.startCarrying(t, made.final)
	requireRefused(t, made.start(t, kept, frame), backup.RefusalCertificateNotCurrent)

	_, stored := made.round(t, kept, frame.RoundID)
	require.False(t, stored, "a round under a certificate the node does not stand on was stored")
	made.requireOn(t, kept, made.first)
	require.Zero(t, switchedEvents(t, kept))
}

// A node on the account's first certificate that keeps it as history and
// accepted the round's later certificate is switched by the round start,
// and the round is then judged under the later certificate: the node
// publishes its copy, stores the round under it and attests the copy.
func TestARoundStartCarriesTheNodeThroughTheSwitch(t *testing.T) {
	t.Parallel()

	made := newFinalRound(t)
	kept := made.restoration.Kept[0]

	frame := made.startCarrying(t, made.final)
	outcome := made.start(t, kept, frame)
	requirePublished(t, outcome)
	require.Equal(t, made.world.SeatOf(t, kept), copySeat(t, kept, outcome.Answer))

	made.requireOn(t, kept, made.final)
	require.Equal(t, 1, switchedEvents(t, kept))

	round, stored := made.round(t, kept, frame.RoundID)
	require.True(t, stored)
	require.Equal(t, made.final.Hash(), round.CertificateHash)

	attested, err := made.world.Rounds(t, kept).Verify(t.Context(), pairing.BackupFrame{
		Class: pairing.BackupClassShareBackups, AccountID: made.world.Account.ID, RoundID: frame.RoundID,
		VaultHash: made.world.Current.Hash(),
		Backups: []pairing.SignedArtifact{{
			Canonical: outcome.Answer.Canonical, IdentitySignature: outcome.Answer.IdentitySignature,
		}},
	})
	require.NoError(t, err)
	require.False(t, attested.Refused, "refused: %s", attested.Reason)
	require.NotNil(t, attested.Answer, "the node attested nothing")

	round, _ = made.round(t, kept, frame.RoundID)
	require.Equal(t, backup.RoundStateAttested, round.State)
	require.Equal(t, made.final.Hash(), round.CertificateHash)
}

// The new holder holds no account row and the share it restored attested:
// the round start of the final certificate inserts its account, and it
// publishes the copy of its seat.
func TestARoundStartCarriesTheNewHolderThroughTheSwitch(t *testing.T) {
	t.Parallel()

	made := newFinalRound(t)
	newcomer := made.restoration.New

	_, found := made.row(t, newcomer)
	require.False(t, found)

	frame := made.startCarrying(t, made.final)
	outcome := made.start(t, newcomer, frame)
	requirePublished(t, outcome)
	require.Equal(t, made.restoration.Seat, copySeat(t, newcomer, outcome.Answer))

	made.requireOn(t, newcomer, made.final)

	round, stored := made.round(t, newcomer, frame.RoundID)
	require.True(t, stored)
	require.Equal(t, made.final.Hash(), round.CertificateHash)
	require.Nil(t, round.CertificateFile, "a node that holds the account keeps no certificate file")
}

// nodeRows is a digest of every row of the tables a round start or the
// switch can write, by table: equal digests are equal rows, and no row's
// bytes are rendered, so a failure prints no sealed share.
func nodeRows(t *testing.T, party *transfertest.Party) map[string][]string {
	t.Helper()

	tables := []string{
		"accounts", "account_epochs", "key_material", "account_certificates", "account_history",
		"account_acceptances", "account_acceptance_counts", "restored_shares", "transfer_tries",
		"transfer_self_tests", "own_public_shares", "transactions", "audit_events",
		"backup_accounts", "backup_rounds", "backup_round_keys", "backup_copies", "backup_pins",
		"recovery_keys", "recovery_keys_seen",
	}
	digests := make(map[string][]string, len(tables))

	for _, table := range tables {
		rows, err := party.Database.Owner.Query(t.Context(),
			"SELECT md5(to_jsonb(row)::text) FROM "+table+" AS row ORDER BY 1")
		require.NoError(t, err)

		var digest []string

		for rows.Next() {
			var value string
			require.NoError(t, rows.Scan(&value))

			digest = append(digest, value)
		}

		require.NoError(t, rows.Err())
		rows.Close()

		digests[table] = digest
	}

	return digests
}

// A round start of an account the node holds that carries a certificate
// the node cannot place -- one of another account, one whose acceptance by
// the node is forged, one of a version off the node's chain -- goes through
// the real switch, which takes none of them: the round is refused as not
// current, nothing is answered, and no table the start or the switch writes
// changes. The cases run in turn on one node.
func TestARoundStartCarryingACertificateTheNodeCannotPlaceStoresNothing(t *testing.T) {
	t.Parallel()

	made := newFinalRound(t)
	kept := made.restoration.Kept[0]

	// altered is a copy of the final certificate changed by change.
	altered := func(change func(*artifacts.AccountCertificate)) *artifacts.AccountCertificate {
		copied, err := artifacts.DecodeAccountCertificateFile(made.final.EncodeFile())
		require.NoError(t, err)

		change(copied)

		return copied
	}

	forged := transfertest.CertificateFrame(made.final)
	forgedOwn := false

	for i, signed := range forged.Acceptances {
		acceptance, err := artifacts.DecodeCertificateAcceptance(signed.Canonical)
		require.NoError(t, err)

		if acceptance.SignerID == kept.ID.UUID() {
			signature := slices.Clone(signed.IdentitySignature)
			signature[0] ^= 0xff
			forged.Acceptances[i].IdentitySignature = signature
			forgedOwn = true
		}
	}

	require.True(t, forgedOwn, "the final certificate carries no acceptance by the node")

	cases := []struct {
		name        string
		certificate *pairing.CertificateFrame
	}{
		{"a certificate of another account", transfertest.CertificateFrame(altered(
			func(c *artifacts.AccountCertificate) { c.AccountID = uuid.Must(uuid.NewV7()) }))},
		{"a certificate with a forged acceptance by the node", forged},
		{"a certificate of a version off the node's chain", transfertest.CertificateFrame(altered(
			func(c *artifacts.AccountCertificate) { c.VaultHash = "sha256:" + strings.Repeat("e", 64) }))},
	}

	for _, tc := range cases {
		before := nodeRows(t, kept)

		frame := made.world.RoundStart(t)
		frame.Certificate = tc.certificate
		requireRefused(t, made.start(t, kept, frame), backup.RefusalCertificateNotCurrent)

		after := nodeRows(t, kept)
		for table, rows := range before {
			require.Equal(t, rows, after[table], "%s: the round start changed %s", tc.name, table)
		}

		made.requireOn(t, kept, made.first)
	}
}

// A round start without a certificate, and one that carries the node's
// active certificate, are judged under that certificate as before, and
// nothing is handed to the switch.
func TestARoundUnderTheActiveCertificateIsUnchanged(t *testing.T) {
	t.Parallel()

	live := newSwitching(t)
	live.switchAccount(t)

	switcher := backupservice.NewMockSwitcher(t)
	unswitched := func(p *backupservice.RoundsParams) { p.Switches = switcher }

	for name, certificate := range map[string]*pairing.CertificateFrame{
		"no certificate":         nil,
		"the active certificate": certificateFrame(live.next.Certificate),
	} {
		frame := live.frame(t)
		frame.Certificate = certificate
		requirePublished(t, live.start(t, frame, unswitched))

		round, found := live.storedRound(t, live.account.ID, frame.RoundID)
		require.True(t, found, name)
		require.Equal(t, live.next.Certificate.Hash(), round.CertificateHash, name)
		require.Nil(t, round.CertificateFile, name)
	}
}

// Whatever the switch answers, a round start is judged against the account
// row as the switch left it, exactly as without the call. Here the switch
// leaves every row alone: a node that holds the account on its first
// certificate refuses a round under a later one as not current and stores
// nothing, and a holder without the account takes part under a continuing
// certificate it verifies itself, storing the round with its file. The
// parent holds no database, so its subtests run in parallel.
func TestARoundIsJudgedAsWithoutTheSwitchWhateverItAnswers(t *testing.T) {
	t.Parallel()

	outcomes := append(transfer.SwitchOutcomeValues(), "moved")

	t.Run("a node that holds the account", func(t *testing.T) {
		t.Parallel()

		live := newSwitching(t)
		before := live.backupRows(t)

		for _, outcome := range outcomes {
			frame := live.frame(t)
			frame.Certificate = certificateFrame(live.next.Certificate)

			switcher := backupservice.NewMockSwitcher(t)
			switcher.EXPECT().Take(mock.Anything, live.account.ID, *frame.Certificate).
				Return(transfer.Switched{Outcome: outcome}, nil).Once()

			requireRefused(t, live.start(t, frame, func(p *backupservice.RoundsParams) { p.Switches = switcher }),
				backup.RefusalCertificateNotCurrent)
			require.Equal(t, before, live.backupRows(t), "a round was stored after %s", outcome)
		}
	})

	t.Run("a holder without the account", func(t *testing.T) {
		t.Parallel()

		live := newNewcomerWorld(t)
		continuing := backuptest.ContinuingAccount(
			t, live.others[:3], live.first, chains(), 1, live.account.Certificate.Hash())

		for _, outcome := range outcomes {
			frame := live.frame(t)
			frame.Certificate, frame.AccountID = certificateFrame(continuing.Certificate), continuing.ID

			switcher := backupservice.NewMockSwitcher(t)
			switcher.EXPECT().Take(mock.Anything, continuing.ID, *frame.Certificate).
				Return(transfer.Switched{Outcome: outcome}, nil).Once()

			requireNoCopy(t, live.start(t, frame, func(p *backupservice.RoundsParams) { p.Switches = switcher }))

			round, found := live.storedRound(t, continuing.ID, frame.RoundID)
			require.True(t, found, "no round was stored after %s", outcome)
			require.Equal(t, continuing.Certificate.Hash(), round.CertificateHash)
			require.Equal(t, continuing.Certificate.EncodeFile(), round.CertificateFile)
		}
	})
}

// A holder seated in the round's version that joined at it and holds no
// earlier file of the account, nor any share or acceptance of it, keeps the
// round's certificate as history through the switch and takes part in the
// round without a copy, under the certificate it verified on its own. The
// fixture is the new holder with every row of the account's transfer
// removed: its try, its restored share, its acceptance with its count, and
// its history. It stands for a holder of the round's version that keeps
// nothing of the transfer to it: no share to carry into the account and no
// earlier file to check the certificate against.
func TestALaterJoinerVerifiesARoundsContinuingCertificate(t *testing.T) {
	t.Parallel()

	made := newFinalRound(t)
	joiner := made.restoration.New

	for _, table := range []string{
		"transfer_tries", "restored_shares", "account_acceptances", "account_acceptance_counts", "account_history",
	} {
		_, err := joiner.Database.Owner.Exec(t.Context(),
			"DELETE FROM "+table+" WHERE account_id = $1", made.world.Account.ID.UUID())
		require.NoError(t, err)
	}

	frame := made.startCarrying(t, made.final)
	requireNoCopy(t, made.start(t, joiner, frame))

	_, found := made.row(t, joiner)
	require.False(t, found, "the joiner holds an account row")

	history, found, err := postgres.NewHistoryRepo(joiner.Owner).ByHash(t.Context(), made.world.Account.ID,
		made.final.Hash())
	require.NoError(t, err)
	require.True(t, found, "the joiner keeps the round's certificate in no history row")
	require.Equal(t, made.final.EncodeFile(), history.File)

	round, stored := made.round(t, joiner, frame.RoundID)
	require.True(t, stored)
	require.Equal(t, made.final.Hash(), round.CertificateHash)
	require.Equal(t, made.final.EncodeFile(), round.CertificateFile)
}

// Start runs the switch as a unit of its own, committed before the round is
// judged: with the real switch, which refuses to run inside an open unit,
// the start switches the node, and the round is stored after the switch
// committed.
func TestTheSwitchIsNotNestedInTheRoundsUnit(t *testing.T) {
	t.Parallel()

	made := newFinalRound(t)
	kept := made.restoration.Kept[0]

	switcher := &committedSwitch{t: t, switches: made.world.Switches(t, kept), made: made, party: kept}
	params := made.world.RoundsParams(t, kept)
	params.Switches = switcher

	rounds, err := backupservice.NewRounds(params)
	require.NoError(t, err)

	frame := made.startCarrying(t, made.final)
	outcome, err := rounds.Start(t.Context(), frame)
	require.NoError(t, err)
	requirePublished(t, outcome)

	require.Equal(t, int32(1), switcher.calls.Load())
	require.True(t, switcher.committed.Load(), "the switch had not committed when it returned")
	require.False(t, switcher.roundBefore.Load(), "the round was stored before the switch")

	round, stored := made.round(t, kept, frame.RoundID)
	require.True(t, stored)
	require.Equal(t, made.final.Hash(), round.CertificateHash)
}

// The first round after the transfer, run by every holder of the target
// through its own services with the final certificate on its start, takes
// every holder through the switch and is confirmed by all of them under
// the final certificate, with a copy of every seat of the target, the new
// holder's included.
func TestTheFirstRoundAfterTheSwitchConfirmsForEveryHolder(t *testing.T) {
	t.Parallel()

	made := newFinalRound(t)
	made.world.Account.Certificate = made.final
	made.world.Round(t)

	seats := make([]string, 0, len(made.world.Current.Participants))
	for _, holder := range made.world.Holders() {
		seats = append(seats, made.world.SeatOf(t, holder))
	}

	slices.Sort(seats)

	for _, holder := range made.world.Holders() {
		made.requireOn(t, holder, made.final)

		round := made.newestRound(t, holder)
		require.Equal(t, backup.RoundStateConfirmed, round.State, "party %s", holder.ID)
		require.Equal(t, made.final.Hash(), round.CertificateHash, "party %s", holder.ID)

		var copies []backup.Copy

		require.NoError(t, postgres.NewManager(holder.Owner).DoConsistentRead(t.Context(),
			func(ctx context.Context) error {
				var err error

				copies, err = postgres.NewBackupRepo(holder.Owner).Copies(ctx, made.world.Account.ID, round.RoundID)

				return err
			}))

		copied := make([]string, 0, len(copies))
		for _, held := range copies {
			copied = append(copied, held.Seat)
		}

		slices.Sort(copied)
		require.Equal(t, seats, copied, "party %s does not hold a confirmed copy of every seat", holder.ID)
	}
}

// committedSwitch takes a certificate through the real switch and records,
// when the switch returns, whether another connection reads the account on
// the final certificate already, and whether the round was stored before.
// A failed read fails the test.
type committedSwitch struct {
	t        *testing.T
	switches *transferservice.Switches
	made     finalRound
	party    *transfertest.Party

	calls       atomic.Int32
	committed   atomic.Bool
	roundBefore atomic.Bool
}

func (s *committedSwitch) Take(
	ctx context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) (transfer.Switched, error) {
	s.calls.Add(1)

	switched, err := s.switches.Take(ctx, accountID, frame)

	var (
		keyEpoch int64
		rounds   int
	)

	readErr := s.party.Database.Owner.QueryRow(context.WithoutCancel(ctx),
		`SELECT a.key_epoch, (SELECT count(*) FROM backup_rounds r WHERE r.account_id = a.account_id
			AND r.certificate_hash = $2)
		FROM accounts a WHERE a.account_id = $1`, accountID.UUID(), s.made.final.Hash()).Scan(&keyEpoch, &rounds)
	require.NoError(s.t, readErr, "reading the account after the switch")
	s.committed.Store(keyEpoch == int64(s.made.final.KeyEpoch))
	s.roundBefore.Store(rounds > 0)

	return switched, err
}
