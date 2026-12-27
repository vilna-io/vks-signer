package announcementresponder_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The final certificates of a transfer through the worker, over the real
// services of each node of a transfer world: every node has a database of
// its own, the real library and its own custodian, and the worker is
// composed as a build that announces share restore composes it, as far as an
// account certificate frame takes it.

// transferWorker is party's worker as the signer process composes it for
// account certificate frames: the ceremonies, the history, the transfers and
// the switch over party's database under the signer process's role.
func transferWorker(
	t *testing.T, world *transfertest.World, party *transfertest.Party,
) *workersannouncementresponder.Worker {
	t.Helper()

	handle := party.Worker
	manager := postgres.NewManager(handle)
	auditChain := auditservice.NewChain(postgres.NewAuditEventRepo(handle), party.Custodian)
	now := func() time.Time { return time.Now().UTC() }

	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesParams{
		Manager:      accountservice.ProvideManager(manager),
		Outermost:    accountservice.ProvideOutermostManager(manager),
		Vaults:       accountservice.ProvideVaultLocker(postgres.NewVaultRepo(handle)),
		Acceptances:  accountservice.ProvideAcceptances(postgres.NewAcceptanceRepo(handle)),
		Accounts:     accountservice.ProvideAccounts(postgres.NewAccountRepo(handle)),
		Epochs:       accountservice.ProvideEpochs(postgres.NewEpochRepo(handle)),
		Attempts:     accountservice.ProvideAttempts(postgres.NewCeremonyAttemptRepo(handle)),
		Materials:    accountservice.ProvideMaterials(postgres.NewMaterialRepo(handle)),
		Certificates: accountservice.ProvideCertificates(postgres.NewCertificateRepo(handle)),
		Auditor:      accountservice.ProvideAuditAppender(auditChain),
		Identity:     accountservice.ProvideCertificateIdentity(party.Custodian),
		SelfTests:    accountservice.ProvideSelfTestLoss(postgres.NewSelfTestRepo(handle)),
		LeftBehind:   accountservice.ProvideSigningLeftBehind(postgres.NewTransactionRepo(handle)),
		Now:          now,
	})

	return workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		AcceptedVaults:   postgres.NewVaultVersionRepo(handle),
		Accounts:         workersannouncementresponder.ProvideAccounts(ceremonies),
		Ceremonies:       entrypoint.ProvideCeremonies(ceremonies),
		Evidence:         workersannouncementresponder.ProvideEvidence(auditservice.NewRecords(manager, auditChain)),
		Histories:        entrypoint.ProvideHistories(world.Histories(t, party)),
		Transfers:        entrypoint.ProvideTransfers(world.Transfers(t, party)),
		Switches:         entrypoint.ProvideSwitches(world.Switches(t, party)),
		Relay:            workersannouncementresponder.NewRelay(nil, nil, now),
		Chains:           transfertest.Chains(),
		Now:              now,
		RestoreAnnounced: true,
	})
}

// finalControl is the control frame the hub announces certificate in: its
// canonical bytes and every acceptance it carries.
func finalControl(certificate *artifacts.AccountCertificate) pairing.Control {
	frame := transfertest.CertificateFrame(certificate)

	return pairing.Control{
		Class: pairing.ControlAccountCertificate, Canonical: frame.Canonical, Acceptances: frame.Acceptances,
	}
}

// announced is worker's answer to certificate, announced on the control
// lane.
func announced(
	t *testing.T, worker *workersannouncementresponder.Worker, certificate *artifacts.AccountCertificate,
) *pairing.SignerFrame {
	t.Helper()

	frame, err := worker.Announce(t.Context(), finalControl(certificate), nil)
	require.NoError(t, err)

	return frame
}

// ownAcceptanceIn is party's acceptance in certificate, encoded as the node
// stores and answers it.
func ownAcceptanceIn(
	t *testing.T, certificate *artifacts.AccountCertificate, party *transfertest.Party,
) artifact.Signed {
	t.Helper()

	index := slices.IndexFunc(certificate.Acceptances, func(acceptance *artifacts.CertificateAcceptance) bool {
		return acceptance.SignerID == party.ID.UUID()
	})
	require.GreaterOrEqual(t, index, 0, "the certificate carries no acceptance of party %s", party.ID)

	own := certificate.Acceptances[index]

	return artifact.Signed{Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature}
}

// requireAcceptance checks that frame answers with acceptance.
func requireAcceptance(t *testing.T, frame *pairing.SignerFrame, acceptance artifact.Signed) {
	t.Helper()

	response := requireResponse(t, frame, pairing.ResponseCertificateAcceptance)
	require.Equal(t, acceptance.Canonical, response.Artifact.Canonical, "the answer is not the node's acceptance")
	require.Equal(t, acceptance.IdentitySignature, response.Artifact.IdentitySignature)
}

// heldAccount is party's account row of the world's account; false when it
// holds none.
func heldAccount(t *testing.T, world *transfertest.World, party *transfertest.Party) (*account.Account, bool) {
	t.Helper()

	held, found, err := postgres.NewAccountRepo(party.Owner).GetByAccountID(t.Context(), world.Account.ID)
	require.NoError(t, err)

	return held, found
}

// requireStandsOn checks that party's account row is active on certificate:
// its key epoch, manifest and hash, and its epoch and share at that key
// epoch active.
func requireStandsOn(
	t *testing.T, world *transfertest.World, party *transfertest.Party, certificate *artifacts.AccountCertificate,
) {
	t.Helper()

	held, found := heldAccount(t, world, party)
	require.True(t, found, "party %s holds no account row", party.ID)
	require.Equal(t, account.StateActive, held.State)
	require.Equal(t, int64(certificate.KeyEpoch), held.KeyEpoch)
	require.Equal(t, null.From(certificate.Hash()), held.ActiveCertificateHash)
	require.Equal(t, certificate.AccountManifest, held.Manifest)

	require.Equal(t, 1, rowsOf(t, party,
		"SELECT count(*) FROM account_epochs WHERE account_id = $1 AND key_epoch = $2 AND state = 'active'",
		world.Account.ID.UUID(), held.KeyEpoch), "the epoch of the key epoch is not active")
	require.Equal(t, 1, rowsOf(t, party,
		"SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch = $2 AND state = 'active'",
		world.Account.ID.UUID(), held.KeyEpoch), "the share of the key epoch is not active")
}

// rowsOf is the count query gives on party's database.
func rowsOf(t *testing.T, party *transfertest.Party, query string, args ...any) int {
	t.Helper()

	var counted int
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(), query, args...).Scan(&counted))

	return counted
}

// historyHolds reports whether party's history of the world's account holds
// certificate.
func historyHolds(
	t *testing.T, world *transfertest.World, party *transfertest.Party, certificate *artifacts.AccountCertificate,
) bool {
	t.Helper()

	_, found, err := postgres.NewHistoryRepo(party.Owner).ByHash(t.Context(), world.Account.ID, certificate.Hash())
	require.NoError(t, err)

	return found
}

// stateDigest is a digest of every row of the tables a final certificate
// can write, by table: equal digests are equal rows, and no row's bytes are
// rendered, so a failure prints no sealed share.
func stateDigest(t *testing.T, party *transfertest.Party) map[string][]string {
	t.Helper()

	tables := []string{
		"accounts", "account_epochs", "key_material", "own_public_shares", "account_certificates",
		"account_history", "account_acceptances", "account_acceptance_counts", "restored_shares",
		"transfer_tries", "transactions", "audit_events",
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

// transferred is a world whose account a newcomer's restore continued in a
// try at keyEpoch, every holder of the current version accepted the try's
// draft, and final is the certificate the hub made of it. kept keeps its
// seat.
type transferred struct {
	world       *transfertest.World
	restoration transfertest.Restoration
	final       *artifacts.AccountCertificate
	kept        *transfertest.Party
}

func newTransferred(t *testing.T, keyEpoch uint64) transferred {
	t.Helper()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	restoration := world.RestoreSeatAt(t, world.Parties[len(world.Parties)-1], keyEpoch)
	final := world.Complete(t, world.Draft(t, world.Test(t, restoration)))

	return transferred{world: world, restoration: restoration, final: final, kept: restoration.Kept[0]}
}

// later is the final certificate of a later try of tr's account at
// keyEpoch, of the same version and from the same base: a sibling of
// tr.final, which every holder accepted after it.
func (tr transferred) later(t *testing.T, keyEpoch uint64) *artifacts.AccountCertificate {
	t.Helper()

	later := tr.world.Later(tr.restoration, keyEpoch)

	return tr.world.Complete(t, tr.world.Draft(t, tr.world.Test(t, later)))
}

// After a node switched to the greater of two final certificates of one
// version, the lower one delivered after it is history: it is answered with
// nothing, kept in the history, and the account stays on the greater.
func TestALowerCertificateAfterTheSwitchIsHistory(t *testing.T) {
	t.Parallel()

	made := newTransferred(t, 1)
	greater := made.later(t, 2)
	worker := transferWorker(t, made.world, made.kept)

	requireAcceptance(t, announced(t, worker, greater), ownAcceptanceIn(t, greater, made.kept))
	requireStandsOn(t, made.world, made.kept, greater)

	require.Nil(t, announced(t, worker, made.final), "a lower certificate after the switch was answered")
	requireStandsOn(t, made.world, made.kept, greater)
	require.True(t, historyHolds(t, made.world, made.kept, made.final), "the lower certificate is not in the history")
}

// A final certificate several key epochs above the node's state that
// continues it switches the node: the key epochs it skips are none of the
// node's.
func TestACertificateThatSkipsAnEpochSwitches(t *testing.T) {
	t.Parallel()

	made := newTransferred(t, 3)
	worker := transferWorker(t, made.world, made.kept)

	requireAcceptance(t, announced(t, worker, made.final), ownAcceptanceIn(t, made.final, made.kept))
	requireStandsOn(t, made.world, made.kept, made.final)
	require.Equal(t, 2, rowsOf(t, made.kept, "SELECT count(*) FROM account_epochs WHERE account_id = $1",
		made.world.Account.ID.UUID()), "the switch wrote an epoch it skipped")
}

// The certificate the node switched to, delivered again, is answered from
// its certificate row with the same bytes, and nothing is written. The hub
// sends that frame again as the base of a next drafted try; it is answered
// the same way.
func TestTheCurrentCertificateAgainIsAnsweredFromItsRow(t *testing.T) {
	t.Parallel()

	made := newTransferred(t, 1)
	worker := transferWorker(t, made.world, made.kept)

	first := announced(t, worker, made.final)
	requireAcceptance(t, first, ownAcceptanceIn(t, made.final, made.kept))

	before := stateDigest(t, made.kept)

	require.Equal(t, first, announced(t, worker, made.final), "the repeat is not answered byte for byte")
	require.Equal(t, first, announced(t, transferWorker(t, made.world, made.kept), made.final),
		"the base of a next try is not answered byte for byte")
	require.Equal(t, before, stateDigest(t, made.kept), "a repeat wrote a row")
}

// A node outside the final certificate's version -- here one that joined in
// a later version and holds no account row -- keeps the certificate as the
// account's history and answers nothing; no account row is written.
func TestAFinalForAnAccountTheNodeDoesNotHoldIsKeptAsHistory(t *testing.T) {
	t.Parallel()

	made := newTransferred(t, 1)
	joiner := made.world.Replace(t, made.restoration.Kept[1])

	require.Nil(t, announced(t, transferWorker(t, made.world, joiner), made.final))
	require.True(t, historyHolds(t, made.world, joiner, made.final), "the final certificate is not in the history")

	_, found := heldAccount(t, made.world, joiner)
	require.False(t, found, "a node outside the version holds an account row")
}

// A seat's new holder holds no account row before its first certificate,
// which arrives as a final successor: the worker answers its own acceptance,
// and the account, epoch, share and certificate rows at the key epoch and
// the history row of the certificate are written. Without the certificate
// it continues in its history, nothing is stored and nothing is answered.
func TestANewHoldersFirstCertificateArrivesAsAFinalSuccessor(t *testing.T) {
	t.Parallel()

	t.Run("switched", func(t *testing.T) {
		t.Parallel()

		made := newTransferred(t, 1)
		newcomer := made.restoration.New

		_, found := heldAccount(t, made.world, newcomer)
		require.False(t, found)

		requireAcceptance(t, announced(t, transferWorker(t, made.world, newcomer), made.final),
			ownAcceptanceIn(t, made.final, newcomer))
		requireStandsOn(t, made.world, newcomer, made.final)
		require.Equal(t, 1, rowsOf(t, newcomer,
			"SELECT count(*) FROM account_certificates WHERE account_id = $1 AND key_epoch = $2",
			made.world.Account.ID.UUID(), int64(made.final.KeyEpoch)))
		require.True(
			t,
			historyHolds(t, made.world, newcomer, made.final),
			"the final certificate is not in the history",
		)
	})

	t.Run("without its base", func(t *testing.T) {
		t.Parallel()

		made := newTransferred(t, 1)
		newcomer := made.restoration.New

		_, err := newcomer.Database.Owner.Exec(t.Context(),
			"DELETE FROM account_history WHERE account_id = $1 AND certificate_hash = $2",
			made.world.Account.ID.UUID(), made.world.Account.Certificate.Hash())
		require.NoError(t, err)

		before := stateDigest(t, newcomer)

		require.Nil(t, announced(t, transferWorker(t, made.world, newcomer), made.final))
		require.Equal(t, before, stateDigest(t, newcomer), "a final without its base stored a row")
	})
}

// The account's certificate at key epoch 0, delivered after the node
// switched past it, is answered from its certificate row with the
// acceptance that row holds, and nothing is written or recorded as a
// mismatch. A new holder, which holds that certificate as history and no
// certificate row of it, answers nothing and writes nothing.
//
//nolint:tparallel // the subtests run in turn on this test's databases: a test holding a throwaway database does not wait for parallel subtests (pgtest's slots).
func TestTheEarlierCertificateAgainIsAnsweredFromItsRow(t *testing.T) {
	t.Parallel()

	made := newTransferred(t, 1)
	earlier := made.world.Account.Certificate

	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("a kept holder", func(t *testing.T) {
		worker := transferWorker(t, made.world, made.kept)
		requireAcceptance(t, announced(t, worker, made.final), ownAcceptanceIn(t, made.final, made.kept))

		stored, found, err := postgres.NewCertificateRepo(made.kept.Owner).
			GetByAccountIDAndKeyEpoch(t.Context(), made.world.Account.ID, 0)
		require.NoError(t, err)
		require.True(t, found)

		acceptance, err := artifact.Decode(stored.AcceptanceBytes)
		require.NoError(t, err)

		before := stateDigest(t, made.kept)

		requireAcceptance(t, announced(t, worker, earlier), acceptance)
		require.Equal(t, before, stateDigest(t, made.kept), "the earlier certificate wrote a row")
		require.Zero(t, rowsOf(t, made.kept,
			"SELECT count(*) FROM audit_events WHERE event_type = 'mismatch_detected'"))
	})

	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("a new holder", func(t *testing.T) {
		newcomer := made.restoration.New
		worker := transferWorker(t, made.world, newcomer)
		requireAcceptance(t, announced(t, worker, made.final), ownAcceptanceIn(t, made.final, newcomer))

		before := stateDigest(t, newcomer)

		require.Nil(t, announced(t, worker, earlier), "the earlier certificate was answered by a new holder")
		require.Equal(t, before, stateDigest(t, newcomer), "the earlier certificate wrote a row")
	})
}
