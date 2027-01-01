package announcementresponder_test

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/relayhubtest"
	"github.com/vilna-io/vks-signer/internal/testutil/worldtest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// A change of access on the real library, between in-process signers, each
// with its own database, custodian and backend, over the relay double: the
// worker admits the frame, runs the change and stores what it produced
// through the real services, and the assertions read each node's answer and
// database. Nothing is faked between the hub's frame and the rows it leaves
// but the hub.

// changeNode is one signer of a change: the worker over its own database,
// the relay plane it enrols in the hub, and the count of what its library
// received per attempt.
type changeNode struct {
	party      worldtest.Party
	fixtures   *pgxpool.Pool
	handle     postgres.Handle
	worker     *workersannouncementresponder.Worker
	relay      *workersannouncementresponder.Relay
	ceremonies *accountservice.Ceremonies
	received   *receivedCount
	plane      *gatedPlane
	library    *libraryKeys
	// transactions is the node's store of the intents the hub announces.
	transactions *transactionservice.Announcements
	// decisions is its managers' decision service, made on first use.
	decisions *managerDecisions
}

// libraryKeys keeps the account key each change of access the node's library
// finished returned, the public value the node compares with the base's.
type libraryKeys struct {
	mpcattempt.MPC

	mu   sync.Mutex
	last []byte
}

func (k *libraryKeys) ChangeAccess(
	ctx context.Context, req mpc.ChangeAccessRequest, old mpc.Material, transport mpcattempt.Transport,
) (mpc.ChangeAccessResult, error) {
	result, err := k.MPC.ChangeAccess(ctx, req, old, transport)
	if err == nil {
		k.mu.Lock()
		k.last = slices.Clone(result.PublicKey)
		k.mu.Unlock()
	}

	return result, err
}

// lastKey is the account key the node's library returned last.
func (k *libraryKeys) lastKey() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()

	return k.last
}

// receivedCount counts the messages a node's library received, per attempt.
type receivedCount struct {
	mu     sync.Mutex
	counts map[ids.AttemptID]int
}

func (c *receivedCount) add(attemptID ids.AttemptID) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.counts[attemptID]++
}

func (c *receivedCount) of(attemptID ids.AttemptID) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.counts[attemptID]
}

// countedAttempts is the runtime's registry of live attempts with a shim over
// each opened transport that counts what the library receives through it.
type countedAttempts struct {
	mpcattempt.Attempts

	received *receivedCount
}

func (a countedAttempts) Open(
	ctx context.Context, binding mpc.AttemptBinding, roster pairing.Roster, self ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	opened, err := a.Attempts.Open(ctx, binding, roster, self)
	if err == nil {
		opened.Transport = countedTransport{
			Transport: opened.Transport,
			attemptID: binding.AttemptID,
			received:  a.received,
		}
	}

	return opened, err
}

// countedTransport counts every message the library receives.
type countedTransport struct {
	mpcattempt.Transport

	attemptID ids.AttemptID
	received  *receivedCount
}

func (t countedTransport) Receive(from ids.SignerID) ([]byte, error) {
	payload, err := t.Transport.Receive(from)
	if err == nil {
		t.received.add(t.attemptID)
	}

	return payload, err
}

// gatedPlane is the node's relay plane as the hub reaches it, with a gate a
// test may set: an envelope the gate holds is not delivered, and the hub
// offers it again later.
type gatedPlane struct {
	inner *workersannouncementresponder.Worker
	mu    sync.Mutex
	gate  func(ctx context.Context, env pairing.Envelope) bool
}

func (p *gatedPlane) Deliver(ctx context.Context, env pairing.Envelope) (*pairing.SignerFrame, error) {
	p.mu.Lock()
	gate := p.gate
	p.mu.Unlock()

	if gate != nil && !gate(ctx, env) {
		return nil, nil //nolint:nilnil // held: the hub offers it again.
	}

	return p.inner.Deliver(ctx, env)
}

func (p *gatedPlane) Stored(ctx context.Context, receipt pairing.RelayReceipt) error {
	return p.inner.Stored(ctx, receipt)
}

func (p *gatedPlane) setGate(gate func(ctx context.Context, env pairing.Envelope) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.gate = gate
}

// newChangeNode composes party's signer over db, as the signer worker's
// login, and enrols it in hub.
func newChangeNode(t *testing.T, hub *relayhubtest.Hub, party worldtest.Party, database *pgtest.Database) *changeNode {
	t.Helper()

	now := func() time.Time { return time.Now().UTC() }
	handle := postgres.NewHandle(database.Pool(t, pgtest.Worker, 4))
	manager := postgres.NewManager(handle)
	auditor := auditservice.NewChain(postgres.NewAuditEventRepo(handle), party.Custodian)
	accounts := postgres.NewAccountRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)
	shares := postgres.NewKeyShareRepo(handle)

	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesParams{
		Manager: manager, Outermost: manager, Vaults: postgres.NewVaultRepo(handle), Accounts: accounts,
		Epochs: postgres.NewEpochRepo(handle), Attempts: postgres.NewCeremonyAttemptRepo(handle),
		Materials: shares, Certificates: postgres.NewCertificateRepo(handle), Auditor: auditor,
		Identity: party.Custodian, LeftBehind: postgres.NewTransactionRepo(handle), Now: now,
	})

	transfers := transferservice.New(transferservice.Params{
		Manager: manager, Vaults: postgres.NewVaultRepo(handle), Versions: versions,
		Settings: postgres.NewSettingsRepo(handle), Accounts: accounts, Epochs: postgres.NewEpochRepo(handle),
		Shares: shares, Certificates: postgres.NewCertificateRepo(handle), Counts: postgres.NewCountRepo(handle),
		Runs: postgres.NewCeremonyAttemptRepo(handle), Transactions: postgres.NewTransactionRepo(handle),
		ShareReader: signer.ProvideTransferShareReader(
			signer.ProvideMaterialCustody(party.Custodian), signer.ProvideMPCBackend(party.Backend)),
		Identity: party.Custodian, Signer: party.Custodian, Descriptors: party.Backend, Chains: testChains,
		Auditor: auditor, Now: now,
	})

	attempts := postgres.NewCeremonyAttemptRepo(handle)
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager: manager, Repo: postgres.NewTransactionRepo(handle), Attempts: attempts,
		Accounts: transactionservice.ProvideAnnouncementAccounts(accounts), Chains: testChains,
		Identity: party.Custodian, Auditor: auditor, Now: now,
	})

	relay := workersannouncementresponder.NewRelay(party.Custodian, ceremonies, now)
	received := &receivedCount{counts: map[ids.AttemptID]int{}}

	library := &libraryKeys{MPC: signer.ProvideMPCBackend(party.Backend)}
	execution := signer.ProvideAttemptExecution(
		library,
		countedAttempts{Attempts: signer.ProvideNativeAttempts(relay), received: received},
		signer.ProvideAttemptBindings(accounts, versions, shares),
		signer.ProvideMaterialCustody(party.Custodian),
		signer.ProvideAttestor(party.Custodian),
		testChains, now,
	)

	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		AcceptedVaults: versions,
		Accounts:       ceremonies,
		Transfers:      workersannouncementresponder.ProvideTransfers(transfers),
		Ceremonies:     signer.ProvideCeremonies(ceremonies),
		Transactions:   signer.ProvideTransactions(announcements),
		Evidence:       auditservice.NewRecords(manager, auditor),
		Execution:      execution,
		Identity:       party.Custodian,
		Relay:          relay,
		Chains:         testChains,
		Now:            now,
	})

	node := &changeNode{
		party: party, fixtures: database.Fixtures(t), handle: handle, worker: worker, relay: relay,
		ceremonies: ceremonies, received: received, plane: &gatedPlane{inner: worker},
		library: library, transactions: announcements,
	}

	settings := postgres.NewSettingsRepo(postgres.NewHandle(node.fixtures))
	name, err := domainsettings.ParseName("change-signer")
	require.NoError(t, err)
	require.NoError(t, settings.SetName(t.Context(), name, now()))
	require.NoError(t, settings.SetMaxAccounts(t.Context(), 10, now()))

	hub.Enrol(party.ID, node.plane, party.Identity.IdentityPublicKey, party.Identity.EncryptionPublicKey)
	t.Cleanup(relay.Attach(hub.Link(party.ID)).Withdraw)

	return node
}

// changeWorld is a vault whose first version holds an account made by a real
// key generation and certified, and the later versions a change moves it
// into; a node of every party of the target version, each holding the
// account's final certificate at key epoch 0.
type changeWorld struct {
	hub     *relayhubtest.Hub
	account worldtest.Account
	target  artifacts.VaultManifest
	// lineage is the vault's lineage from its first version up to target.
	lineage []artifacts.LineageEntry
	nodes   map[ids.SignerID]*changeNode
}

// worldOf makes the world of parties: holders hold the first version under
// rule, successors move it on in order, and every participant of the last
// version gets a node. A holder of the first version stores the node
// StoreNode stores, every later version it is seated in and the certificate
// as a final; a newcomer joins at the version that seats it, follows the
// later ones and stores the certificate alone.
func worldOf(
	t *testing.T, parties, holders []worldtest.Party, rule accessrule.Rule,
	successors func(first artifacts.VaultManifest) []artifacts.LineageEntry,
) *changeWorld {
	t.Helper()

	first := worldtest.FirstVersion(t, holders, rule)
	certified := worldtest.CertifiedAccount(t, holders, first, testChains)
	entries := successors(first)

	hub := relayhubtest.New()
	served, stop := context.WithCancel(context.WithoutCancel(t.Context()))
	t.Cleanup(stop)

	go hub.Serve(served)

	world := &changeWorld{
		hub: hub, account: certified, target: entries[len(entries)-1].Manifest,
		lineage: append(slices.Clone(certified.Certificate.Lineage), entries...),
		nodes:   map[ids.SignerID]*changeNode{},
	}

	for _, participant := range world.target.Participants {
		id := ids.SignerID(participant.SignerID)
		index := slices.IndexFunc(parties, func(party worldtest.Party) bool { return party.ID == id })
		require.GreaterOrEqual(t, index, 0)

		party, database := parties[index], pgtest.Clone(t)

		if slices.ContainsFunc(holders, func(holder worldtest.Party) bool { return holder.ID == id }) {
			worldtest.StoreNode(t, database, party, first, &certified)
		}

		for _, entry := range entries {
			if _, seated := entry.Manifest.SeatOf(id.UUID()); seated {
				worldtest.StoreFinalSuccessor(t, database, party, entry)
			}
		}

		node := newChangeNode(t, hub, party, database)
		node.storeFinal(t, certified.Certificate)
		world.nodes[id] = node
	}

	// Stopped again here, so the hub stops delivering before the nodes
	// registered above are taken down.
	t.Cleanup(stop)

	return world
}

// storeFinal stores certificate as a final the node holds, with the
// statement the node signed that it stored it.
func (n *changeNode) storeFinal(t *testing.T, certificate *artifacts.AccountCertificate) {
	t.Helper()

	handle := postgres.NewHandle(n.fixtures)
	now := time.Now().UTC()

	statement, err := n.party.Custodian.SignCertificateStored(t.Context(), artifacts.CertificateStored{
		AccountID: certificate.AccountID, KeyEpoch: certificate.KeyEpoch, CertificateHash: certificate.Hash(),
		CreatedAtUnixMs: now.UnixMilli(),
	})
	require.NoError(t, err)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		stored, err := postgres.NewCertificateRepo(handle).PutFinal(ctx, &account.CertificateRow{
			AccountID: ids.AccountID(certificate.AccountID), KeyEpoch: int64(certificate.KeyEpoch),
			VaultID: ids.VaultID(certificate.VaultManifest.VaultID), VaultHash: certificate.VaultHash,
			CertificateHash: certificate.Hash(), File: certificate.EncodeFile(), StoredAt: now,
			Stored: &account.SignedArtifact{Canonical: statement.Canonical, Signature: statement.IdentitySignature},
		})
		require.NoError(t, err)
		require.True(t, stored, "the final certificate was not stored")

		return nil
	}))
}

// changeKeyEpoch is the key epoch every change of the tests runs at, from
// the base at key epoch 0.
const changeKeyEpoch uint64 = 1

// changeControl is the hub's frame of a change of the world's account into
// its target version at changeKeyEpoch from the base at 0, run by quorum.
func (w *changeWorld) changeControl(attemptID ids.AttemptID, quorum ...ids.SignerID) pairing.Control {
	return w.changeControlAt(changeKeyEpoch, attemptID, quorum...)
}

// changeControlAt is the hub's frame of a change of the world's account into
// its target version at keyEpoch from the base at 0, run by quorum.
func (w *changeWorld) changeControlAt(
	keyEpoch uint64,
	attemptID ids.AttemptID,
	quorum ...ids.SignerID,
) pairing.Control {
	now := time.Now().UTC()
	manifest := w.account.Manifest
	manifest.VaultHash, manifest.KeyEpoch = w.target.Hash(), keyEpoch
	manifest.CreatedAtUnixMs, manifest.ExpiresAtUnixMs = now.Add(-time.Minute).
		UnixMilli(),
		now.Add(time.Hour).
			UnixMilli()

	quorum = slices.Clone(quorum)
	slices.SortFunc(quorum, ids.SignerID.Compare)

	return pairing.Control{
		Class: pairing.ControlAccountManifest, Canonical: manifest.Canonical(), AccountID: w.account.ID,
		AttemptID: attemptID, KeyEpoch: keyEpoch, BaseKeyEpoch: 0, QuorumSignerIDs: quorum,
		StartsAtUnixMs: now.UnixMilli(), DeadlineUnixMs: now.Add(10 * time.Minute).UnixMilli(),
	}
}

// announce hands control to every node at once and returns each answer.
func announceAll(t *testing.T, control pairing.Control, nodes ...*changeNode) []*pairing.SignerFrame {
	t.Helper()

	answers := make([]*pairing.SignerFrame, len(nodes))
	failures := make([]error, len(nodes))

	worldtest.RunAll(t, len(nodes), func(index int) {
		answers[index], failures[index] = nodes[index].worker.Announce(t.Context(), control, nil)
	})

	for index, err := range failures {
		require.NoErrorf(t, err, "node %s failed the change", nodes[index].party.ID)
	}

	return answers
}

// announceOne hands control to node and returns its answer.
func announceOne(t *testing.T, node *changeNode, control pairing.Control) *pairing.SignerFrame {
	t.Helper()

	frame, err := node.worker.Announce(t.Context(), control, nil)
	require.NoError(t, err)

	return frame
}

// all is every node of the world, in the target version's order.
func (w *changeWorld) all() []*changeNode {
	nodes := make([]*changeNode, 0, len(w.nodes))
	for _, participant := range w.target.Participants {
		nodes = append(nodes, w.nodes[ids.SignerID(participant.SignerID)])
	}

	return nodes
}

// activeSealed is the sealed bytes of the node's active share at key epoch 0.
func (n *changeNode) activeSealed(t *testing.T, accountID ids.AccountID) []byte {
	t.Helper()

	share, found, err := postgres.NewKeyShareRepo(n.handle).Get(t.Context(), accountID, 0)
	require.NoError(t, err)

	if !found {
		return nil
	}

	require.Equal(t, account.MaterialStateActive, share.State)

	return share.SealedBytes
}

func (n *changeNode) count(t *testing.T, query string, arguments ...any) int {
	t.Helper()

	var count int
	require.NoError(t, n.fixtures.QueryRow(t.Context(), query, arguments...).Scan(&count))

	return count
}

// requireChanged holds when every node answered a key attestation of the new
// share at keyEpoch that verifies under its identity key, names the base and
// the node's seat in the target version, and carries one 32-byte session id
// equal at every node; when the key each node's library returned is the
// account's; and when each node holds one pending share, at keyEpoch, of
// that run, its epoch attested, and its active share, if it held one, as it
// was.
func requireChanged(
	t *testing.T, world *changeWorld, nodes []*changeNode, answers []*pairing.SignerFrame,
	attemptID ids.AttemptID, before map[ids.SignerID][]byte,
) {
	t.Helper()

	keyEpoch := changeKeyEpoch

	profile, known := keyprofile.For(world.account.Manifest.Suite)
	require.True(t, known)

	var session []byte

	for index, node := range nodes {
		response := requireResponse(t, answers[index], pairing.ResponseKeyAttestation)

		attestation, err := artifacts.DecodeKeyAttestation(response.Artifact.Canonical)
		require.NoError(t, err)

		attestation.IdentitySignature = response.Artifact.IdentitySignature
		require.NoErrorf(t, attestation.Verify(node.party.Identity.IdentityPublicKey, profile),
			"node %s's attestation does not verify", node.party.ID)

		// The attestation names the base's key by construction; what the
		// library returned at the node is the value the run compared.
		require.Truef(t, bytes.Equal(world.account.Certificate.PublicKey, node.library.lastKey()),
			"node %s's library returned another key than the account's", node.party.ID)
		require.Equal(t, world.account.Certificate.Hash(), attestation.BaseCertificateHash)
		require.Equal(t, keyEpoch, attestation.KeyEpoch)
		require.Equal(t, attemptID.UUID(), attestation.AttemptID)

		seat, seated := world.target.SeatOf(node.party.ID.UUID())
		require.True(t, seated)
		require.Equal(t, seat, attestation.Seat)

		require.Len(t, attestation.LibrarySessionID, 32)

		if session == nil {
			session = attestation.LibrarySessionID
		}

		require.Equalf(t, session, attestation.LibrarySessionID, "node %s ran another session", node.party.ID)

		accountID := world.account.ID
		require.Equal(
			t,
			1,
			node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND state = 'pending'`,
				accountID.UUID()),
		)
		require.Equal(t, 1, node.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND state = 'pending'
			AND key_epoch = $2 AND attempt_id = $3`, accountID.UUID(), int64(keyEpoch), attemptID.UUID()))
		require.Equal(t, 1, node.count(t, `SELECT count(*) FROM account_epochs WHERE account_id = $1
			AND key_epoch = $2 AND state = 'attested'`, accountID.UUID(), int64(keyEpoch)))
		require.Truef(t, bytes.Equal(before[node.party.ID], node.activeSealed(t, accountID)),
			"node %s's active share changed", node.party.ID)
	}
}

// sealedBefore is each node's active share at key epoch 0 before the change.
func sealedBefore(t *testing.T, world *changeWorld) map[ids.SignerID][]byte {
	t.Helper()

	before := map[ids.SignerID][]byte{}
	for id, node := range world.nodes {
		before[id] = node.activeSealed(t, world.account.ID)
	}

	return before
}

// twoOfThree is a vault of a, b and c under any two, whose second version
// gives c's seat to n.
func twoOfThree(t *testing.T) (*changeWorld, []worldtest.Party) {
	t.Helper()

	parties := worldtest.NewParties(t, 4)
	a, b, lost, newcomer := parties[0], parties[1], parties[2], parties[3]
	holders := []worldtest.Party{a, b, lost}

	world := worldOf(
		t,
		parties,
		holders,
		worldtest.AnyTwo(holders),
		func(first artifacts.VaultManifest) []artifacts.LineageEntry {
			return []artifacts.LineageEntry{worldtest.Successor(t, first, []worldtest.Party{a, b}, newcomer, lost.ID)}
		},
	)

	return world, parties
}

// threeOfFive is a vault of a to e under any three, whose later versions give
// the seats of the parties in replaced, in order, to newcomers.
func threeOfFive(t *testing.T, replaced int) (*changeWorld, []worldtest.Party) {
	t.Helper()

	parties := worldtest.NewParties(t, 5+replaced)
	holders := parties[:5]

	world := worldOf(
		t,
		parties,
		holders,
		worldtest.AnyThree(holders),
		func(first artifacts.VaultManifest) []artifacts.LineageEntry {
			entries := make([]artifacts.LineageEntry, 0, replaced)
			previous, kept := first, slices.Clone(holders)

			for index := range replaced {
				leaving := holders[len(holders)-1-index]
				newcomer := parties[5+index]
				kept = slices.DeleteFunc(kept, func(party worldtest.Party) bool { return party.ID == leaving.ID })

				entry := worldtest.Successor(t, previous, kept, newcomer, leaving.ID)
				entries = append(entries, entry)
				previous = entry.Manifest
				kept = append(kept, newcomer)
			}

			return entries
		},
	)

	return world, parties
}

func TestThreeSignersReplaceOneAndEachHoldsAPendingShare(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	before := sealedBefore(t, world)
	attemptID := ids.AttemptID(uuid.New())

	answers := announceAll(t, world.changeControl(attemptID, parties[0].ID, parties[1].ID), world.all()...)

	requireChanged(t, world, world.all(), answers, attemptID, before)
	require.Empty(t, world.hub.Refused(), "a node refused an envelope of the run")
}

func TestFiveSignersReplaceTwo(t *testing.T) {
	t.Parallel()

	world, parties := threeOfFive(t, 2)
	before := sealedBefore(t, world)
	attemptID := ids.AttemptID(uuid.New())

	answers := announceAll(t,
		world.changeControl(attemptID, parties[0].ID, parties[1].ID, parties[2].ID), world.all()...)

	requireChanged(t, world, world.all(), answers, attemptID, before)
	require.Empty(t, world.hub.Refused(), "a node refused an envelope of the run")
}

// "A and one of {B, C}": C's seat goes to N, and A, required, stays in T.
func TestARequiredHolderStaysWhileAnotherIsReplaced(t *testing.T) {
	t.Parallel()

	parties := worldtest.NewParties(t, 4)
	a, b, lost, newcomer := parties[0], parties[1], parties[2], parties[3]
	holders := []worldtest.Party{a, b, lost}
	rule := accessrule.Rule{
		Required: []accessrule.SignerID{a.ID.UUID()}, Optional: []accessrule.SignerID{b.ID.UUID(), lost.ID.UUID()},
		Threshold: 1,
	}.Canonicalize()

	world := worldOf(t, parties, holders, rule, func(first artifacts.VaultManifest) []artifacts.LineageEntry {
		return []artifacts.LineageEntry{worldtest.Successor(t, first, []worldtest.Party{a, b}, newcomer, lost.ID)}
	})
	before := sealedBefore(t, world)
	attemptID := ids.AttemptID(uuid.New())

	answers := announceAll(t, world.changeControl(attemptID, a.ID, b.ID), world.all()...)

	requireChanged(t, world, world.all(), answers, attemptID, before)
}

// A run answered again repeats its stored attestation, byte for byte, at
// every node.
func TestARunAnsweredAgainRepeatsItsAttestation(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	control := world.changeControl(ids.AttemptID(uuid.New()), parties[0].ID, parties[1].ID)

	first := announceAll(t, control, world.all()...)
	again := announceAll(t, control, world.all()...)

	for index := range first {
		firstResponse := requireResponse(t, first[index], pairing.ResponseKeyAttestation)
		againResponse := requireResponse(t, again[index], pairing.ResponseKeyAttestation)
		require.Equal(t, firstResponse.Artifact, againResponse.Artifact)
	}
}

// staleCase is a recipient outside T in a world: a new holder in 2-of-3, and
// a stayer in 3-of-5.
type staleCase struct {
	name  string
	build func(t *testing.T) (world *changeWorld, quorum []ids.SignerID, recipient ids.SignerID)
}

func staleCases() []staleCase {
	return []staleCase{
		{name: "a new holder in two of three", build: func(t *testing.T) (*changeWorld, []ids.SignerID, ids.SignerID) {
			t.Helper()

			world, parties := twoOfThree(t)

			return world, []ids.SignerID{parties[0].ID, parties[1].ID}, parties[3].ID
		}},
		{
			name: "a stayer outside T in three of five",
			build: func(t *testing.T) (*changeWorld, []ids.SignerID, ids.SignerID) {
				t.Helper()

				world, parties := threeOfFive(t, 1)

				return world, []ids.SignerID{parties[0].ID, parties[1].ID, parties[2].ID}, parties[3].ID
			},
		},
	}
}

// ofAttempt reports whether env belongs to attemptID.
func ofAttempt(env pairing.Envelope, attemptID ids.AttemptID) bool { return env.AttemptID == attemptID }

// endedRun runs a change of world under ended at every node but recipient's
// library, which receives nothing of it: every envelope of it to recipient
// is held. It returns once every other node answered; recipient's own run
// of it is still live, waiting.
func endedRun(
	t *testing.T, world *changeWorld, quorum []ids.SignerID, recipient *changeNode, ended ids.AttemptID,
) chan struct{} {
	t.Helper()

	return heldRun(t, world, world.changeControl(ended, quorum...), recipient)
}

// heldRun runs the change control starts at every node but recipient's
// library, which receives nothing of it: every envelope of it to recipient
// is held. It returns once every other node answered; recipient's own run
// of it is still live, waiting.
func heldRun(t *testing.T, world *changeWorld, control pairing.Control, recipient *changeNode) chan struct{} {
	t.Helper()

	ended := control.AttemptID
	recipient.plane.setGate(func(_ context.Context, env pairing.Envelope) bool { return !ofAttempt(env, ended) })

	others := slices.DeleteFunc(world.all(), func(node *changeNode) bool { return node == recipient })

	waiting := make(chan struct{})

	go func() {
		defer close(waiting)

		_, _ = recipient.worker.Announce(context.WithoutCancel(t.Context()), control, nil)
	}()

	require.Eventually(t, func() bool { return recipient.relay.Registered(ended) }, time.Minute, 10*time.Millisecond)

	announceAll(t, control, others...)

	require.Eventually(t, func() bool {
		return slices.ContainsFunc(world.hub.SpooledTo(recipient.party.ID), func(spool relayhubtest.Spool) bool {
			return ofAttempt(spool.Envelope(), ended)
		})
	}, time.Minute, 10*time.Millisecond)

	return waiting
}

// The ended run's own envelope, delivered while the new run is live, is not
// admitted to the new run: it is answered attempt_failed for its own attempt,
// the new run completes, and the recipient's library received no message of
// the ended run.
func TestAnEndedRunsUnchangedFinalMessageDoesNotReachTheNewRun(t *testing.T) {
	t.Parallel()

	for _, tc := range staleCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			world, quorum, recipientID := tc.build(t)
			recipient := world.nodes[recipientID]
			ended, current := ids.AttemptID(uuid.New()), ids.AttemptID(uuid.New())

			waiting := endedRun(t, world, quorum, recipient, ended)

			var staleDelivered atomic.Bool

			recipient.plane.setGate(func(_ context.Context, env pairing.Envelope) bool {
				switch {
				case ofAttempt(env, ended):
					if !recipient.relay.Registered(current) {
						return false
					}

					defer staleDelivered.Store(true)

					return true
				case ofAttempt(env, current):
					return staleDelivered.Load()
				default:
					return true
				}
			})

			before := sealedBefore(t, world)
			answers := announceAll(t, world.changeControl(current, quorum...), world.all()...)
			<-waiting

			requireChanged(t, world, world.all(), answers, current, before)
			require.True(t, staleDelivered.Load(), "no envelope of the ended run was delivered")

			staleAnswers := slices.DeleteFunc(world.hub.Answered(), func(answer pairing.Answer) bool {
				return answer.Subject.AttemptID != ended
			})
			require.NotEmpty(t, staleAnswers, "the ended run's envelope was not answered")

			for _, answer := range staleAnswers {
				require.Equal(t, pairing.Refused(pairing.RefusalReasonAttemptFailed), answer.Verdict)
			}

			require.Zero(t, recipient.received.of(ended), "the library received a message of the ended run")
			require.Equal(t, spooledOf(world, recipientID, current), recipient.received.of(current),
				"the library received another number of messages than the new run sent it")
		})
	}
}

// spooledOf counts the envelopes of attemptID the hub holds for recipient.
func spooledOf(world *changeWorld, recipient ids.SignerID, attemptID ids.AttemptID) int {
	count := 0

	for _, spool := range world.hub.SpooledTo(recipient) {
		if ofAttempt(spool.Envelope(), attemptID) {
			count++
		}
	}

	return count
}

// The ended run's envelope with its routing fields rewritten to the new run
// is an invalid envelope, and the library receives nothing of it.
func TestARewrittenProjectionIsAnInvalidEnvelope(t *testing.T) {
	t.Parallel()

	for _, tc := range staleCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			world, quorum, recipientID := tc.build(t)
			recipient := world.nodes[recipientID]
			ended, current := ids.AttemptID(uuid.New()), ids.AttemptID(uuid.New())

			waiting := endedRun(t, world, quorum, recipient, ended)

			var stale pairing.Envelope

			for _, spool := range world.hub.SpooledTo(recipientID) {
				if ofAttempt(spool.Envelope(), ended) {
					stale = spool.Envelope()
				}
			}

			var (
				rewritten atomic.Pointer[pairing.SignerFrame]
				once      sync.Once
			)

			recipient.plane.setGate(func(ctx context.Context, env pairing.Envelope) bool {
				if ofAttempt(env, ended) {
					return false
				}

				if ofAttempt(env, current) {
					once.Do(func() {
						forged := stale
						forged.AttemptID = current

						frame, err := recipient.worker.Deliver(ctx, forged)
						if err == nil && frame != nil {
							rewritten.Store(frame)
						}
					})
				}

				return true
			})

			before := sealedBefore(t, world)
			answers := announceAll(t, world.changeControl(current, quorum...), world.all()...)
			<-waiting

			requireChanged(t, world, world.all(), answers, current, before)

			frame := rewritten.Load()
			require.NotNil(t, frame, "the rewritten envelope was not answered")
			require.Equal(t, pairing.SignerFrameError, frame.Kind)
			require.Equal(t, pairing.ErrorInvalidEnvelope, frame.Error.Code)
			require.Zero(t, recipient.received.of(ended))
			require.Equal(t, spooledOf(world, recipientID, current), recipient.received.of(current),
				"the library received another number of messages than the new run sent it")
		})
	}
}

// An envelope of a run the node never admitted is dropped with silence: it
// leaves no row and no registration, and the node answers nothing of it.
func TestAForeignRunsEnvelopeIsDropped(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	newcomer := world.nodes[parties[3].ID]
	foreign := ids.AttemptID(uuid.New())

	// Two deliveries of the envelopes, each answered: what the node said of
	// them, and whether delivering them failed.
	var (
		mu       sync.Mutex
		answered []*pairing.SignerFrame
		failures []error
	)

	newcomer.plane.setGate(func(ctx context.Context, env pairing.Envelope) bool {
		if !ofAttempt(env, foreign) {
			return true
		}

		mu.Lock()
		defer mu.Unlock()

		if len(answered) < 2 {
			frame, err := newcomer.worker.Deliver(ctx, env)
			answered, failures = append(answered, frame), append(failures, err)
		}

		return false
	})

	control := world.changeControl(foreign, parties[0].ID, parties[1].ID)
	announceAll(t, control, world.nodes[parties[0].ID], world.nodes[parties[1].ID])

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()

		return len(answered) == 2
	}, time.Minute, 10*time.Millisecond)

	mu.Lock()
	defer mu.Unlock()

	for index := range answered {
		require.NoError(t, failures[index])
		require.Nil(t, answered[index], "an envelope of a run the node never admitted was answered")
	}

	require.False(t, newcomer.relay.Registered(foreign))
	require.Zero(t, newcomer.count(t, `SELECT count(*) FROM ceremony_attempts WHERE attempt_id = $1`, foreign.UUID()))
	require.Zero(t, newcomer.received.of(foreign))
}

// A restart loses a run that was live and keeps what the node stored: the
// lost run is native_state_lost, answered attempt_failed, and left no
// pending share; the pending share of a run that succeeded, an accepted
// share and their epoch rows stay as they were, none quarantined.
func TestARestartLosesALiveRunAndKeepsStoredShares(t *testing.T) {
	t.Parallel()

	world, parties := twoOfThree(t)
	newcomer := world.nodes[parties[3].ID]
	accountID := world.account.ID

	succeeded := ids.AttemptID(uuid.New())
	announceAll(t, world.changeControl(succeeded, parties[0].ID, parties[1].ID), world.all()...)

	accepted := []byte("the accepted share at key epoch 2")
	exec := func(statement string, arguments ...any) {
		_, err := newcomer.fixtures.Exec(t.Context(), statement, arguments...)
		require.NoError(t, err)
	}
	exec(`INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, 2, 'attested', now(), now())`, accountID.UUID())
	exec(`INSERT INTO key_material (account_id, key_epoch, state, attempt_id, sealed_bytes, sealed_hash, public_key,
		own_public_share, suite, created_at, updated_at)
		SELECT account_id, 2, 'accepted', attempt_id, $2, $3, public_key, own_public_share, suite, now(), now()
		FROM key_material WHERE account_id = $1 AND key_epoch = 1`,
		accountID.UUID(), accepted, "sha256:"+string(bytes.Repeat([]byte{'a'}, 64)))

	// A second account of the vault, whose run only the newcomer is told of:
	// it waits for messages nobody sends.
	other := worldtest.CertifiedAccount(t, []worldtest.Party{parties[0], parties[1], parties[2]},
		world.account.Certificate.VaultManifest, testChains)
	newcomer.storeFinal(t, other.Certificate)

	otherWorld := *world
	otherWorld.account = other
	lost := ids.AttemptID(uuid.New())
	lostControl := otherWorld.changeControl(lost, parties[0].ID, parties[1].ID)

	waiting := make(chan struct{})

	go func() {
		defer close(waiting)

		_, _ = newcomer.worker.Announce(context.WithoutCancel(t.Context()), lostControl, nil)
	}()

	require.Eventually(t, func() bool { return newcomer.relay.Registered(lost) }, time.Minute, 10*time.Millisecond)

	require.NoError(t, newcomer.worker.AbortNativeAttempts(t.Context()))
	<-waiting
	require.NoError(t, newcomer.ceremonies.ReconcileNativeState(t.Context()))

	run, found, err := postgres.NewCeremonyAttemptRepo(newcomer.handle).GetByAttemptID(t.Context(), lost)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, account.AttemptStateNativeStateLost, run.State)

	requireRefused(t, announceOne(t, newcomer, lostControl), pairing.RefusalReasonAttemptFailed)

	require.Zero(t, newcomer.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1`, other.ID.UUID()))
	require.Equal(t, 1, newcomer.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch = 1
		AND state = 'pending' AND attempt_id = $2`, accountID.UUID(), succeeded.UUID()))
	require.Equal(t, 1, newcomer.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch = 2
		AND state = 'accepted' AND sealed_bytes = $2`, accountID.UUID(), accepted))
	require.Equal(t, 2, newcomer.count(t, `SELECT count(*) FROM account_epochs WHERE account_id = $1
		AND key_epoch IN (1, 2) AND state = 'attested'`, accountID.UUID()))
	require.Zero(t, newcomer.count(t, `SELECT count(*) FROM key_material WHERE state = 'quarantined'`))
}
