package announcementresponder_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/envelope"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/relayhubtest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The product path, end to end and with nothing faked between the Hub's
// announcement and the row it produces: a real control frame reaches
// Worker.Announce, the real application services own the transaction
// boundaries, the real cb-mpc backend does the computation over real
// envelopes, and the assertions read the database afterwards.
//
// It exists because the first-round Critical findings of the port lived
// exactly in the gap between the suites that DID exist: the crypto proof
// called the executor directly, and the persistence tests used fake services,
// so nothing ran the composition that production runs.
//
// One fixture value carries both identity halves — the manager-decision
// signatures the API process owns and the attestation signatures the signer
// process owns — over one key set, standing in for the two processes the way
// production's shared identity row does. The capability SPLIT (a signer
// process that cannot sign a manager decision at all) is decision_contract_
// test.go's subject, not this file's; here the whole product path runs.
//
// These tests provision real databases and do not run in parallel: one signer
// is one database, and three signers are the whole of a minimal quorum's
// worth of them.

func productNow() time.Time { return time.Date(2026, time.September, 6, 10, 0, 0, 0, time.UTC) }

// liveSigner is one complete signer, minus the transport: the worker, the
// application services behind it, its own database, its own master key and
// the real crypto backend.
type liveSigner struct {
	principal  auth.Principal
	signerID   ids.SignerID
	identity   coreidentity.PrivateKey
	public     coreidentity.PublicKey
	encPublic  envelope.EncryptionPublicKey
	encPrivate envelope.EncryptionPrivateKey

	handle       postgres.Handle
	vaults       *vaultservice.Service
	ceremonies   *accountservice.Ceremonies
	transactions *transactionservice.Announcements
	decisions    *transactionservice.Service
	accounts     *accountservice.Lifecycle
	worker       *workersannouncementresponder.Worker
	relay        *workersannouncementresponder.Relay
	// dependencies are the worker's, for a test that composes another
	// worker over the same signer.
	dependencies workersannouncementresponder.Dependencies
}

// The identity capabilities, signing with this signer's own key.

func (s *liveSigner) Metadata(context.Context) (domainsigner.Identity, error) {
	return domainsigner.Identity{
		SignerID:              s.signerID,
		PartyName:             ids.PartyName(s.signerID),
		IdentityPublicKey:     s.public,
		IdentityFingerprint:   s.public.Fingerprint(),
		EncryptionFingerprint: s.encPublic.Fingerprint(),
	}, nil
}

func (s *liveSigner) SignAuditEvent(
	_ context.Context, value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	return coreidentity.Sign(s.identity, canonical.DomainAuditEvent, value)
}

func (s *liveSigner) SignCertificateAcceptance(
	_ context.Context, value domainsigner.CertificateAcceptanceCanonical,
) ([]byte, error) {
	return coreidentity.Sign(s.identity, canonical.DomainCertificateAcceptance, value)
}

func (s *liveSigner) SignKeyAttestation(
	_ context.Context, value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	signed, err := artifacts.NewKeyAttestation(s.identity, value)
	if err != nil {
		return artifact.Signed{}, err
	}

	return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
}

func (s *liveSigner) SignActivationAttestation(
	_ context.Context, value domainsigner.ActivationAttestationCanonical,
) ([]byte, error) {
	return coreidentity.Sign(s.identity, canonical.DomainActivationAttestation, value)
}

func (s *liveSigner) SignVaultDecisionCanonical(
	_ context.Context, value domainsigner.VaultDecisionCanonical,
) ([]byte, error) {
	return coreidentity.Sign(s.identity, canonical.DomainVaultAcceptance, value)
}

func (s *liveSigner) SignTransactionDecisionCanonical(
	_ context.Context, value domainsigner.TransactionDecisionCanonical,
) ([]byte, error) {
	return coreidentity.Sign(s.identity, canonical.DomainTransactionApproval, value)
}

func (s *liveSigner) SealEnvelope(
	_ context.Context, header envelope.Header, recipient envelope.EncryptionPublicKey, plaintext []byte,
) (*envelope.Envelope, error) {
	return envelope.Seal(rand.Reader, header, s.identity, recipient, plaintext)
}

func (s *liveSigner) OpenEnvelope(
	_ context.Context, value *envelope.Envelope, sender coreidentity.PublicKey,
) ([]byte, error) {
	return envelope.Open(value, sender, s.encPrivate)
}

// restoreWorker is the signer's worker as a build that announces share
// restore composes it, admitting transfers through transfers and taking
// their final certificates through switches. The signer's own worker
// announces no share restore, so it reaches neither.
func (s *liveSigner) restoreWorker(
	transfers workersannouncementresponder.Transfers, switches workersannouncementresponder.Switches,
) *workersannouncementresponder.Worker {
	dependencies := s.dependencies
	dependencies.Transfers = transfers
	dependencies.Switches = switches
	dependencies.RestoreAnnounced = true

	return workersannouncementresponder.New(dependencies)
}

// participant is how the vault manifest pins this signer: by its id and two
// real fingerprints, which is what the roster check verifies a Hub's answer
// against. The party name is derived from the id, not stored, so there is
// nothing here for a hostile hub to disagree with.
func (s *liveSigner) participant() artifacts.Participant {
	return artifacts.Participant{
		SignerID:                 s.signerID.UUID(),
		IdentityKeyFingerprint:   s.public.Fingerprint(),
		EncryptionKeyFingerprint: s.encPublic.Fingerprint(),
	}
}

// liveCustody is the real material custodian over a real master key file,
// sealing with the account-axis AAD production seals with.
type liveCustody struct {
	protector *keyprotector.Protector
	signerID  ids.SignerID
}

func newLiveCustody(t *testing.T, signerID ids.SignerID) *liveCustody {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))

	path := filepath.Join(dir, "master.key")
	require.NoError(t, keyprotector.Create(path))

	protector, err := keyprotector.Open(path)
	require.NoError(t, err)

	t.Cleanup(func() { _ = protector.Close() })

	return &liveCustody{protector: protector, signerID: signerID}
}

func (c *liveCustody) Seal(
	_ context.Context, binding domainsigner.MaterialBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	return c.protector.Seal(plaintext, c.aad(binding))
}

func (c *liveCustody) Open(
	_ context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	return c.protector.Unseal(sealed, c.aad(binding))
}

func (c *liveCustody) aad(binding domainsigner.MaterialBinding) secret.AAD {
	return secret.MaterialAAD(c.signerID, binding.AccountID, binding.KeyEpoch,
		binding.Suite, binding.BackendVersion)
}

// liveBindings is the three reads a native attempt runs under, as this signer
// committed them — the same adapter the composition root wires, local to this
// file because a workers/announcementresponder test may not import entrypoints.
type liveBindings struct {
	accounts  *postgres.AccountRepo
	versions  *postgres.VaultVersionRepo
	materials *postgres.MaterialRepo
}

func (b liveBindings) Membership(ctx context.Context, vaultID ids.VaultID) (vault.Membership, bool, error) {
	return b.versions.Membership(ctx, vaultID)
}

func (b liveBindings) RemovedParticipants(
	ctx context.Context, vaultID ids.VaultID,
) ([]vault.RemovedParticipant, error) {
	return b.versions.RemovedParticipants(ctx, vaultID)
}

func (b liveBindings) CurrentFinal(ctx context.Context, vaultID ids.VaultID) (vault.Version, bool, error) {
	return b.versions.CurrentFinal(ctx, vaultID)
}

func (b liveBindings) Account(
	ctx context.Context, accountID ids.AccountID,
) (*account.Account, bool, error) {
	stored, found, err := b.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return nil, false, err
	}

	return stored, found, nil
}

func (b liveBindings) VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error) {
	return b.versions.VersionByHash(ctx, vaultHash)
}

func (b liveBindings) Material(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Material, bool, error) {
	stored, found, err := b.materials.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
	if err != nil {
		return nil, false, err
	}

	return stored, found, nil
}

// liveDescriptors is the admission gate's view of the linked backend's own
// descriptor list. The backend satisfies the exported port directly, so the
// gate reads exactly what this build links, with no copy in between.
type liveDescriptors struct{ backend *cbmpc.Backend }

func (d liveDescriptors) Descriptors() []mpc.Descriptor {
	return d.backend.Descriptors()
}

// newLiveSigner builds one signer over its own database: every service the
// worker runs against in production, over the real repositories, with only
// the transport replaced by the Hub double.
func newLiveSigner(t *testing.T, hub *relayhubtest.Hub, name string) *liveSigner {
	t.Helper()

	public, private, err := coreidentity.Generate(rand.Reader)
	require.NoError(t, err)

	encPublic, encPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	handle := postgres.NewHandle(database.Pool(t))

	self := &liveSigner{
		signerID: ids.SignerID(uuid.Must(uuid.NewV7())),
		identity: private, public: public, encPublic: encPublic, encPrivate: encPrivate,
		handle: handle,
	}

	seedIdentityRow(t, self)
	seedSettingsRow(t, self, name)

	manager := postgres.NewManager(handle)
	auditor := auditservice.NewChain(postgres.NewAuditEventRepo(handle), self)

	accounts := postgres.NewAccountRepo(handle)
	vaultRepo := postgres.NewVaultRepo(handle)
	versionRepo := postgres.NewVaultVersionRepo(handle)
	attemptRepo := postgres.NewCeremonyAttemptRepo(handle)

	repo, principal := authtest.SeedPostgres(t, handle, manager, productNow)
	authorizer := authtest.NewAuthorizer(repo, manager, productNow)
	self.principal = principal
	self.vaults, err = vaultservice.New(vaultservice.Params{
		Authorizer:   authorizer,
		Auditor:      auditor,
		DomainMapper: vaultservice.NewDomainMapper(),
		Identity:     self,
		Manager:      manager,
		Repo:         vaultRepo,
		Invitations:  versionRepo,
		Accounts:     accounts,
		BackupFacts:  backuptest.StoredFacts(handle),
		RespMapper:   vaultservice.NewRespMapper(),
		Now:          productNow,
	})
	require.NoError(t, err)

	self.accounts = accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:     manager,
		Accounts:    accounts,
		Vaults:      versionRepo,
		Settings:    postgres.NewSettingsRepo(handle),
		Auditor:     auditor,
		Descriptors: liveDescriptors{backend: cbmpc.New()},
		Now:         productNow,
	})

	self.ceremonies = accountservice.NewCeremonies(accountservice.CeremoniesParams{
		Manager:      manager,
		Outermost:    manager,
		Vaults:       postgres.NewVaultRepo(handle),
		Acceptances:  postgres.NewAcceptanceRepo(handle),
		Accounts:     accounts,
		Epochs:       postgres.NewEpochRepo(handle),
		Attempts:     attemptRepo,
		Materials:    postgres.NewMaterialRepo(handle),
		Certificates: postgres.NewCertificateRepo(handle),
		Auditor:      auditor,
		Identity:     self,
		Now:          productNow,
	})

	transactionRepo := postgres.NewTransactionRepo(handle)

	self.transactions = transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     transactionRepo,
		Attempts: attemptRepo,
		Accounts: transactionservice.ProvideAnnouncementAccounts(accounts),
		Chains:   testChains,
		Identity: self,
		Auditor:  auditor,
		Now:      productNow,
	})

	self.decisions, err = transactionservice.New(transactionservice.Params{
		Authorizer:   authorizer,
		Auditor:      auditor,
		DomainMapper: transactionservice.NewDomainMapper(),
		Identity:     self,
		Manager:      manager,
		Repo:         transactionRepo,
		RespMapper:   transactionservice.NewRespMapper(),
		Now:          productNow,
	})
	require.NoError(t, err)

	self.relay = workersannouncementresponder.NewRelay(self, self.ceremonies, productNow)

	execution := mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  entrypoint.NewMPCBackend(cbmpc.New()),
		Attempts: entrypoint.NewNativeAttempts(self.relay),
		Bindings: liveBindings{accounts: accounts, versions: versionRepo,
			materials: postgres.NewMaterialRepo(handle)},
		Custody:  newLiveCustody(t, self.signerID),
		Identity: self,
		Chains:   testChains,
		Now:      productNow,
	})

	self.dependencies = workersannouncementresponder.Dependencies{
		Vaults:         vaultservice.NewAnnouncements(manager, vaultRepo, auditor, self, productNow),
		AcceptedVaults: versionRepo,
		Accounts:       self.ceremonies,
		Admissions: entrypoint.ProvideAdmissions(
			accountservice.NewAdmissions(manager, self.accounts, self.ceremonies),
		),
		Ceremonies:   entrypoint.ProvideCeremonies(self.ceremonies),
		Transactions: entrypoint.ProvideTransactions(self.transactions),
		Evidence:     auditservice.NewRecords(manager, auditor),
		Execution:    execution,
		Relay:        self.relay,
		Chains:       testChains,
		Now:          productNow,
	}
	self.worker = workersannouncementresponder.New(self.dependencies)

	// The COMPOSED plane, exactly as the runtime reaches it: an inbound
	// envelope goes to Worker.Deliver, which is what also records the attempt
	// a refusal ended. Enrolling the registry directly would leave that
	// wrapper out of every product-path assertion.
	hub.Enrol(self.signerID, self.worker, public, encPublic)
	t.Cleanup(self.relay.Attach(hub.Link(self.signerID)).Withdraw)

	return self
}

// seedIdentityRow writes the singleton identity every audit link is signed
// under. The custodian owns it in production; here the keys are the fixture's
// and only the row's presence matters.
func seedIdentityRow(t *testing.T, self *liveSigner) {
	t.Helper()

	sealed := secret.Sealed{
		KDFVersion: 1, WrappedDEK: []byte{0x01}, DEKNonce: []byte{0x02},
		Nonce: []byte{0x03}, Ciphertext: []byte{0x04},
	}

	inserted, err := postgres.NewIdentityRepo(self.handle).Insert(t.Context(), &domainsigner.Bundle{
		SignerID:            self.signerID,
		PartyName:           ids.PartyName(self.signerID),
		IdentityPublicKey:   self.public,
		EncryptionPublicKey: self.encPublic,
		SealedIdentityKey:   sealed,
		SealedEncryptionKey: sealed,
		CreatedAtUnixMs:     productNow().UnixMilli(),
	})
	require.NoError(t, err)
	require.True(t, inserted)
}

// seedSettingsRow performs the manager's own naming PUT, which is the one
// precondition admission refuses to infer: an unnamed signer admits no
// account, because the ceiling the admission gate reads hangs off the row the
// naming creates.
func seedSettingsRow(t *testing.T, self *liveSigner, name string) {
	t.Helper()

	parsed, err := domainsettings.ParseName(name)
	require.NoError(t, err)

	require.NoError(t, postgres.NewSettingsRepo(self.handle).SetName(t.Context(), parsed, productNow()))
}

// liveVault is three signers, one relay, the vault they accepted and the one
// account they generate a key for.
type liveVault struct {
	hub           *relayhubtest.Hub
	signers       []*liveSigner
	vaultID       ids.VaultID
	vaultManifest artifacts.VaultManifest
	accountID     uuid.UUID
	accountM      artifacts.AccountManifest
}

// newLiveVault builds one vault of live signers, in the order the manifest
// itself demands: participants are sorted by signer id, and this fixture
// sorts the signers the same way so the roster and the rule describe one
// ordering.
func newLiveVault(t *testing.T) *liveVault {
	t.Helper()

	return newLiveVaultWithRule(t, nil)
}

func newLiveVaultWithRule(t *testing.T, rule func([]*liveSigner) accessrule.Rule) *liveVault {
	t.Helper()

	hub := relayhubtest.New()

	signers := make([]*liveSigner, 3)
	for index := range signers {
		signers[index] = newLiveSigner(t, hub, "live-signer-"+string(rune('a'+index)))
	}

	slices.SortFunc(signers, func(a, b *liveSigner) int {
		left, right := a.signerID.UUID(), b.signerID.UUID()

		return bytes.Compare(left[:], right[:])
	})

	served, stop := context.WithCancel(t.Context())
	go hub.Serve(served)

	t.Cleanup(stop)

	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))

	participants := make([]artifacts.Participant, len(signers))
	for index, signer := range signers {
		participants[index] = signer.participant()
	}

	vaultManifest := artifacts.VaultManifest{
		Version:      artifacts.VaultManifestVersion1,
		VaultID:      vaultID.UUID(),
		Participants: participants,
		AccessRule: accessrule.Rule{
			Required:  []accessrule.SignerID{signers[0].signerID.UUID()},
			Optional:  optionalOf(signers),
			Threshold: 1,
		},
		CreatedAtUnixMs: productNow().Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: productNow().Add(time.Hour).UnixMilli(),
	}
	if rule != nil {
		vaultManifest.AccessRule = rule(signers)
	}

	require.NoError(t, vaultManifest.Validate(), "the live vault manifest must be valid")

	descriptor := cbmpc.New().Descriptors()[0]

	accountManifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     uuid.Must(uuid.NewV7()),
		VaultHash:     vaultManifest.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          descriptor.Suite,
			Scheme:         descriptor.Scheme,
			Curve:          descriptor.Curve,
			Backend:        descriptor.Backend,
			BackendVersion: descriptor.Version,
		},
		KeyEpoch:        0,
		CreatedAtUnixMs: productNow().Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: productNow().Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, accountManifest.Validate(), "the live account manifest must be valid")

	live := &liveVault{
		hub: hub, signers: signers, vaultID: vaultID, vaultManifest: vaultManifest,
		accountID: accountManifest.AccountID, accountM: accountManifest,
	}
	live.acceptVault(t)

	return live
}

func optionalOf(signers []*liveSigner) []accessrule.SignerID {
	optional := make([]accessrule.SignerID, 0, len(signers))
	for _, signer := range signers[1:] {
		optional = append(optional, signer.signerID.UUID())
	}

	return optional
}

// acceptVault walks the whole loop up to the manager's decision, through the
// real services: the Hub announces the vault manifest, each signer process
// stores it, and each manager accepts it through the API process's own
// service. The stored acceptance is what a key generation requires and what
// no Hub announcement can produce.
func (l *liveVault) acceptVault(t *testing.T) {
	t.Helper()

	control := pairing.Control{
		Class: pairing.ControlVaultInvitation, Canonical: l.vaultManifest.Canonical(),
	}

	for _, signer := range l.signers {
		frame, err := signer.worker.Announce(t.Context(), control, nil)
		require.NoError(t, err)
		require.Nil(t, frame, "an undecided vault was answered")

		stored, err := signer.vaults.Find(t.Context(), signer.principal, l.vaultID)
		require.NoError(t, err)
		require.Equal(t, l.vaultManifest.Hash(), stored.Item.VaultHash,
			"the stored vault answers to a different manifest")

		decided, err := signer.vaults.DecideAuthenticated(t.Context(), signer.principal, vaultservice.DecideDTO{
			VaultID: l.vaultID.UUID(), Decision: string(vault.DecisionAccepted),
		})
		require.NoError(t, err)
		require.Equal(t, string(vault.StateAccepted), decided.Item.State)
	}
}

// keyGenerationStart is the Hub's own announcement of a key generation.
func (l *liveVault) keyGenerationStart(attemptID ids.AttemptID) pairing.Control {
	return pairing.Control{
		Class:          pairing.ControlAccountManifest,
		Canonical:      l.accountM.Canonical(),
		AccountID:      ids.AccountID(l.accountID),
		AttemptID:      attemptID,
		KeyEpoch:       0,
		StartsAtUnixMs: productNow().UnixMilli(),
		DeadlineUnixMs: productNow().Add(30 * time.Minute).UnixMilli(),
	}
}

// runKeyGeneration announces one key generation to every signer at once and
// returns what each answered.
func (l *liveVault) runKeyGeneration(t *testing.T, attemptID ids.AttemptID) []*pairing.SignerFrame {
	t.Helper()

	control := l.keyGenerationStart(attemptID)

	answers := make([]*pairing.SignerFrame, len(l.signers))
	failures := make([]error, len(l.signers))
	done := make(chan struct{})

	go func() {
		defer close(done)

		running := make([]chan struct{}, 0, len(l.signers))

		for index, signer := range l.signers {
			finished := make(chan struct{})
			running = append(running, finished)

			go func() {
				defer close(finished)

				answers[index], failures[index] = signer.worker.Announce(t.Context(), control, nil)
			}()
		}

		for _, finished := range running {
			<-finished
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Minute):
		t.Fatal("the key generation never finished")
	}

	for index, err := range failures {
		require.NoError(t, err, "signer %d reported a failure rather than an answer", index)
	}

	return answers
}

// A key generation announced by the Hub reaches the database: every signer
// answers its own attestation, commits its own sealed share, and says nothing
// that would tell the Hub to close the attempt.
//
// The last clause is the one worth pinning: a redelivery landing while a
// ceremony finishes must not be answered with an attempt-terminal code for an
// attempt that just succeeded.
//
// Every envelope the ceremony sealed is also checked for the correlation axis
// the relay contract adds: a sealed frame that names no account manifest — or
// another account's — is a frame no recipient can refuse on the account axis,
// which is the only axis the V1 envelope carries.
//
// It runs sequentially, and must: one signer is one throwaway database, a
// vault roster is three of them, and internal/testutil/pgtest bounds a test
// binary to three at a time — two of these running at once would each hold
// databases the other is waiting for.
//
//nolint:paralleltest // three throwaway databases per test; see the note above.
func TestAKeyGenerationCommitsItsShareAndAnswersNoTerminalCode(t *testing.T) {
	live := newLiveVault(t)

	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	answers := live.runKeyGeneration(t, attemptID)

	var publicKey []byte

	for index, answer := range answers {
		require.NotNil(t, answer, "signer %d answered nothing", index)
		require.Equal(t, pairing.SignerFrameResponse, answer.Kind)
		require.Equal(t, pairing.ResponseKeyAttestation, answer.Response.Class)

		signer := live.signers[index]

		attempt, _, err := signer.ceremonies.Attempt(t.Context(), attemptID)
		require.NoError(t, err)
		require.Equal(t, account.AttemptStateSucceeded, attempt.State,
			"signer %d left its attempt live", index)
		require.NotEmpty(t, attempt.ResponseBytes)

		material, _, err := signer.ceremonies.Material(t.Context(),
			ids.AccountID(live.accountID), 0)
		require.NoError(t, err)
		require.NotNil(t, material, "signer %d committed no share", index)
		require.Equal(t, account.MaterialStatePending, material.State)
		require.NotEmpty(t, material.SealedBytes)

		if publicKey == nil {
			publicKey = material.PublicKey
		}

		require.Equal(t, publicKey, material.PublicKey, "signer %d holds another account key", index)
	}

	require.Empty(t, live.hub.Refused(),
		"a successful ceremony told the Hub to close an attempt")

	requireEverySealedEnvelopeNamesTheAccountManifest(t, live)
	requireInsideTheDedupeCeiling(t, live, "a key generation")
}

// requireEverySealedEnvelopeNamesTheAccountManifest asserts the axis the relay
// contract adds to every sealed frame: the account manifest hash this signer
// committed. An outgoing envelope that carried none — or another account's —
// could not be refused by its recipient on the account axis at all, and the
// whole binding of an attempt to its account would rest on the frame's other
// fields alone.
//
// It reads the Hub's spool rather than a signer's send log because the spool
// is what a recipient answers FROM: it holds the exact sealed bytes each
// signer put on the wire, which is the last place the header can be checked
// before encryption makes it nobody's business.
func requireEverySealedEnvelopeNamesTheAccountManifest(t *testing.T, live *liveVault) {
	t.Helper()

	spoiled := live.hub.Spooled()
	require.NotEmpty(t, spoiled, "the ceremony sealed no envelope; this bound would hold for nothing")

	for _, entry := range spoiled {
		require.Equal(t, []byte(live.accountM.Hash()), entry.Envelope().AccountManifestHash,
			"a sealed envelope left this signer naming no account manifest hash")
	}
}

// A Hub that substitutes one participant's encryption key is refused with
// PUBLIC_KEY_MISMATCH on the wire, the attempt row goes terminal with that
// reason, and not one MPC frame is sent under the substituted key.
//
// The refusal is a wire answer rather than a Go error the runtime logs: an
// error would leave the row RUNNING, tell the Hub nothing, and run the whole
// ceremony again on every reconciliation pass until the deadline.
// It runs sequentially, and must: one signer is one throwaway database, a
// vault roster is three of them, and internal/testutil/pgtest bounds a test
// binary to three at a time.
//
//nolint:paralleltest // three throwaway databases per test; see the note above.
func TestASwappedEncryptionKeyIsRefusedOnTheWireAndEndsTheAttempt(t *testing.T) {
	live := newLiveVault(t)

	// The Hub answers for one participant with another participant's key: a
	// key the vault manifest pins, but not for that signer.
	live.hub.Substitute(live.signers[1].signerID, live.signers[2].encPublic)

	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	victim := live.signers[0]

	answer, err := victim.worker.Announce(t.Context(), live.keyGenerationStart(attemptID), nil)
	require.NoError(t, err)

	require.NotNil(t, answer, "the substituted key was refused to nobody")
	require.Equal(t, pairing.SignerFrameError, answer.Kind)
	require.Equal(t, pairing.ErrorPublicKeyMismatch, answer.Error.Code)
	require.Equal(t, attemptID, answer.Error.AttemptID)
	require.Equal(t, ids.AccountID(live.accountID), answer.Error.AccountID)

	attempt, _, err := victim.ceremonies.Attempt(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateFailed, attempt.State, "the refused attempt was left running")
	require.True(t, attempt.ErrorCode.Valid)
	require.Equal(t, "PUBLIC_KEY_MISMATCH", attempt.ErrorCode.Val)

	material, _, err := victim.ceremonies.Material(t.Context(), ids.AccountID(live.accountID), 0)
	require.NoError(t, err)
	require.Nil(t, material, "a share was committed under a key the vault manifest never pinned")

	require.Empty(t, live.hub.Spooled(), "an envelope was sealed to the substituted key")
}

// A shutdown in the middle of a ceremony ends the attempt as NATIVE_STATE_LOST
// and quarantines whatever share was still uncommitted, both in the database.
// It runs sequentially, and must: one signer is one throwaway database, a
// vault roster is three of them, and internal/testutil/pgtest bounds a test
// binary to three at a time.
//
//nolint:paralleltest // three throwaway databases per test; see the note above.
func TestAShutdownMidKeyGenerationEndsTheAttemptAndQuarantinesTheShare(t *testing.T) {
	live := newLiveVault(t)

	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	control := live.keyGenerationStart(attemptID)

	// Two of the three signers start; the ceremony cannot finish.
	failures := make(chan error, 2)

	for _, signer := range live.signers[:2] {
		go func() {
			_, err := signer.worker.Announce(t.Context(), control, nil)
			failures <- err
		}()
	}

	// Gated on the SUBJECT's own observed state, not the shared fake relay's
	// spool wholesale: the unfiltered spool fills as soon as EITHER of the two
	// signers reaches the relay, and racing to abort signer 0 the instant
	// signer 1 gets there first raced signer 0's own progress. RUNNING is
	// strictly TOO EARLY: it is written before the native computation runs at
	// all, and AbortNativeAttempts only has something to abort once that
	// computation has registered itself with the relay, strictly after Begin.
	// A spool entry attributed to signer 0 is the precondition the abort
	// actually needs: sending an envelope is something only an attempt
	// already open can do.
	stopping := live.signers[0]

	require.Eventually(t, func() bool {
		return len(live.hub.SpooledFrom(stopping.signerID)) > 0
	}, 30*time.Second, 5*time.Millisecond, "the subject signer never reached the relay")

	// The share a previous ceremony left uncommitted, which the shutdown must
	// not leave behind as usable.
	seedPendingMaterial(t, stopping, live.accountID)

	require.NoError(t, stopping.worker.AbortNativeAttempts(t.Context()))
	require.NoError(t, stopping.worker.QuarantinePendingMaterial(t.Context()))

	attempt, _, err := stopping.ceremonies.Attempt(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateNativeStateLost, attempt.State)
	require.True(t, attempt.ErrorCode.Valid)
	require.Equal(t, account.ReasonNativeStateLost, attempt.ErrorCode.Val)

	material, _, err := stopping.ceremonies.Material(t.Context(), ids.AccountID(live.accountID), 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateQuarantined, material.State,
		"an uncommitted share survived the shutdown as usable")

	select {
	case abortErr := <-failures:
		t.Logf("Aborted ceremony returned: %v", abortErr)
	case <-time.After(30 * time.Second):
		t.Fatal("the aborted ceremony never returned")
	}

	// The second signer's own run is still live: only stopping's process was
	// told to shut down. A run does not answer to a cancelled session, so leaving
	// it here would block its goroutine inside the native call for the rest of
	// the attempt's lease rather than for the length of this test. A real
	// shutdown stops every process, not just one.
	other := live.signers[1]
	require.Eventually(t, func() bool {
		require.NoError(t, other.worker.AbortNativeAttempts(t.Context()))

		select {
		case abortErr := <-failures:
			t.Logf("Aborted ceremony returned: %v", abortErr)

			return true
		default:
			return false
		}
	}, 30*time.Second, 5*time.Millisecond, "the second signer's aborted ceremony never returned")
}

// activate marks every signer's freshly generated share ACTIVE, its epoch row
// ACTIVE and its account projection ACTIVE with the public key, address and
// active-certificate reference published — which on the real path is the
// account certificate's own writes.
//
// It is written directly rather than driven through a certificate because
// what these signing tests are about is the signature, not the activation —
// and the certificate path has its own tests. The states themselves are not
// optional: a transaction decision is refused for an account that is not
// ACTIVE, and a signature is refused on a PENDING share.
func (l *liveVault) activate(t *testing.T) {
	t.Helper()

	family, familyErr := testChains.ForFormat(protocol.AddressFormatEVM)
	require.NoError(t, familyErr, "the EVM family must be in the set the test workers run with")

	accountID := ids.AccountID(l.accountID)

	for _, signer := range l.signers {
		require.NoError(t, postgres.NewManager(signer.handle).Do(t.Context(), func(ctx context.Context) error {
			materials := postgres.NewMaterialRepo(signer.handle)

			material, found, err := materials.GetLockByAccountIDAndKeyEpoch(ctx, accountID, 0)
			require.NoError(t, err)
			require.True(t, found)

			material.State = account.MaterialStateActive
			material.UpdatedAt = productNow()

			affected, err := materials.UpdateState(ctx, material)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)

			epochs := postgres.NewEpochRepo(signer.handle)

			epoch, found, err := epochs.GetLockByAccountIDAndKeyEpoch(ctx, accountID, 0)
			require.NoError(t, err)
			require.True(t, found)

			epoch.State = account.EpochStateActive
			epoch.UpdatedAt = productNow()

			affected, err = epochs.UpdateState(ctx, epoch)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)

			chainAccount, err := chain.NewAccount(protocol.AddressFormatEVM, material.PublicKey)
			require.NoError(t, err)

			address, err := family.DeriveAddress(chainAccount)
			require.NoError(t, err)

			accounts := postgres.NewAccountRepo(signer.handle)

			projection, found, err := accounts.GetLockByAccountID(ctx, accountID)
			require.NoError(t, err)
			require.True(t, found)

			// The certificate the projection names must exist: the schema
			// binds active_certificate_hash to account_certificates by a
			// foreign key, so an ACTIVE account cannot point at a hash
			// nothing stored. One real row, sealed-hash shaped, stands in for
			// the certificate ceremony's own write.
			certificateBytes := []byte("the live vault's first account certificate")

			inserted, err := postgres.NewCertificateRepo(signer.handle).Insert(ctx, &account.Certificate{
				AccountID: accountID, KeyEpoch: 0,
				CertificateBytes: certificateBytes, CertificateHash: artifact.Hash(certificateBytes),
				AcceptanceBytes: certificateBytes, AcceptanceHash: artifact.Hash(certificateBytes),
				CreatedAt: productNow(), UpdatedAt: productNow(),
			})
			require.NoError(t, err)
			require.True(t, inserted)

			certificate := artifact.Hash(certificateBytes)

			// Every certificate row stands with its acceptance row, as the
			// acceptance stores them together.
			raised, err := postgres.NewAcceptanceRepo(signer.handle).Raise(ctx, account.Acceptance{
				AccountID: accountID, VaultID: projection.VaultID, KeyEpoch: 0,
				CertificateHash: certificate, Bytes: certificateBytes, Hash: certificate, AcceptedAt: productNow(),
			})
			require.NoError(t, err)
			require.True(t, raised)

			projection.State = account.StateActive
			projection.PublicKey = material.PublicKey
			projection.Address = null.From(address)
			projection.ActiveCertificateHash = null.From(certificate)
			projection.UpdatedAt = productNow()

			affected, err = accounts.UpdateProjection(ctx, projection)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)

			return nil
		}))
	}
}

// seedPendingMaterial writes the uncommitted share a ceremony would have
// left, sealed-hash and all exactly as the executor computes them.
func seedPendingMaterial(t *testing.T, signer *liveSigner, accountID uuid.UUID) {
	t.Helper()

	sealed := []byte("a share whose ceremony never finished")
	descriptor := cbmpc.New().Descriptors()[0]

	inserted, err := postgres.NewMaterialRepo(signer.handle).Insert(t.Context(), &account.Material{
		AccountID: ids.AccountID(accountID), KeyEpoch: 0,
		State:       account.MaterialStatePending,
		SealedBytes: sealed, SealedHash: artifact.Hash(sealed),
		PublicKey:      make([]byte, 65),
		Suite:          descriptor.Suite,
		BackendVersion: descriptor.Version,
		CreatedAt:      productNow(), UpdatedAt: productNow(),
	})
	require.NoError(t, err)
	require.True(t, inserted)
}

// A signature announced by the Hub produces exactly one published result.
//
// The designated result party — element zero of the quorum the Hub named —
// answers the immutable payload and its transaction records it; every other
// member takes part, produces nothing, and its own attempt still ends. Both
// halves are read back out of the database.
// It runs sequentially, and must: one signer is one throwaway database, a
// vault roster is three of them, and internal/testutil/pgtest bounds a test
// binary to three at a time.
//
//nolint:paralleltest // three throwaway databases per test; see the note above.
func TestASignatureCommitsItsResultOnTheResultPartyOnly(t *testing.T) {
	// Two interchangeable minimal quorums allow a completed participant to
	// become the result party on a legitimate remint of the same intent.
	live := newLiveVaultWithRule(t, func(signers []*liveSigner) accessrule.Rule {
		optional := append([]accessrule.SignerID{signers[0].signerID.UUID()}, optionalOf(signers)...)

		return accessrule.Rule{Optional: optional, Threshold: 2}
	})

	live.runKeyGeneration(t, ids.AttemptID(uuid.Must(uuid.NewV7())))
	live.activate(t)

	intent := live.intent(t)
	quorum := []ids.SignerID{live.signers[0].signerID, live.signers[1].signerID}
	members := live.signers[:2]

	// The Hub announces the decision request, each signer process stores the
	// intent, and each manager approves it through the API process's own
	// service — the approval a signing attempt verifies is the one this loop
	// signed and committed.
	for _, signer := range live.signers {
		frame, err := signer.worker.Announce(t.Context(), pairing.Control{
			Class: pairing.ControlTransactionDecision, Canonical: intent.Canonical(),
		}, nil)
		require.NoError(t, err)
		require.Nil(t, frame, "an undecided transaction was answered")

		decided, err := signer.decisions.DecideAuthenticated(
			t.Context(),
			signer.principal,
			transactionservice.DecideDTO{
				TransactionID: intent.IntentID,
				Decision:      string(transactiondomain.DecisionApproved),
			},
		)
		require.NoError(t, err)
		require.Equal(t, string(transactiondomain.StateApproved), decided.Item.State)
	}

	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))

	control := pairing.Control{
		Class:           pairing.ControlSigningAttempt,
		Canonical:       intent.Canonical(),
		QuorumSignerIDs: quorum,
		AttemptID:       attemptID,
		StartsAtUnixMs:  productNow().UnixMilli(),
		DeadlineUnixMs:  productNow().Add(30 * time.Minute).UnixMilli(),
	}

	answers := runSigningMembers(t, members, control)

	// Element zero published the result.
	require.NotNil(t, answers[0], "the result party answered nothing")
	require.Equal(t, pairing.ResponseTransactionResult, answers[0].Response.Class)

	signed, _, err := live.signers[0].transactions.Get(t.Context(), ids.IntentID(intent.IntentID))
	require.NoError(t, err)
	require.NotNil(t, signed.Result, "the result party stored no result")
	require.NotEmpty(t, signed.Result.RawTransaction)
	require.Equal(t, answers[0].Response.Artifact.Canonical, signed.Result.PayloadBytes)

	resultAttempt, _, err := live.signers[0].ceremonies.Attempt(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, resultAttempt.State)

	// Every other member took part, published nothing, and still finished.
	require.Nil(t, answers[1], "a participant answered a result it did not assemble")

	participation, _, err := live.signers[1].ceremonies.Attempt(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, participation.State,
		"a participant's attempt was left running")
	require.Empty(t, participation.ResponseBytes)

	unsigned, _, err := live.signers[1].transactions.Get(t.Context(), ids.IntentID(intent.IntentID))
	require.NoError(t, err)
	require.Nil(t, unsigned.Result, "a participant stored a result it did not assemble")

	require.Equal(t, transactiondomain.StateParticipationCompleted, unsigned.State)
	require.False(t, unsigned.FailureCode.Valid, "a participation that succeeded was recorded as a failure")
	require.Equal(t, transactiondomain.StateSigned, signed.State)

	require.Empty(t, live.hub.Refused(), "a successful signature told the Hub to close an attempt")

	requireEverySealedEnvelopeNamesTheAccountManifest(t, live)
	requireInsideTheDedupeCeiling(t, live, "a signature")
	// A repeat returns from the committed attempt, without changing its time.
	replay, err := members[1].worker.Announce(t.Context(), control, nil)
	require.NoError(t, err)
	require.Nil(t, replay)
	replayed, _, err := members[1].transactions.Get(t.Context(), unsigned.IntentID)
	require.NoError(t, err)
	require.Equal(t, unsigned, replayed)

	control.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	control.QuorumSignerIDs = []ids.SignerID{live.signers[1].signerID, live.signers[2].signerID}
	reminted := runSigningMembers(t, live.signers[1:], control)
	require.NotNil(t, reminted[0])
	require.Nil(t, reminted[1])
	completed, _, err := live.signers[1].transactions.Get(t.Context(), unsigned.IntentID)
	require.NoError(t, err)
	require.Equal(t, transactiondomain.StateSigned, completed.State)
	require.Equal(t, control.AttemptID, completed.SigningAttemptID)
	require.NotNil(t, completed.Result)
	require.NotEmpty(t, completed.Result.RawTransaction)
	require.Equal(t, reminted[0].Response.Artifact.Canonical, completed.Result.PayloadBytes)
	require.ErrorIs(
		t,
		live.signers[1].transactions.CompleteParticipation(t.Context(), unsigned.IntentID, attemptID),
		transactiondomain.ErrResultSuperseded,
	)
	unchanged, _, err := live.signers[1].transactions.Get(t.Context(), unsigned.IntentID)
	require.NoError(t, err)
	require.Equal(t, completed, unchanged)
	require.Empty(t, live.hub.Refused())
}

// runSigningMembers delivers the same control concurrently to its quorum.
func runSigningMembers(t *testing.T, members []*liveSigner, control pairing.Control) []*pairing.SignerFrame {
	t.Helper()
	answers := make([]*pairing.SignerFrame, len(members))
	failures := make([]error, len(members))
	finished := make([]chan struct{}, len(members))

	for index, signer := range members {
		finished[index] = make(chan struct{})

		go func() {
			defer close(finished[index])

			answers[index], failures[index] = signer.worker.Announce(t.Context(), control, nil)
		}()
	}

	for index := range members {
		select {
		case <-finished[index]:
		case <-time.After(2 * time.Minute):
			t.Fatal("the signature never finished")
		}
	}

	for index, err := range failures {
		require.NoError(t, err, "quorum member %d reported a failure", index)
	}

	return answers
}

// requireInsideTheDedupeCeiling measures a real ceremony against the bound the
// replay guard enforces.
//
// attempt.go refuses ENVELOPE_REPLAY — non-remintable, so the attempt dies —
// once 512 message ids have been seen, BEFORE it checks whether the envelope
// is merely held. A ceremony that legitimately relays more envelopes than that
// would therefore kill itself, and the ceiling would be discovered on a stand
// rather than here. Measured against a ceremony that actually ran, not
// assumed: the count below is every envelope the Hub spooled for the whole
// vault, which is an over-count of any single attempt's own share of it and
// so a conservative bound.
//
// The ceiling is READ from the production constant (export_test.go's own
// DedupeCapacity), not restated: a restated 512 would stay green for every
// smaller value the real constant could drift to, which is the only drift that
// matters — lower it to 16 and a real ceremony dies with ENVELOPE_REPLAY, and a
// literal here would say nothing either way.
func requireInsideTheDedupeCeiling(t *testing.T, live *liveVault, ceremony string) {
	t.Helper()

	spooled := len(live.hub.Spooled())

	require.NotZero(t, spooled, "%s relayed no envelope at all; this bound would hold for nothing", ceremony)
	require.Less(t, spooled, workersannouncementresponder.DedupeCapacity,
		"%s relayed %d envelopes, at or past the %d-id replay-guard ceiling that would end the attempt",
		ceremony, spooled, workersannouncementresponder.DedupeCapacity)
}

// intent is the approved transaction the quorum signs.
func (l *liveVault) intent(t *testing.T) *artifacts.TransactionIntent {
	t.Helper()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: fixtureChainID,
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: 21000,
			MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1000000000",
		}},
		To:    "0x000000000000000000000000000000000000dEaD",
		Value: "10000000000000000",
	})
	require.NoError(t, err)

	intent := &artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            uuid.Must(uuid.NewV7()),
		AccountID:           l.accountID,
		AccountManifestHash: l.accountM.Hash(),
		KeyEpoch:            0,
		ChainGID:            fixtureCAIP2,
		Kind:                evm.ActionTransfer.Kind(),
		Payload:             payload,
		CreatedAtUnixMs:     productNow().Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:     productNow().Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, intent.Validate())

	return intent
}
