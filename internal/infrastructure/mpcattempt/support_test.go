package mpcattempt_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
)

// One signer node as this package's tests run it: real identity and encryption
// keys, a real master key protecting its share, the real cb-mpc backend, and
// an in-process mesh between the parties.
//
// The mesh is where this fixture deliberately stops. What carries an MPC frame
// on the real path is the relay plane and the session supervisor, and neither
// belongs to this adapter: this package owns the commitment it reads, the
// roster it verifies, the binding it opens an attempt under, and the artifacts
// it signs. Wiring the worker and transport layers in here would make an
// adapter's own suite fail whenever THEY are mid-change, which is exactly what
// happened -- so the transport is a channel mesh and the relay plane's own
// proofs live with the relay plane.

const (
	// meshInboxSize buffers every ordered pair of parties. cb-mpc pushes
	// several messages per round before any peer reads them, so unbuffered
	// channels deadlock three parties running in one process.
	meshInboxSize = 64
	// meshTimeout turns a protocol deadlock into a named failure rather than a
	// hung `go test`.
	meshTimeout = time.Minute
	// ceremonyTimeout bounds a whole multi-party run.
	ceremonyTimeout = 2 * time.Minute
	// activationNonceLen is the one-time nonce length an activation challenge
	// carries.
	activationNonceLen = 32
)

type mpcParty struct {
	signerID   ids.SignerID
	identity   identity.PrivateKey
	public     identity.PublicKey
	encPublic  envelope.EncryptionPublicKey
	encPrivate envelope.EncryptionPrivateKey

	bindings *memoryBindings
	attempts *liveAttempts
	custody  *fileCustody
}

// The identity capabilities, with this party's real keys.

func (p *mpcParty) Metadata(context.Context) (domainsigner.Identity, error) {
	return domainsigner.Identity{SignerID: p.signerID, IdentityPublicKey: p.public}, nil
}

func (p *mpcParty) SignKeyAttestation(
	_ context.Context, value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	signed, err := artifacts.NewKeyAttestation(p.identity, value)
	if err != nil {
		return artifact.Signed{}, err
	}

	return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
}

func (p *mpcParty) SignActivationAttestation(
	_ context.Context, value domainsigner.ActivationAttestationCanonical,
) ([]byte, error) {
	return identity.Sign(p.identity, canonical.DomainActivationAttestation, value)
}

// participant is how the vault manifest pins this party: by its two real
// fingerprints, which is what the roster check verifies the Hub's answer
// against.
func (p *mpcParty) participant() artifacts.Participant {
	return artifacts.Participant{
		SignerID:                 p.signerID.UUID(),
		Seat:                     artifacts.NewSeat(p.signerID.UUID()),
		IdentityKeyFingerprint:   p.public.Fingerprint(),
		EncryptionKeyFingerprint: p.encPublic.Fingerprint(),
	}
}

// liveAttempts is the process-owned registry as this package's tests supply
// it: an untrusted directory to resolve peers through, and one transport per
// ceremony.
//
// It records the binding it was opened with, because the binding is what every
// envelope of the attempt is stamped with and judged against -- so what this
// adapter puts in it is a subject of its own tests rather than a detail.
type liveAttempts struct {
	self      ids.SignerID
	directory *fakeDirectory

	mu        sync.Mutex
	transport mpcattempt.Transport
	bindings  []mpc.AttemptBinding
	opened    atomic.Int64
	// Count both Release and Quiesce calls so tests can observe premature or
	// missing relay-slot cleanup.
	released     atomic.Int64
	quiesced     atomic.Int64
	directoryErr error
}

// Directory answers with the fake Hub directory, unless failDirectory
// installed a refusal instead: the one seam that fails for real
// (Relay.Directory, reached while no Hub session is attached) could not fail
// in this package's own tests before this method could return anything but
// nil -- which is exactly why defect A's classification went untested from
// this side of the layer boundary.
func (a *liveAttempts) Directory() (mpcattempt.Directory, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.directoryErr != nil {
		return nil, a.directoryErr
	}

	return a.directory, nil
}

func (a *liveAttempts) Open(
	_ context.Context, binding mpc.AttemptBinding, _ pairing.Roster, _ ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.bindings = append(a.bindings, binding)
	a.opened.Add(1)

	// Keep attempt lifetime independent of the announcement caller.
	return mpcattempt.OpenedAttempt{
		Transport: a.transport,
		Context:   context.Background(),
		Quiesce:   func() { a.quiesced.Add(1) },
		Release:   func() { a.released.Add(1) },
	}, nil
}

// failDirectory makes every subsequent Directory call answer err instead of
// the fake Hub, standing in for Relay.Directory's own refusal while no Hub
// session is attached (relay.go, workers/announcementresponder).
func (a *liveAttempts) failDirectory(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.directoryErr = err
}

func (a *liveAttempts) use(transport mpcattempt.Transport) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.transport = transport
}

// taken is every binding this party's attempts were opened under.
func (a *liveAttempts) taken() []mpc.AttemptBinding {
	a.mu.Lock()
	defer a.mu.Unlock()

	return slices.Clone(a.bindings)
}

// fakeDirectory is the untrusted Hub answering a resolve. It answers truthfully
// unless a substitution has been installed, which is how a hostile answer is
// put in front of the roster check.
type fakeDirectory struct {
	parties     []*mpcParty
	substituted map[ids.SignerID]envelope.EncryptionPublicKey
}

func (d *fakeDirectory) ResolveSigners(
	_ context.Context, signerIDs []ids.SignerID,
) ([]pairing.SignerBundle, error) {
	bundles := make([]pairing.SignerBundle, 0, len(signerIDs))

	for _, id := range signerIDs {
		for _, party := range d.parties {
			if party.signerID != id {
				continue
			}

			encryption := party.encPublic
			if swapped, ok := d.substituted[id]; ok {
				encryption = swapped
			}

			bundles = append(bundles, pairing.SignerBundle{
				SignerID:            id,
				IdentityPublicKey:   party.public,
				EncryptionPublicKey: encryption,
			})
		}
	}

	return bundles, nil
}

// Substitute makes the directory answer for one signer with another key, which
// is the hostile-Hub shape the roster check exists for.
func (d *fakeDirectory) Substitute(id ids.SignerID, key envelope.EncryptionPublicKey) {
	d.substituted[id] = key
}

// memoryBindings is the committed state an attempt reads: the account, the
// vault row whose first version authorised it, the later versions of that
// vault the node stored, the participants it knows were removed from the
// vault, and the sealed share of one epoch.
type memoryBindings struct {
	account  *account.Account
	vault    *vault.Vault
	later    map[string]vault.Version
	removed  []vault.RemovedParticipant
	material *account.Material
}

func newMemoryBindings() *memoryBindings {
	return &memoryBindings{account: nil, vault: nil, later: map[string]vault.Version{}, removed: nil, material: nil}
}

// Membership answers the seat the one vault row records.
func (b *memoryBindings) Membership(context.Context, ids.VaultID) (vault.Membership, bool, error) {
	if b.vault == nil {
		return "", false, nil
	}

	return b.vault.Membership, true, nil
}

func (b *memoryBindings) RemovedParticipants(context.Context, ids.VaultID) ([]vault.RemovedParticipant, error) {
	return slices.Clone(b.removed), nil
}

// CurrentFinal reads the current final version the way the repository does:
// the first version while the row's chain reaches no further and the vault was
// accepted, the final later version at the row's depth otherwise.
func (b *memoryBindings) CurrentFinal(context.Context, ids.VaultID) (vault.Version, bool, error) {
	var none vault.Version

	zero, onChain := vault.VersionZero(b.vault)
	if !onChain {
		return none, false, nil
	}

	if b.vault.FinalSequence == 0 {
		return zero, b.vault.State == vault.StateAccepted, nil
	}

	for _, later := range b.later {
		if later.Sequence == b.vault.FinalSequence && later.OnChain() {
			return later, true, nil
		}
	}

	return none, false, nil
}

func (b *memoryBindings) Account(_ context.Context, _ ids.AccountID) (*account.Account, bool, error) {
	return b.account, b.account != nil, nil
}

// VersionByHash answers a later version stored under the hash; any other hash
// reads the first version from the one vault row, whatever hash the row
// carries, so a row that drifted from its own manifest is still handed to
// the check that refuses it.
func (b *memoryBindings) VersionByHash(_ context.Context, vaultHash string) (vault.Version, bool, error) {
	if later, ok := b.later[vaultHash]; ok {
		return later, true, nil
	}

	if b.vault == nil {
		var none vault.Version

		return none, false, nil
	}

	zero, _ := vault.VersionZero(b.vault)

	return zero, true, nil
}

func (b *memoryBindings) Material(
	_ context.Context, _ ids.AccountID, _ int64,
) (*account.Material, bool, error) {
	return b.material, b.material != nil, nil
}

// fileCustody is the REAL material custodian over a real master key file: what
// it proves is the one thing a stub could not, that the binding a share is
// sealed under is the binding a reader rebuilds.
type fileCustody struct {
	protector *keyprotector.Protector
	signerID  ids.SignerID
}

func newFileCustody(t *testing.T, signerID ids.SignerID) *fileCustody {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))

	path := filepath.Join(dir, "master.key")
	require.NoError(t, keyprotector.Create(path))

	protector, err := keyprotector.Open(path)
	require.NoError(t, err)

	t.Cleanup(func() { _ = protector.Close() })

	return &fileCustody{protector: protector, signerID: signerID}
}

func (c *fileCustody) Seal(
	_ context.Context, binding domainsigner.MaterialBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	return c.protector.Seal(plaintext, c.aad(binding))
}

func (c *fileCustody) Open(
	_ context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	return c.protector.Unseal(sealed, c.aad(binding))
}

func (c *fileCustody) aad(binding domainsigner.MaterialBinding) secret.AAD {
	return secret.MaterialAAD(c.signerID, binding.AccountID, binding.KeyEpoch, binding.Suite)
}

// mpcVault is three parties, the vault manifest they all accepted, and the one
// account inside it these tests run ceremonies for.
type mpcVault struct {
	parties   []*mpcParty
	directory *fakeDirectory
	vault     artifacts.VaultManifest
	account   artifacts.AccountManifest
	vaultID   ids.VaultID
	accountID ids.AccountID
	now       time.Time
}

// newMPCVault builds the demo access structure of this product: one required
// party and two optional ones at threshold 1, so {required, either optional}
// is a minimal quorum and the two optional parties alone are not.
func newMPCVault(t *testing.T) *mpcVault {
	t.Helper()

	now := time.Date(2026, time.September, 6, 10, 0, 0, 0, time.UTC)

	parties := []*mpcParty{newMPCParty(t), newMPCParty(t), newMPCParty(t)}

	// Sorted, because a vault manifest requires its participants in ascending
	// signer-id order and refuses any other. Sorting the fixture's own slice
	// too keeps parties[i] and the manifest's participant i the same node,
	// which is what makes "the required party" a stable thing to name.
	slices.SortFunc(parties, func(left, right *mpcParty) int {
		leftID, rightID := left.signerID.UUID(), right.signerID.UUID()

		return bytes.Compare(leftID[:], rightID[:])
	})

	directory := &fakeDirectory{
		parties: parties, substituted: map[ids.SignerID]envelope.EncryptionPublicKey{},
	}

	participants := make([]artifacts.Participant, len(parties))
	for index, party := range parties {
		participants[index] = party.participant()
		party.attempts.directory = directory
	}

	vaultID := ids.VaultID(uuid.New())
	accountID := ids.AccountID(uuid.New())

	vaultManifest := artifacts.VaultManifest{
		Version:      artifacts.VaultManifestVersion,
		VaultID:      vaultID.UUID(),
		Change:       artifacts.ChangeCreated,
		Participants: participants,
		AccessRule: accessrule.Rule{
			Required:  []accessrule.SignerID{parties[0].signerID.UUID()},
			Optional:  []accessrule.SignerID{parties[1].signerID.UUID(), parties[2].signerID.UUID()},
			Threshold: 1,
		}.Canonicalize(),
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, vaultManifest.Validate())

	descriptors := cbmpc.New().Descriptors()
	require.NotEmpty(t, descriptors)

	descriptor := descriptors[0]

	accountManifest := artifacts.AccountManifest{
		Version:         artifacts.AccountManifestVersion,
		AccountID:       accountID.UUID(),
		VaultHash:       vaultManifest.Hash(),
		AddressFormat:   protocol.AddressFormatEVM,
		Suite:           descriptor.Suite,
		KeyEpoch:        0,
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, accountManifest.Validate())

	live := &mpcVault{
		parties: parties, directory: directory,
		vault: vaultManifest, account: accountManifest,
		vaultID: vaultID, accountID: accountID, now: now,
	}

	for _, party := range parties {
		party.bindings.vault = live.storedVault()
		party.bindings.account = live.storedAccount(t)
	}

	return live
}

func newMPCParty(t *testing.T) *mpcParty {
	t.Helper()

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	encPublic, encPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.New())

	return &mpcParty{
		signerID: signerID, identity: private, public: public,
		encPublic: encPublic, encPrivate: encPrivate,
		bindings: newMemoryBindings(),
		attempts: &liveAttempts{
			self: signerID, directory: nil,
			mu: sync.Mutex{}, transport: nil, bindings: nil, opened: atomic.Int64{},
		},
		custody: newFileCustody(t, signerID),
	}
}

// storedVault is the vault row every party holds: accepted, with the manifest
// it accepted and the hash of exactly those bytes.
func (v *mpcVault) storedVault() *vault.Vault {
	stored := fakevault.New(v.vaultID, v.vault, v.now.Add(-time.Hour), v.now.Add(time.Hour))
	stored.State = vault.StateAccepted

	return stored
}

// storedAccount is the account row every party holds for the one account these
// ceremonies run for.
func (v *mpcVault) storedAccount(t *testing.T) *account.Account {
	t.Helper()

	stored, err := account.NewAccount(v.vaultID, v.account, v.now)
	require.NoError(t, err)

	return stored
}

// attempt is one adopted attempt row, as the application service would have
// committed it before the native half runs.
func (v *mpcVault) attempt(kind account.AttemptKind) *account.Attempt {
	return &account.Attempt{
		AttemptID: ids.AttemptID(uuid.New()),
		AccountID: v.accountID,
		KeyEpoch:  0,
		Kind:      kind,
		State:     account.AttemptStateRunning,
		ExpiresAt: v.now.Add(time.Hour),
	}
}

// quorum is the signer set the Hub names for one attempt, in its own order.
// Element zero is the designated result party.
func (v *mpcVault) quorum(members ...int) []ids.SignerID {
	quorum := make([]ids.SignerID, len(members))
	for index, member := range members {
		quorum[index] = v.parties[member].signerID
	}

	return quorum
}

// accountManifestHash is the prefixed form every artifact of this account
// carries.
func (v *mpcVault) accountManifestHash() string { return v.account.Hash() }

// challenge is a well-formed activation challenge for one attempt over one
// public key.
func (v *mpcVault) challenge(attempt *account.Attempt, publicKey []byte) *artifacts.ActivationChallenge {
	return &artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           v.accountID.UUID(),
		AccountManifestHash: v.accountManifestHash(),
		KeyEpoch:            0,
		AttemptID:           attempt.AttemptID.UUID(),
		PublicKey:           publicKey,
		Nonce:               bytes.Repeat([]byte{0x3c}, activationNonceLen),
	}
}

// wire gives every named party the transport of one shared mesh, so the next
// ceremony they run reaches each other.
func (v *mpcVault) wire(members ...int) {
	parties := make([]ids.SignerID, len(members))
	for index, member := range members {
		parties[index] = v.parties[member].signerID
	}

	transports := newMesh(parties)
	for _, member := range members {
		v.parties[member].attempts.use(transports[v.parties[member].signerID])
	}
}

// clock is the fixed wall clock every fixture reads.
func (v *mpcVault) clock() func() time.Time { return func() time.Time { return v.now } }

// executionChains is the set the tests build the adapter with: the EVM family
// every default fixture account manifest names, and Bitcoin for the Bitcoin
// signing fixtures. It stands in for the composition root's ProvideChainSet.
//
//nolint:exhaustive,gochecknoglobals // only EVM and Bitcoin (the formats the fixtures' manifests name), shared by every adapter under test in this package.
var executionChains = chain.Set{
	protocol.FamilyEVM:     evm.Family{},
	protocol.FamilyBitcoin: bitcoin.Family{},
}

// nativeBackend presents the cb-mpc adapter as the executor's backend. Each side
// names the transport it talks through as its own interface, and the process's
// composition root joins them the same way.
type nativeBackend struct{ backend *cbmpc.Backend }

func (b nativeBackend) Descriptors() []mpc.Descriptor { return b.backend.Descriptors() }

func (b nativeBackend) CreateShare(
	ctx context.Context, req mpc.CreateShareRequest, transport mpcattempt.Transport,
) (mpc.CreateShareResult, error) {
	return b.backend.CreateShare(ctx, req, transport)
}

func (b nativeBackend) SignDigests(
	ctx context.Context, req mpc.SignDigestsRequest, material mpc.Material, transport mpcattempt.Transport,
) ([]chain.Signature, error) {
	return b.backend.SignDigests(ctx, req, material, transport)
}

func (b nativeBackend) ChangeAccess(
	ctx context.Context, req mpc.ChangeAccessRequest, old mpc.Material, transport mpcattempt.Transport,
) (mpc.ChangeAccessResult, error) {
	return b.backend.ChangeAccess(ctx, req, old, transport)
}

func (b nativeBackend) OwnPublicShare(ctx context.Context, material mpc.Material) ([]byte, error) {
	return b.backend.OwnPublicShare(ctx, material)
}

func (b nativeBackend) PublicKey(ctx context.Context, suite protocol.Suite, material mpc.Material) ([]byte, error) {
	return b.backend.PublicKey(ctx, suite, material)
}

// execution builds the adapter under test for one party, over the real cb-mpc
// backend and this party's real custodian.
func (v *mpcVault) execution(party *mpcParty) *mpcattempt.Execution {
	return v.executionOver(party, nativeBackend{backend: cbmpc.New()})
}

// executionOver is execution over backend.
func (v *mpcVault) executionOver(party *mpcParty, backend mpcattempt.MPC) *mpcattempt.Execution {
	return mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  backend,
		Attempts: party.attempts,
		Bindings: party.bindings,
		Custody:  party.custody,
		Identity: party,
		Chains:   executionChains,
		Now:      func() time.Time { return v.now },
	})
}

// run executes fn for every party concurrently and waits for all of them. A
// multi-party computation deadlocks if one side is late, so a bounded wait is
// what turns a hang into a named failure.
func run(t *testing.T, parties int, fn func(index int)) {
	t.Helper()

	done := make(chan struct{})

	go func() {
		defer close(done)

		var workers sync.WaitGroup

		for index := range parties {
			workers.Go(func() { fn(index) })
		}

		workers.Wait()
	}()

	select {
	case <-done:
	case <-time.After(ceremonyTimeout):
		t.Fatal("the multi-party computation never finished")
	}
}

// mesh wires N in-process parties together. It is addressed by signer id
// because Transport is.
type mesh struct {
	self  ids.SignerID
	inbox map[ids.SignerID]chan []byte
	peers map[ids.SignerID]*mesh
}

// errMesh is the leaf of every failure the in-memory mesh reports.
var errMesh = errors.New("mesh transport")

func (m *mesh) Send(to ids.SignerID, payload []byte) error {
	peer, ok := m.peers[to]
	if !ok {
		return werr.Wrapf(errMesh, "%s: unknown peer %s", m.self, to)
	}

	inbox, ok := peer.inbox[m.self]
	if !ok {
		return werr.Wrapf(errMesh, "%s: peer %s has no inbox for us", m.self, to)
	}

	select {
	case inbox <- payload:
		return nil
	case <-time.After(meshTimeout):
		return werr.Wrapf(errMesh, "%s: send to %s blocked for %s", m.self, to, meshTimeout)
	}
}

func (m *mesh) Receive(from ids.SignerID) ([]byte, error) {
	inbox, ok := m.inbox[from]
	if !ok {
		return nil, werr.Wrapf(errMesh, "%s: no inbox for %s", m.self, from)
	}

	select {
	case payload := <-inbox:
		return payload, nil
	case <-time.After(meshTimeout):
		return nil, werr.Wrapf(errMesh, "%s: receive from %s blocked for %s", m.self, from, meshTimeout)
	}
}

// newMesh gives every party a buffered channel per sender, so a party may send
// before its peer is ready to read.
func newMesh(parties []ids.SignerID) map[ids.SignerID]*mesh {
	transports := make(map[ids.SignerID]*mesh, len(parties))

	for _, party := range parties {
		inbox := make(map[ids.SignerID]chan []byte, len(parties)-1)

		for _, peer := range parties {
			if peer == party {
				continue
			}

			inbox[peer] = make(chan []byte, meshInboxSize)
		}

		transports[party] = &mesh{self: party, inbox: inbox, peers: nil}
	}

	for _, transport := range transports {
		transport.peers = transports
	}

	return transports
}

// refusingTransport fails the test if a ceremony reaches the wire at all. It is
// what makes "the refusal precedes any message" an assertion rather than a
// reading of the source.
type refusingTransport struct{ t *testing.T }

func (r refusingTransport) Send(to ids.SignerID, payload []byte) error {
	r.t.Helper()
	require.Fail(r.t, "assertion failed", "%d bytes went to %s instead of the ceremony refusing", len(payload), to)

	return errors.New("the wire was touched by a ceremony that should have refused first")
}

func (r refusingTransport) Receive(from ids.SignerID) ([]byte, error) {
	r.t.Helper()
	require.Fail(r.t, "assertion failed", "a message from %s was awaited instead of the ceremony refusing", from)

	return nil, errors.New("the wire was touched by a ceremony that should have refused first")
}

// driftedHash is a canonical-shaped hash nothing in these fixtures derives.
const driftedHash = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

// materialBindingOf rebuilds the binding a stored share was sealed under, the
// way the adapter's own materialBinding does. It is spelled again here rather
// than exported, because a test that asked the adapter to rebuild it would
// agree with whatever the adapter did.
func materialBindingOf(material *account.Material) domainsigner.MaterialBinding {
	return domainsigner.MaterialBinding{
		AccountID: material.AccountID,
		KeyEpoch:  uint64(material.KeyEpoch),
		Suite:     material.Suite,
	}
}

// decodeSealed reads the sealed envelope out of a stored material row.
func decodeSealed(stored []byte) (secret.Sealed, error) {
	return secret.DecodeSealed(stored)
}

// otherKey is a well-formed public key of the account's suite that no ceremony
// in these fixtures produced. It is well-formed on purpose: a malformed key
// would be refused by the challenge's own layout check, and what is under test
// is the comparison against the key this signer actually holds.
func otherKey(t *testing.T) []byte {
	t.Helper()

	elsewhere, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	return elsewhere.PubKey().SerializeUncompressed()
}

// ownPublicShareOf opens the share party sealed into stored and asks the
// library for its public part, the value party's key attestation must name.
func ownPublicShareOf(t *testing.T, party *mpcParty, stored *account.Material) []byte {
	t.Helper()

	sealed, err := decodeSealed(stored.SealedBytes)
	require.NoError(t, err)

	opened, err := party.custody.Open(t.Context(), materialBindingOf(stored), sealed)
	require.NoError(t, err)

	defer opened.Zero()

	share, err := cbmpc.New().OwnPublicShare(t.Context(), opened)
	require.NoError(t, err)

	return share
}
