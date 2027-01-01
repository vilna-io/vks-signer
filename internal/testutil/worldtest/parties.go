package worldtest

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

// Party is one in-process signer: its identity, the custodian that holds its
// keys and signs for it, and the library backend that is its process's own.
//
// Custodian is the signer process's custodian, opened on a temporary
// directory over an in-memory identity store. The manager decisions a vault
// version needs (an acceptance) are the API process's to sign; the party
// keeps that custodian, opened over the same identity, unexported.
type Party struct {
	ID        ids.SignerID
	Custodian *keyprotector.SignerCustodian
	Backend   *cbmpc.Backend
	Identity  domainsigner.Identity

	decisions  *keyprotector.APICustodian
	identities *identityStore
	lineages   *lineageMemory
	dataDir    string
}

// NewParties opens n parties, sorted by signer id: a vault manifest lists its
// participants in that order, so parties[i] is the manifest's participant i.
// Every party has a backend of its own.
func NewParties(t *testing.T, n int) []Party {
	t.Helper()

	parties := make([]Party, 0, n)
	for range n {
		parties = append(parties, newParty(t))
	}

	slices.SortFunc(parties, func(a, b Party) int { return compareSigners(a.ID, b.ID) })

	return parties
}

func newParty(t *testing.T) Party {
	t.Helper()

	cleanup := context.WithoutCancel(t.Context())
	dataDir := filepath.Join(t.TempDir(), "signer")
	store := &identityStore{mu: sync.Mutex{}, bundle: nil}

	custodian, err := keyprotector.OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custodian.Close(cleanup)) })

	decisions, err := keyprotector.OpenAPI(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, decisions.Close(cleanup)) })

	identity, err := custodian.Metadata(t.Context())
	require.NoError(t, err)

	return Party{
		ID:         identity.SignerID,
		Custodian:  custodian,
		Backend:    cbmpc.New(),
		Identity:   identity,
		decisions:  decisions,
		identities: store,
		lineages:   newLineageMemory(),
		dataDir:    dataDir,
	}
}

// Reopened is the party as a signer process started again finds it: its
// custodians closed and opened anew over the same data directory and
// identity, and a backend of its own. Nothing the process held in memory
// carries over, except what stands for the node's persistent storage: the
// in-memory identity store, which stands for the node's identity table, and
// what the party knows of its vaults' lineages, which stands for what it
// holds outside any database.
func (p Party) Reopened(t *testing.T) Party {
	t.Helper()

	cleanup := context.WithoutCancel(t.Context())
	require.NoError(t, p.Custodian.Close(cleanup))
	require.NoError(t, p.decisions.Close(cleanup))

	custodian, err := keyprotector.OpenSigner(t.Context(), p.dataDir, p.identities)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custodian.Close(cleanup)) })

	decisions, err := keyprotector.OpenAPI(t.Context(), p.dataDir, p.identities)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, decisions.Close(cleanup)) })

	identity, err := custodian.Metadata(t.Context())
	require.NoError(t, err)
	require.Equal(t, p.ID, identity.SignerID, "the reopened custodian holds another identity")

	reopened := p
	reopened.Custodian, reopened.decisions = custodian, decisions
	reopened.Backend, reopened.Identity = cbmpc.New(), identity

	return reopened
}

// SignTransactionApproval signs canonical, the canonical bytes of a
// transaction approval, with the party's API custodian, as the node signs
// its managers' approval of a transaction.
func (p Party) SignTransactionApproval(ctx context.Context, canonical []byte) ([]byte, error) {
	//nolint:wrapcheck // the caller asserts the error.
	return p.decisions.SignTransactionDecisionCanonical(ctx, domainsigner.TransactionDecisionCanonical(canonical))
}

// Lineage is the lineage the party holds from the vault's first version up
// to the version with vaultHash, each entry with the acceptances that made it
// final, as a certificate made under that version carries it; false when the
// party holds no such version.
func (p Party) Lineage(vaultHash string) ([]artifacts.LineageEntry, bool) {
	return p.lineages.lineageOf(vaultHash)
}

// createShare runs the party's side of a key generation on its own backend.
// Every ceremony of the fixture reaches a backend through these two methods
// only, so no party can run on another's.
func (p Party) createShare(
	ctx context.Context, request mpc.CreateShareRequest, transport cbmpc.Transport,
) (mpc.CreateShareResult, error) {
	return p.Backend.CreateShare(ctx, request, transport) //nolint:wrapcheck // the caller asserts the error.
}

// signDigests runs the party's side of a signing ceremony with its share,
// on its own backend.
func (p Party) signDigests(
	ctx context.Context, request mpc.SignDigestsRequest, share mpc.Material, transport cbmpc.Transport,
) ([]chain.Signature, error) {
	return p.Backend.SignDigests(ctx, request, share, transport) //nolint:wrapcheck // the caller asserts the error.
}

// participant is how a vault version pins the party: by its two real
// fingerprints, on seat.
func (p Party) participant(seat string) artifacts.Participant {
	return artifacts.Participant{
		SignerID:                 p.ID.UUID(),
		Seat:                     seat,
		IdentityKeyFingerprint:   p.Identity.IdentityFingerprint,
		EncryptionKeyFingerprint: p.Identity.EncryptionFingerprint,
	}
}

// partyOf finds the party with id.
func partyOf(t *testing.T, parties []Party, id ids.SignerID) Party {
	t.Helper()

	index := slices.IndexFunc(parties, func(p Party) bool { return p.ID == id })
	require.GreaterOrEqual(t, index, 0, "no party of the fixture is signer %s", id)

	return parties[index]
}

func compareSigners(a, b ids.SignerID) int {
	left, right := a.UUID(), b.UUID()

	return bytes.Compare(left[:], right[:])
}

// now is the instant the fixture stamps what it makes: UTC, in whole
// milliseconds, as the artifacts and the columns carry it.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// identityStore keeps a signer identity in memory, as the identity table
// would. StoreNode writes the same bundle into a node's database.
type identityStore struct {
	mu     sync.Mutex
	bundle *domainsigner.Bundle
}

func (s *identityStore) Get(context.Context) (*domainsigner.Bundle, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.bundle.Clone(), s.bundle != nil, nil
}

func (s *identityStore) Insert(_ context.Context, bundle *domainsigner.Bundle) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.bundle != nil {
		return false, nil
	}

	s.bundle = bundle.Clone()

	return true, nil
}

// lineageMemory is what a party knows of its vaults' lineages, outside any
// database: for every version it holds, the lineage from the vault's first
// version up to that version (known); and for every version it was invited to
// as a newcomer, the lineage up to the version it follows (invited), as its
// invitation carries it. A lineage entry names its predecessor by hash alone,
// so Successor builds the next lineage from what a kept holder knows, and a
// newcomer joins a vault through what it was invited with.
type lineageMemory struct {
	mu      sync.Mutex
	known   map[string][]artifacts.LineageEntry
	invited map[string][]artifacts.LineageEntry
}

func newLineageMemory() *lineageMemory {
	return &lineageMemory{
		mu: sync.Mutex{}, known: map[string][]artifacts.LineageEntry{}, invited: map[string][]artifacts.LineageEntry{},
	}
}

// hold records lineage, whose last entry is a version the party holds.
func (m *lineageMemory) hold(lineage []artifacts.LineageEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.known[lineage[len(lineage)-1].Manifest.Hash()] = slices.Clone(lineage)
}

// lineageOf is the lineage up to the held version with vaultHash.
func (m *lineageMemory) lineageOf(vaultHash string) ([]artifacts.LineageEntry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	lineage, ok := m.known[vaultHash]

	return slices.Clone(lineage), ok
}

// invite records that the party was invited, as a newcomer, to the version
// with vaultHash on lineage, which ends at the version it follows.
func (m *lineageMemory) invite(vaultHash string, lineage []artifacts.LineageEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.invited[vaultHash] = slices.Clone(lineage)
}

// invitation is the lineage the party was invited to vaultHash on.
func (m *lineageMemory) invitation(vaultHash string) ([]artifacts.LineageEntry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	lineage, ok := m.invited[vaultHash]

	return slices.Clone(lineage), ok
}
