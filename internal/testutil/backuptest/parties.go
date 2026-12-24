package backuptest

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

	"github.com/vilna-io/vks-signer/internal/domain/ids"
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
		lineages:   &lineageMemory{mu: sync.Mutex{}, previous: map[string]artifacts.VaultManifest{}},
	}
}

// participant is how a vault version pins the party: by its two real
// fingerprints, on seat (empty for a first-layout version).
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

// lineageMemory is what a party was shown of the versions it was invited
// to: the version each one follows, by the invited version's hash. A
// newcomer joins a vault through it, because the lineage entry of a version
// names its predecessor by hash alone.
type lineageMemory struct {
	mu       sync.Mutex
	previous map[string]artifacts.VaultManifest
}

func (m *lineageMemory) remember(entry artifacts.LineageEntry, previous artifacts.VaultManifest) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.previous[entry.Manifest.Hash()] = previous
}

func (m *lineageMemory) previousOf(vaultHash string) (artifacts.VaultManifest, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	previous, ok := m.previous[vaultHash]

	return previous, ok
}
