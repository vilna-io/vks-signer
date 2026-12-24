package backuptest_test

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// chains is the set the fixture's EVM account is certified and verified
// under.
//
//nolint:exhaustive // the fixture's account names one format, so the set carries exactly its family.
func chains() chain.Set { return chain.Set{protocol.FamilyEVM: evm.Family{}} }

func migrations() string {
	return filepath.Join("..", "..", "..", "database", "postgres", "migrations")
}

// world is three holders of a two-of-three vault and one account of it.
type world struct {
	parties []backuptest.Party
	version artifacts.VaultManifest
	account backuptest.Account
}

func newWorld(t *testing.T, parties []backuptest.Party) world {
	t.Helper()

	version := backuptest.FirstVersion(t, parties, backuptest.AnyTwo(parties))

	return world{
		parties: parties,
		version: version,
		account: backuptest.CertifiedAccount(t, parties, version, chains()),
	}
}

// The certificate is one every holder accepts as its own: the full core
// verification passes under each holder's local view, built from the key its
// own share answers to, and under the binding a holder without the account
// uses.
func TestTheFixtureCertificatePassesFullVerification(t *testing.T) {
	t.Parallel()

	live := newWorld(t, backuptest.NewParties(t, 3))
	certificate := live.account.Certificate

	require.Len(t, certificate.Acceptances, 3)
	require.Len(t, certificate.DKGAttestations, 3)
	require.Len(t, certificate.ActivationTests, 3, "two of three has three minimal quorums")

	for _, party := range live.parties {
		publicKey, err := party.Backend.PublicKey(t.Context(), live.account.Manifest.Protocol.Suite,
			live.account.Shares[party.ID])
		require.NoError(t, err)

		local := artifact.Local{
			Vault:               live.version,
			AccountID:           live.account.ID,
			AccountManifestHash: live.account.Manifest.Hash(),
			KeyEpoch:            live.account.Manifest.KeyEpoch,
			PublicKey:           publicKey,
			Address:             addressOf(t, publicKey),
		}

		require.NoError(t, artifact.VerifyCertificate(certificate, local, chains()), "party %s", party.ID)
	}

	require.NoError(t, artifact.VerifyFinalCertificate(certificate, artifact.FinalBinding{
		AccountID: live.account.ID, VaultHashes: []string{live.version.Hash()},
	}, chains()))
}

// The successor replaces one holder with a newcomer, every participant
// accepts it, and once stored it is the current final version of the two
// kept holders and of the newcomer, each in a database of its own.
//
// The nodes are stored one after another, each in its own subtest, so the
// test holds one database at a time.
//
//nolint:paralleltest // the subtests run in turn to hold one database at a time.
func TestTheFixtureSuccessorIsFinalForEveryParty(t *testing.T) {
	parties := backuptest.NewParties(t, 4)
	holders, newcomer := parties[:3], parties[3]
	live := newWorld(t, holders)
	kept, leaving := holders[:2], holders[2]

	entry := backuptest.Successor(t, live.version, kept, newcomer, leaving.ID)

	require.NoError(t, entry.VerifyAcceptances())
	require.NoError(t, artifacts.VerifyLineage([]artifacts.LineageEntry{
		{Manifest: live.version, Acceptances: nil}, entry,
	}))

	_, leaves := entry.Manifest.SeatOf(leaving.ID.UUID())
	require.False(t, leaves, "the replaced holder keeps no seat")

	for index, party := range kept {
		t.Run(fmt.Sprintf("kept holder %d", index), func(t *testing.T) {
			db := pgtest.New(t, migrations())

			backuptest.StoreNode(t, db, party, live.version, &live.account)
			backuptest.StoreFinalSuccessor(t, db, party, entry)

			requireCurrentFinal(t, db, entry, vault.StateAccepted)
		})
	}

	t.Run("newcomer", func(t *testing.T) {
		db := pgtest.New(t, migrations())

		backuptest.StoreFinalSuccessor(t, db, newcomer, entry)

		requireCurrentFinal(t, db, entry, vault.StateJoined)
	})
}

func requireCurrentFinal(t *testing.T, db *pgtest.Database, entry artifacts.LineageEntry, state vault.State) {
	t.Helper()

	handle := postgres.NewHandle(db.Pool(t))
	vaultID := ids.VaultID(entry.Manifest.VaultID)

	current, found, err := postgres.NewVaultVersionRepo(handle).CurrentFinal(t.Context(), vaultID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, entry.Manifest.Hash(), current.VaultHash)
	require.Equal(t, vault.VersionStatusFinal, current.Status)
	require.NotNil(t, current.Entry)
	require.Equal(t, entry.Canonical(), current.Entry.Canonical())

	row, found, err := postgres.NewVaultRepo(handle).GetByVaultID(t.Context(), vaultID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, state, row.State)
	require.Equal(t, vault.MembershipMember, row.Membership)
}

// Every party runs on a backend of its own: the backend is one process's
// library gate, and two parties of one ceremony sharing it could wait on
// each other inside a library call.
func TestEachPartyHasItsOwnBackend(t *testing.T) {
	t.Parallel()

	parties := backuptest.NewParties(t, 4)

	for i, party := range parties {
		require.NotNil(t, party.Backend)

		for _, other := range parties[i+1:] {
			require.NotSame(t, party.Backend, other.Backend, "parties %s and %s share a backend", party.ID, other.ID)
			require.NotSame(t, party.Custodian, other.Custodian)
			require.NotEqual(t, party.ID, other.ID)
		}
	}
}

// A stored node holds its share as the key generation left it: the active
// row opens under the node's own material custodian to the very material
// the ceremony produced, and the account is active on the certificate.
func TestAStoredNodeOpensItsShare(t *testing.T) {
	t.Parallel()

	live := newWorld(t, backuptest.NewParties(t, 3))
	self := live.parties[1]
	db := pgtest.New(t, migrations())

	backuptest.StoreNode(t, db, self, live.version, &live.account)

	handle := postgres.NewHandle(db.Pool(t))

	stored, found, err := postgres.NewMaterialRepo(handle).GetByAccountIDAndKeyEpoch(t.Context(), live.account.ID, 0)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, account.MaterialStateActive, stored.State)

	sealed, err := secret.DecodeSealed(stored.SealedBytes)
	require.NoError(t, err)

	opened, err := self.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
		AccountID: stored.AccountID, KeyEpoch: uint64(stored.KeyEpoch),
		Suite: stored.Suite, BackendVersion: stored.BackendVersion,
	}, sealed)
	require.NoError(t, err)
	t.Cleanup(opened.Zero)

	require.Equal(t, live.account.Shares[self.ID].Bytes(), opened.Bytes())

	row, found, err := postgres.NewAccountRepo(handle).GetByAccountID(t.Context(), live.account.ID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, account.StateActive, row.State)
	require.Equal(t, live.account.Certificate.Hash(), row.ActiveCertificateHash.Val)

	certificate, found, err := postgres.NewCertificateRepo(handle).GetByAccountIDAndKeyEpoch(
		t.Context(), live.account.ID, 0)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, live.account.Certificate.Canonical(), certificate.CertificateBytes)
}

// A minted round id is a well-formed UUIDv7 carrying the chosen time, which
// is what the round id rules read.
func TestARoundIDCarriesTheChosenTime(t *testing.T) {
	t.Parallel()

	instant := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	earlier := backuptest.RoundID(t, instant)
	later := backuptest.RoundID(t, instant.Add(time.Millisecond))

	_, ok := backup.CheckRoundID(later, earlier, instant)
	require.True(t, ok, "a later round id passes the rules against an earlier one")

	_, ok = backup.CheckRoundID(earlier, later, instant)
	require.False(t, ok)

	ahead := backuptest.RoundID(t, instant.Add(backup.MaxRoundIDLead+time.Second))
	refusal, ok := backup.CheckRoundID(ahead, ids.RoundID{}, instant)
	require.False(t, ok)
	require.Equal(t, backup.RefusalRoundIDAhead, refusal)
}

func addressOf(t *testing.T, publicKey []byte) string {
	t.Helper()

	family, err := chains().ForFormat(protocol.AddressFormatEVM)
	require.NoError(t, err)

	chainAccount, err := chain.NewAccount(protocol.AddressFormatEVM, publicKey)
	require.NoError(t, err)

	address, err := family.DeriveAddress(chainAccount)
	require.NoError(t, err)

	return address
}
