package backuptest_test

import (
	"context"
	"fmt"
	"slices"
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

// world is three holders of a two-of-three vault and one account of it, in
// the shape the product makes them: a first version that names seats and a
// certificate of the second layout.
type world struct {
	parties []backuptest.Party
	version artifacts.VaultManifest
	account backuptest.Account
}

func newWorld(t *testing.T, parties []backuptest.Party) world {
	t.Helper()

	version := backuptest.FirstVersionV2(t, parties, backuptest.AnyTwo(parties))

	return world{
		parties: parties,
		version: version,
		account: backuptest.CertifiedAccount(t, parties, version, chains()),
	}
}

// The first-layout certificate, as an earlier build's hub certified an
// account of a first-layout vault, is one every holder accepts as its own:
// the full core verification passes under each holder's local view, built
// from the key its own share answers to, and under the binding a holder
// without the account uses.
func TestTheLayoutOneFixtureCertificatePassesFullVerification(t *testing.T) {
	t.Parallel()

	start := time.Now()
	parties := backuptest.NewParties(t, 3)
	version := backuptest.FirstVersion(t, parties, backuptest.AnyTwo(parties))
	live := world{
		parties: parties, version: version,
		account: backuptest.CertifiedAccountV1(t, parties, version, chains()),
	}
	certificate := live.account.Certificate

	backuptest.RequireMintedSince(t, start, live.account)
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
		AccountID: live.account.ID, Chain: chainOf(live.version),
	}, chains()))
}

// chainOf is the chain by hash of a node whose current final version is the
// first version of the vault.
func chainOf(first artifacts.VaultManifest) []string { return []string{first.Hash()} }

// The second-layout certificate is one every holder accepts as its own,
// under a first version of either layout: the full core verification passes
// under each holder's local view, its seat in the version and the
// attestation it signed itself included, and under the binding a holder
// without the account uses.
func TestTheLayoutTwoFixtureCertificatePassesFullVerification(t *testing.T) {
	t.Parallel()

	for name, first := range map[string]func(*testing.T, []backuptest.Party) artifacts.VaultManifest{
		"a first version of the first layout": func(t *testing.T, parties []backuptest.Party) artifacts.VaultManifest {
			t.Helper()

			return backuptest.FirstVersion(t, parties, backuptest.AnyTwo(parties))
		},
		"a first version that names seats": func(t *testing.T, parties []backuptest.Party) artifacts.VaultManifest {
			t.Helper()

			return backuptest.FirstVersionV2(t, parties, backuptest.AnyTwo(parties))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			start := time.Now()
			parties := backuptest.NewParties(t, 3)
			version := first(t, parties)
			certified := backuptest.CertifiedAccount(t, parties, version, chains())
			certificate := certified.Certificate

			backuptest.RequireMintedSince(t, start, certified)

			require.Equal(t, artifacts.AccountCertificateVersion2, certificate.Version)
			require.Len(t, certificate.KeyAttestations, 3)
			require.Empty(t, certificate.DKGAttestations)
			require.Len(t, certificate.Acceptances, 3)

			require.Len(t, certified.Attested, 3)

			for _, party := range parties {
				seat, seated := version.SeatOf(party.ID.UUID())
				require.True(t, seated)

				signed, attested := certified.Attested[party.ID]
				require.True(t, attested, "party %s signed no key attestation", party.ID)

				local := artifact.Local{
					Vault:               version,
					AccountID:           certified.ID,
					AccountManifestHash: certified.Manifest.Hash(),
					KeyEpoch:            certified.Manifest.KeyEpoch,
					PublicKey:           certificate.PublicKey,
					Address:             certificate.Address,
					Seat:                seat,
					KeyAttestation:      signed,
					Chain:               chainOf(version),
				}

				require.NoError(t, artifact.VerifyCertificate(certificate, local, chains()), "party %s", party.ID)
			}

			require.NoError(t, artifact.VerifyFinalCertificate(certificate, artifact.FinalBinding{
				AccountID: certified.ID, Chain: chainOf(version),
			}, chains()))
		})
	}
}

// The successor replaces one holder with a newcomer, every participant
// accepts it, and once stored it is the current final version of the two
// kept holders, of the leaving holder, which gives up its seat, and of the
// newcomer, each in a database of its own.
func TestTheFixtureSuccessorIsFinalForEveryParty(t *testing.T) {
	t.Parallel()

	start := time.Now()
	parties := backuptest.NewParties(t, 4)
	holders, newcomer := parties[:3], parties[3]
	live := newWorld(t, holders)
	backuptest.RequireMintedSince(t, start, live.account)
	kept, leaving := holders[:2], holders[2]

	entry := backuptest.Successor(t, live.version, kept, newcomer, leaving.ID)

	require.NoError(t, entry.VerifyAcceptances())

	_, leaves := entry.Manifest.SeatOf(leaving.ID.UUID())
	require.False(t, leaves, "the replaced holder keeps no seat")

	for index, party := range kept {
		t.Run(fmt.Sprintf("kept holder %d", index), func(t *testing.T) {
			t.Parallel()

			db := pgtest.Clone(t)

			backuptest.StoreNode(t, db, party, live.version, &live.account)
			backuptest.StoreFinalSuccessor(t, db, party, entry)

			node := readNode(t, db, entry)
			node.requireFinal(t, entry, vault.StateAccepted, vault.MembershipMember)
			node.requireStep(t, live.version, entry)
			node.requireKnownAs(t, entry.Manifest, vault.KnownOriginChain)
		})
	}

	t.Run("leaving holder", func(t *testing.T) {
		t.Parallel()

		db := pgtest.Clone(t)

		backuptest.StoreNode(t, db, leaving, live.version, &live.account)
		backuptest.StoreFinalSuccessor(t, db, leaving, entry)

		node := readNode(t, db, entry)
		node.requireFinal(t, entry, vault.StateAccepted, vault.MembershipReplaced)
		node.requireStep(t, live.version, entry)
	})

	t.Run("newcomer", func(t *testing.T) {
		t.Parallel()

		db := pgtest.Clone(t)

		backuptest.StoreFinalSuccessor(t, db, newcomer, entry)

		node := readNode(t, db, entry)
		node.requireFinal(t, entry, vault.StateJoined, vault.MembershipMember)
		node.requireStep(t, live.version, entry)
		node.requireKnownAs(t, entry.Manifest, vault.KnownOriginAcceptedProposal)
		node.requireIdentity(t, newcomer.ID)
		node.requireLineage(t, live.version, entry)
	})
}

// One seat is replaced twice in a row: the first newcomer joins and then
// gives the seat up to the second, which joins on the whole lineage from the
// vault's first version, and the kept holders follow both versions.
func TestASeatReplacedTwiceIsFinalForEveryParty(t *testing.T) {
	t.Parallel()

	start := time.Now()
	parties := backuptest.NewParties(t, 5)
	holders, first, second := parties[:3], parties[3], parties[4]
	live := newWorld(t, holders)
	backuptest.RequireMintedSince(t, start, live.account)
	kept, leaving := holders[:2], holders[2]

	middle := backuptest.Successor(t, live.version, kept, first, leaving.ID)
	last := backuptest.Successor(t, middle.Manifest, kept, second, first.ID)

	seat, ok := live.version.SeatOf(leaving.ID.UUID())
	require.True(t, ok)

	for _, version := range []artifacts.VaultManifest{middle.Manifest, last.Manifest} {
		_, held := version.HolderOf(seat)
		require.True(t, held)
	}

	t.Run("kept holder", func(t *testing.T) {
		t.Parallel()

		database := pgtest.Clone(t)

		backuptest.StoreNode(t, database, kept[0], live.version, &live.account)
		backuptest.StoreFinalSuccessor(t, database, kept[0], middle)
		backuptest.StoreFinalSuccessor(t, database, kept[0], last)

		node := readNode(t, database, last)
		node.requireFinal(t, last, vault.StateAccepted, vault.MembershipMember)
		node.requireStep(t, live.version, middle)
		node.requireStep(t, middle.Manifest, last)
	})

	t.Run("first newcomer", func(t *testing.T) {
		t.Parallel()

		db := pgtest.Clone(t)

		backuptest.StoreFinalSuccessor(t, db, first, middle)
		backuptest.StoreFinalSuccessor(t, db, first, last)

		node := readNode(t, db, last)
		node.requireFinal(t, last, vault.StateJoined, vault.MembershipReplaced)
		node.requireStep(t, middle.Manifest, last)
	})

	t.Run("second newcomer", func(t *testing.T) {
		t.Parallel()

		db := pgtest.Clone(t)

		backuptest.StoreFinalSuccessor(t, db, second, last)

		node := readNode(t, db, last)
		node.requireFinal(t, last, vault.StateJoined, vault.MembershipMember)
		node.requireStep(t, live.version, middle)
		node.requireStep(t, middle.Manifest, last)
		node.requireKnownAs(t, live.version, vault.KnownOriginChain)
		node.requireKnownAs(t, middle.Manifest, vault.KnownOriginChain)
		node.requireKnownAs(t, last.Manifest, vault.KnownOriginAcceptedProposal)
		node.requireLineage(t, live.version, middle, last)
	})
}

// node is what one node's database holds of a vault, read back.
type node struct {
	current  vault.Version
	memory   vault.Memory
	signerID ids.SignerID
}

func readNode(t *testing.T, db *pgtest.Database, entry artifacts.LineageEntry) node {
	t.Helper()

	handle := postgres.NewHandle(db.Pool(t, pgtest.Owner, 3))
	vaultID := ids.VaultID(entry.Manifest.VaultID)
	versions := postgres.NewVaultVersionRepo(handle)

	var read node

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		current, found, err := versions.CurrentFinal(ctx, vaultID)
		require.NoError(t, err)
		require.True(t, found)

		read.current = current
		read.memory, err = versions.LoadMemory(ctx, vaultID)
		require.NoError(t, err)

		identity, found, err := postgres.NewIdentityRepo(handle).Get(ctx)
		require.NoError(t, err)
		require.True(t, found, "every node holds its identity")

		read.signerID = identity.SignerID

		return nil
	}))

	return read
}

func (n node) requireFinal(
	t *testing.T, entry artifacts.LineageEntry, state vault.State, membership vault.Membership,
) {
	t.Helper()

	require.Equal(t, entry.Manifest.Hash(), n.current.VaultHash)
	require.Equal(t, vault.VersionStatusFinal, n.current.Status)
	require.NotNil(t, n.current.Entry)
	require.Equal(t, entry.Canonical(), n.current.Entry.Canonical())
	require.Equal(t, state, n.memory.Vault.State)
	require.Equal(t, membership, n.memory.Vault.Membership)
}

// requireStep checks what entry becoming final after previous recorded: its
// participants known from it, and the holders it removed. The first record
// of a participant from a version is kept, so participants of the proposal a
// newcomer joined with stay known from its managers' acceptance
// (accepted_proposal) and every other version's from the chain.
func (n node) requireStep(t *testing.T, previous artifacts.VaultManifest, entry artifacts.LineageEntry) {
	t.Helper()

	n.requireKnownAs(t, entry.Manifest, "")

	removed := vault.RemovedBy(previous, entry.Manifest)
	require.NotEmpty(t, removed)

	for _, holder := range removed {
		require.True(t, slices.ContainsFunc(n.memory.Removed, func(gone vault.RemovedParticipant) bool {
			return gone.SignerID == ids.SignerID(holder.SignerID) && gone.RemovedByVaultHash == entry.Manifest.Hash()
		}), "holder %s is not recorded as removed by the version", holder.SignerID)
	}
}

// requireKnownAs checks that every participant of version is known from it,
// with origin unless origin is empty.
func (n node) requireKnownAs(t *testing.T, version artifacts.VaultManifest, origin vault.KnownOrigin) {
	t.Helper()

	for _, participant := range version.Participants {
		require.True(t, slices.ContainsFunc(n.memory.Known, func(known vault.KnownParticipant) bool {
			return (origin == "" || known.Origin == origin) && known.SignerID == ids.SignerID(participant.SignerID) &&
				known.SourceVaultHash == version.Hash()
		}), "participant %s is not known as %s from the version", participant.SignerID, origin)
	}
}

func (n node) requireIdentity(t *testing.T, self ids.SignerID) {
	t.Helper()

	require.Equal(t, self, n.signerID)
}

// requireLineage checks that the node's final versions, read back, are the
// lineage from the vault's first version and that it verifies.
func (n node) requireLineage(t *testing.T, root artifacts.VaultManifest, entries ...artifacts.LineageEntry) {
	t.Helper()

	require.Equal(t, root.Hash(), n.memory.Vault.VaultHash)

	stored := make([]artifacts.LineageEntry, 0, 1+len(entries))

	first := artifacts.LineageEntry{Manifest: n.memory.Vault.Manifest, Acceptances: nil}
	if n.memory.Vault.RootEntry != nil {
		first = *n.memory.Vault.RootEntry
	}

	stored = append(stored, first)

	for _, want := range entries {
		index := slices.IndexFunc(n.memory.Versions, func(version vault.Version) bool {
			return version.VaultHash == want.Manifest.Hash()
		})
		require.GreaterOrEqual(t, index, 0, "the node does not hold version %d", want.Manifest.Sequence)

		version := n.memory.Versions[index]
		require.Equal(t, vault.VersionStatusFinal, version.Status)
		require.NotNil(t, version.Entry)

		stored = append(stored, *version.Entry)
	}

	require.NoError(t, artifacts.VerifyLineage(stored))
}

// Every party runs on a backend of its own: the backend is one process's
// library gate, and two parties of one ceremony sharing it could wait on
// each other inside a library call.
func TestEachPartyHasItsOwnBackend(t *testing.T) {
	t.Parallel()

	start := time.Now().Truncate(time.Millisecond)
	parties := backuptest.NewParties(t, 4)

	for i, party := range parties {
		require.NotNil(t, party.Backend)
		require.GreaterOrEqual(t, party.Identity.CreatedAtUnixMs, start.UnixMilli(),
			"party %s was made before the test began", party.ID)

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

	start := time.Now()
	live := newWorld(t, backuptest.NewParties(t, 3))
	backuptest.RequireMintedSince(t, start, live.account)
	self := live.parties[1]
	db := pgtest.Clone(t)

	backuptest.StoreNode(t, db, self, live.version, &live.account)

	handle := postgres.NewHandle(db.Pool(t, pgtest.Owner, 3))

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
