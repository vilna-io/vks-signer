package backupservice_test

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// switching is newWorld's node B once the vault moved on to its next
// version, C's seat given to D, while B and A kept theirs: B holds the
// account under made, the certificate of the vault's first version, and
// next continues it under the next version at key epoch one.
type switching struct {
	*world

	made backuptest.Account
	next backuptest.Account
}

func newSwitching(t *testing.T) *switching {
	t.Helper()

	live := newWorld(t)
	live.succeed(t)

	return &switching{
		world: live, made: live.account, next: backuptest.Recertified(t, live.account, live.current, 1),
	}
}

// switchAccount writes the rows the switch from made to next leaves, and
// makes next the account the world's frames and copies are made for.
func (s *switching) switchAccount(t *testing.T) {
	t.Helper()

	backuptest.StoreSwitch(t, s.database, s.self, &s.made, &s.next)
	s.account = s.next
}

// attestedUnder stores an attested round of the account under the current
// version and the certificate of certificateHash, through the product's
// repository and one write at a time, as a round start and its attestation
// leave it, with no copy of the node's own.
func (s *switching) attestedUnder(t *testing.T, certificateHash string) {
	t.Helper()

	roundID := s.roundID(t)
	keys := s.keysWith(nil)
	set := backuptest.KeySet(t, s.current, s.all, keys)
	now := s.clock.now()

	s.inVaultUnit(t, func(ctx context.Context, store *postgres.BackupRepo) {
		record, recorded, err := store.Account(ctx, s.account.ID)
		require.NoError(t, err)

		if !recorded {
			record = backup.AccountRounds{AccountID: s.account.ID, VaultID: s.vaultID}
		}

		record.GreatestRoundID = roundID
		require.NoError(t, store.PutAccount(ctx, record, now))

		require.NoError(t, store.InsertRound(ctx, backup.Round{
			AccountID: s.account.ID, RoundID: roundID, VaultID: s.vaultID, VaultHash: s.current.Hash(),
			KeySet: set, CertificateHash: certificateHash, State: backup.RoundStateStarted, StartedAt: now,
		}))
		require.NoError(t, store.RecordAttestation(ctx, s.account.ID, roundID, backup.Signed{
			Canonical:         []byte("attestation of " + roundID.String()),
			IdentitySignature: bytes.Repeat([]byte{0xa1}, 64),
		}, nil, now))
	})
}

// A round B started under made is not read under next once the account
// switched: its copies are refused as a moved certificate, nothing is
// stored or signed, and the round keeps made's hash.
func TestARoundOfAnEarlierCertificateIsNotReadUnderTheNewOne(t *testing.T) {
	t.Parallel()

	live := newSwitching(t)
	alice := live.all[0]
	round := live.started(t)
	require.Equal(t, live.made.Certificate.Hash(), round.CertificateHash)

	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	live.switchAccount(t)

	library := &verifyLibrary{Library: live.self.Backend}
	signer := &attestationSigner{Signer: live.self.Custodian}

	requireRefused(t, live.verify(t, frame, func(p *backupservice.RoundsParams) {
		p.Library, p.Signer = library, signer
	}), backup.RefusalCertificateMoved)
	require.Zero(t, library.calls())
	require.Zero(t, signer.signed.Load())
	require.Equal(t, [2]int{}, live.copyRows(t))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)
	require.Nil(t, stored.Attestation)
	require.Equal(t, live.made.Certificate.Hash(), stored.CertificateHash)
}

// A round started after the switch runs under next: it is stored with
// next's hash, B publishes from its share of key epoch one, and its copy
// carries the own public share next records for B's seat; A's copy of its
// own share passes under next, and the round is attested with the two
// copies. D, the newcomer, holds no share and publishes none.
func TestARoundAfterASwitchRunsUnderTheNewCertificate(t *testing.T) {
	t.Parallel()

	live := newSwitching(t)
	alice := live.all[0]
	live.switchAccount(t)

	opened := &epochCustody{Custody: custody{custodian: live.self.Custodian}}
	frame := live.frame(t)
	requirePublished(t, live.start(t, frame, func(p *backupservice.RoundsParams) { p.Custody = opened }))
	require.Equal(t, []uint64{1}, opened.opened(), "the share opened is not the one of key epoch one")

	round, found := live.storedRound(t, live.account.ID, frame.RoundID)
	require.True(t, found)
	require.Equal(t, live.next.Certificate.Hash(), round.CertificateHash)
	require.Nil(t, round.CertificateFile, "a node that holds the account keeps no certificate file")

	copied, err := artifacts.DecodeShareBackup(round.OwnCopy.Canonical)
	require.NoError(t, err)
	require.Equal(t, recordedShare(t, live.next.Certificate, live.seatOf(t, live.self)), copied.OwnPublicShare)

	listed := map[string]pairing.SignedArtifact{
		live.seatOf(t, alice): live.copyOf(t, alice, round), live.seatOf(t, live.self): ownCopy(t, round),
	}
	live.requireAttested(t, live.verify(t, copiesFrame(round, slices.Collect(maps.Values(listed))...)),
		round, listed)
}

// A copy from C, who held a seat under made and holds none under next, is
// refused in a round under next: alone it leaves nothing verified and no
// row, and beside the honest copies it is left out of the attestation and
// not stored.
func TestACopyFromTheLeavingHolderIsRefusedUnderTheNewCertificate(t *testing.T) {
	t.Parallel()

	live := newSwitching(t)
	alice, carol := live.all[0], live.all[2]
	live.switchAccount(t)

	round := live.started(t)
	require.Equal(t, live.next.Certificate.Hash(), round.CertificateHash)

	leftSeat, seated := live.first.SeatOf(carol.ID.UUID())
	require.True(t, seated)

	leaver := live.copyWith(t, carol, round, backuptest.CopyMaking{Seat: leftSeat})

	requireRefused(t, live.verify(t, copiesFrame(round, leaver)), backup.RefusalNothingVerified)
	require.Equal(t, [2]int{}, live.copyRows(t))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)

	listed := map[string]pairing.SignedArtifact{
		live.seatOf(t, alice): live.copyOf(t, alice, round), live.seatOf(t, live.self): ownCopy(t, round),
	}
	live.requireAttested(t, live.verify(t, copiesFrame(round, append(slices.Collect(maps.Values(listed)), leaver)...)),
		round, listed)

	seats := make([]string, 0, len(listed))
	for _, held := range live.copiesOf(t, round) {
		require.NotEqual(t, carol.ID, held.SignerID, "the leaving holder's copy was stored")

		seats = append(seats, held.Seat)
	}

	require.Equal(t, sortedSeats(live.seatOf(t, alice), live.seatOf(t, live.self)), sortedSeats(seats...))
}

// A start that carries made's certificate to B after the switch is refused
// as not current: a node that holds the account takes part in a round only
// under its own active certificate. Nothing is stored or answered, and a
// certificate at key epoch 0 is never handed to the switch.
func TestARoundStartCarryingTheAccountsEarlierCertificateIsRefused(t *testing.T) {
	t.Parallel()

	live := newSwitching(t)
	live.switchAccount(t)

	before := live.backupRows(t)
	switcher := backupservice.NewMockSwitcher(t)

	frame := live.frame(t)
	frame.Certificate = certificateFrame(live.made.Certificate)
	requireRefused(t, live.start(t, frame, func(p *backupservice.RoundsParams) { p.Switches = switcher }),
		backup.RefusalCertificateNotCurrent)

	_, found := live.storedRound(t, live.account.ID, frame.RoundID)
	require.False(t, found, "the round was stored")
	require.Equal(t, before, live.backupRows(t))
}

// Eight attested rounds under a certificate the account left do not fill
// the limit of the certificate it switched to: a start under next is
// taken part in, and only eight attested rounds under next refuse the
// ninth start.
func TestRoundsOfALeftCertificateDoNotFillTheCap(t *testing.T) {
	t.Parallel()

	live := newSwitching(t)

	for range backup.MaxUnconfirmedRounds {
		live.attestedUnder(t, live.made.Certificate.Hash())
	}

	requireRefused(t, live.start(t, live.frame(t)), backup.RefusalRoundLimit)

	live.switchAccount(t)

	frame := live.frame(t)
	requirePublished(t, live.start(t, frame))
	live.attest(t, frame.RoundID)

	for range backup.MaxUnconfirmedRounds - 1 {
		live.attestedUnder(t, live.next.Certificate.Hash())
	}

	requireRefused(t, live.start(t, live.frame(t)), backup.RefusalRoundLimit)
}

// recordedShare is the own public share certificate records for seat.
func recordedShare(t *testing.T, certificate *artifacts.AccountCertificate, seat string) []byte {
	t.Helper()

	for _, attestation := range certificate.KeyAttestations {
		if attestation != nil && attestation.Seat == seat {
			return attestation.OwnPublicShare
		}
	}

	require.Failf(t, "no own public share", "the certificate records none for seat %s", seat)

	return nil
}

// epochCustody records the key epoch of each share it opens.
type epochCustody struct {
	backupservice.Custody

	mu     sync.Mutex
	epochs []uint64
}

func (c *epochCustody) OpenMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	c.mu.Lock()
	c.epochs = append(c.epochs, binding.KeyEpoch)
	c.mu.Unlock()

	return c.Custody.OpenMaterial(ctx, binding, sealed)
}

func (c *epochCustody) opened() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return slices.Clone(c.epochs)
}
