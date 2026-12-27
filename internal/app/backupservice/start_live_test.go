package backupservice_test

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// A start under the node's current final version is answered with the
// node's signed copy of its share: it passes the round's checks against the
// node's own version and certificate, it is made under the label of the
// node's own values and to the key set the node built, and the round is
// stored started with that copy, its key set and the holders'
// announcements, with no audit event.
func TestAStartUnderTheCurrentFinalVersionPublishesASignedCopy(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	frame := live.frame(t)

	outcome := live.start(t, frame)
	requirePublished(t, outcome)

	copied, err := artifacts.DecodeShareBackup(outcome.Answer.Canonical)
	require.NoError(t, err)

	copied.IdentitySignature = outcome.Answer.IdentitySignature
	set := live.keySet(t, frame)

	require.NoError(t, artifacts.CheckBackupForRound(copied, live.self.Identity.IdentityPublicKey, live.current,
		live.account.Certificate, frame.RoundID.UUID(), set.Hash()))
	require.Equal(t, set.Hash(), copied.KeySetHash)
	require.Equal(t, live.current.Hash(), copied.VaultHash)
	require.Equal(t, live.self.ID.UUID(), copied.SignerID)

	seat, seated := live.current.SeatOf(live.self.ID.UUID())
	require.True(t, seated)
	require.Equal(t, seat, copied.Seat)

	want, err := artifacts.BackupLabel(
		live.vaultID.UUID(), live.account.ID.UUID(), seat, live.current.Hash(), set.Hash())
	require.NoError(t, err)

	label, err := copied.Label()
	require.NoError(t, err)
	require.Equal(t, want, label)

	round, found := live.storedRound(t, live.account.ID, frame.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, round.State)
	require.Equal(t, outcome.Answer, round.OwnCopy)
	require.Equal(t, set.Hash(), round.KeySet.Hash())
	require.Equal(t, live.account.Certificate.Hash(), round.CertificateHash)
	require.Nil(t, round.CertificateFile, "a node that holds the account keeps no certificate file")

	record, recorded := live.backupRecord(t, live.account.ID)
	require.True(t, recorded)
	require.Equal(t, frame.RoundID, record.GreatestRoundID)

	require.Equal(t, 2, live.count(t, "SELECT count(*) FROM recovery_keys_seen"))
	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM audit_events"), "a start appended an audit event")
}

// Under a vault's first version the holders' identity keys come from the
// account's certificate: from its key attestations in the second layout,
// from its key generation attestations in the first. A round runs in full
// for each pairing a node holds: a second-layout certificate in a vault
// whose first version names seats, the same certificate in a first-layout
// vault an earlier build made, and a first-layout certificate an earlier
// build made there. The node publishes its own copy, the others' copies
// verify, and the round is attested.
func TestARoundUnderAFirstVersionReadsHolderKeysFromTheCertificate(t *testing.T) {
	t.Parallel()

	for name, made := range map[string]shape{
		"a second-layout certificate in a vault that names seats": currentShape(),
		"a second-layout certificate in a first-layout vault":     mixedShape(),
		"a first-layout certificate in a first-layout vault":      earlierShape(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newWorldIn(t, made)
			alice, carol := live.all[0], live.all[2]
			require.Equal(t, live.first.Hash(), live.current.Hash(), "the round is not under the first version")

			frame := live.frame(t)
			requirePublished(t, live.start(t, frame))

			round, found := live.storedRound(t, live.account.ID, frame.RoundID)
			require.True(t, found)

			listed := map[string]pairing.SignedArtifact{
				live.seatOf(t, alice): live.copyOf(t, alice, round), live.seatOf(t, live.self): ownCopy(t, round),
				live.seatOf(t, carol): live.copyOf(t, carol, round),
			}
			live.requireAttested(t, live.verify(t, copiesFrame(round, slices.Collect(maps.Values(listed))...)),
				round, listed)
		})
	}
}

// A start naming any version but the node's current final one is refused
// before anything is computed or stored: an earlier final version, a
// pending proposal, the first version of a vault the node is still joining,
// and a hash the node never stored.
func TestAStartForAnotherVersionIsRefused(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	earlier := live.current.Hash()
	live.succeed(t)

	holders := live.others[:3]
	joiningFirst := live.shape.first(t, holders, backuptest.AnyTwo(holders))
	proposal := backuptest.Successor(t, joiningFirst, holders[:2], live.self, holders[2].ID)
	backuptest.StoreJoining(t, live.database, live.self, proposal)

	library := &shareLibrary{Library: live.self.Backend}
	before := live.backupRows(t)

	for _, named := range []struct {
		name   string
		hash   string
		reason backup.Refusal
	}{
		{"an earlier final version", earlier, backup.RefusalNotCurrentVersion},
		{"a pending proposal", proposal.Manifest.Hash(), backup.RefusalNotCurrentVersion},
		{"a vault the node is joining", joiningFirst.Hash(), backup.RefusalNotCurrentVersion},
		{"an unknown hash", "sha256:" + string(bytes.Repeat([]byte("0"), 64)), backup.RefusalUnknownVault},
	} {
		frame := live.frame(t)
		frame.VaultHash = named.hash

		outcome := live.start(t, frame, func(p *backupservice.RoundsParams) { p.Library = library })
		requireRefused(t, outcome, named.reason)
		require.Equal(t, before, live.backupRows(t), named.name)
	}

	require.Zero(t, library.calls(), "the library was called for a refused start")
}

// A node takes no part in a vault whose current final version does not seat
// it, whose seat it gave up while its chain still seats it, or that is
// marked restored. A seat given up between the first judgement and the unit
// is refused under the vault's lock, and the copy made meanwhile is
// discarded.
func TestAStartIsRefusedWithoutASeatMembershipOrWhenRestored(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol, dave := live.all[0], live.all[2], live.all[3]
	holders := live.all[:3]

	unseated := live.shape.first(t, holders, backuptest.AnyTwo(holders))
	backuptest.StoreAccepted(t, live.database, live.self, unseated)
	removing := backuptest.Successor(t, unseated, []backuptest.Party{alice, carol}, dave, live.self.ID)
	backuptest.StoreFinalSuccessor(t, live.database, live.self, removing)

	givenUp := live.shape.first(t, holders, backuptest.AnyTwo(holders))
	backuptest.StoreAccepted(t, live.database, live.self, givenUp)
	backuptest.GiveUpSeat(t, live.database, live.self,
		backuptest.Successor(t, givenUp, []backuptest.Party{alice, carol}, dave, live.self.ID))

	restored := live.shape.first(t, holders, backuptest.AnyTwo(holders))
	backuptest.StoreAccepted(t, live.database, live.self, restored)
	live.markRestored(t, ids.VaultID(restored.VaultID))

	before := live.backupRows(t)

	for _, named := range []struct {
		hash   string
		reason backup.Refusal
	}{
		{removing.Manifest.Hash(), backup.RefusalNoSeat},
		{givenUp.Hash(), backup.RefusalNotMember},
		{restored.Hash(), backup.RefusalRestored},
	} {
		frame := live.frame(t)
		frame.VaultHash = named.hash

		requireRefused(t, live.start(t, frame), named.reason)
		require.Equal(t, before, live.backupRows(t))
	}

	leaving := backuptest.Successor(t, live.first, []backuptest.Party{alice, carol}, dave, live.self.ID)
	library := &shareLibrary{Library: live.self.Backend}
	signer := &copySigner{Signer: live.self.Custodian, before: func() {
		backuptest.GiveUpSeat(t, live.database, live.self, leaving)
	}}

	outcome := live.start(t, live.frame(t), func(p *backupservice.RoundsParams) {
		p.Library, p.Signer = library, signer
	})
	requireRefused(t, outcome, backup.RefusalNotMember)
	require.Equal(t, 1, library.calls(), "the copy was not made before the unit")
	require.Equal(t, int32(1), signer.signed.Load())
	require.Equal(t, before, live.backupRows(t), "a copy made for a seat given up was stored")
}

// An active certificate of the node's own account that changes between the
// first look and the unit is judged again under the vault's lock: the copy
// made under the old one is discarded and nothing is stored.
func TestACertificateThatMovesBeforeTheUnitDiscardsTheCopy(t *testing.T) {
	t.Parallel()

	live := newWorld(t)

	var moved atomic.Bool

	library := &shareLibrary{Library: live.self.Backend}
	signer := &copySigner{Signer: live.self.Custodian, before: func() { moved.Store(true) }}

	outcome := live.start(t, live.frame(t), live.movingCertificate(t, &moved), func(p *backupservice.RoundsParams) {
		p.Library, p.Signer = library, signer
	})
	requireRefused(t, outcome, backup.RefusalCertificateMoved)
	require.Equal(t, 1, library.calls(), "the copy was not made before the unit")
	require.Equal(t, int32(1), signer.signed.Load())
	require.Equal(t, [4]int{}, live.backupRows(t), "a copy made under a moved certificate was stored")
}

// An account the first look held and the unit no longer finds is judged a
// moved certificate under the vault's lock: the copy is discarded and
// nothing is stored.
func TestAnAccountThatGoesBeforeTheUnitDiscardsTheCopy(t *testing.T) {
	t.Parallel()

	live := newWorld(t)

	var gone atomic.Bool

	signer := &copySigner{Signer: live.self.Custodian, before: func() { gone.Store(true) }}

	outcome := live.start(t, live.frame(t), vanishingAccount(&gone), func(p *backupservice.RoundsParams) {
		p.Signer = signer
	})
	requireRefused(t, outcome, backup.RefusalCertificateMoved)
	require.Equal(t, int32(1), signer.signed.Load(), "the copy was not made before the unit")
	require.Equal(t, [4]int{}, live.backupRows(t))
}

// A version conflict the node recorded in the vault does not keep it from
// taking part in a round under its current final version.
func TestARecordedConflictDoesNotStopARound(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	live.succeed(t)

	kept := []backuptest.Party{live.all[0], live.self}
	conflicting := backuptest.Successor(t, live.first, kept, live.all[4], live.all[2].ID)
	backuptest.StoreConflict(t, live.database, live.self, conflicting)
	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM vault_conflicts"))

	requirePublished(t, live.start(t, live.frame(t)))
}

// The node builds the key set itself from the holders' identity keys it
// verified: a key of a non-participant, a key whose signature is not its
// holder's, a missing holder, two holders announcing one public key and a
// key of another vault each refuse the set, and nothing is stored.
func TestAKeySetWithAForeignKeyIsRefused(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol, erin := live.all[0], live.all[2], live.all[4]

	shared := backuptest.RecoveryPublicKey(t, alice)
	announcedCarol := live.announced[carol.ID]

	foreignSignature := pairing.SignedArtifact{
		Canonical: announcedCarol.Canonical, IdentitySignature: live.announced[alice.ID].IdentitySignature,
	}

	cases := map[string][]pairing.SignedArtifact{
		"a non-participant's key": live.keysWith(map[ids.SignerID]pairing.SignedArtifact{
			carol.ID: live.announce(t, erin, live.vaultID, 1, backuptest.RecoveryPublicKey(t, erin)),
		}),
		"a key signed by another identity": live.keysWith(map[ids.SignerID]pairing.SignedArtifact{
			carol.ID: foreignSignature,
		}),
		"a holder missing": {live.ownAnnouncement(), live.announced[alice.ID]},
		"two holders with one public key": live.keysWith(map[ids.SignerID]pairing.SignedArtifact{
			alice.ID: live.announce(t, alice, live.vaultID, 1, shared),
			carol.ID: live.announce(t, carol, live.vaultID, 1, shared),
		}),
		"a key of another vault": live.keysWith(map[ids.SignerID]pairing.SignedArtifact{
			carol.ID: live.announce(t, carol, ids.VaultID(uuid.Must(uuid.NewV7())), 1,
				backuptest.RecoveryPublicKey(t, carol)),
		}),
	}

	library := &shareLibrary{Library: live.self.Backend}

	for name, keys := range cases {
		outcome := live.start(t, live.frameWith(t, keys), func(p *backupservice.RoundsParams) { p.Library = library })
		requireRefused(t, outcome, backup.RefusalKeySetRefused)
		require.Equal(t, [4]int{}, live.backupRows(t), name)
	}

	require.Zero(t, library.calls())
	requirePublished(t, live.start(t, live.frame(t)))
}

// Each holder's announcement is judged against the newest the node saw from
// it: a lower issue is refused; the same issue under another key is
// refused and recorded once as a conflict over any number of such frames; a
// higher issue is refused until twelve hours after the node accepted the one
// it holds; a replay of the announcement the node holds is accepted and
// records nothing.
func TestAReplayedAnnouncementIsRefused(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	const conflictEvent = "recovery_key_conflict_recorded"

	requirePublished(t, live.start(t, live.frame(t)))
	requirePublished(t, live.start(t, live.frame(t)))
	require.Zero(t, live.eventsOf(t, conflictEvent), "a replay of the stored announcement recorded a conflict")

	otherKey := live.announce(t, alice, live.vaultID, 1, backuptest.RecoveryPublicKey(t, alice))
	rounds, seen := live.roundsSnapshot(t), live.seenSnapshot(t)

	for range 3 {
		frame := live.frameWith(t, live.keysWith(map[ids.SignerID]pairing.SignedArtifact{alice.ID: otherKey}))
		requireRefused(t, live.start(t, frame), backup.RefusalReplayedKey)
	}

	require.Equal(t, 1, live.eventsOf(t, conflictEvent))
	require.Equal(t, rounds, live.roundsSnapshot(t), "a refused frame changed a round")
	require.Equal(t, seen, live.seenSnapshot(t), "a refused frame changed a recorded announcement")
	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM recovery_keys_seen WHERE conflict_recorded_at IS NOT NULL"))

	raised := live.announce(t, alice, live.vaultID, 2, backuptest.RecoveryPublicKey(t, alice))
	withRaised := map[ids.SignerID]pairing.SignedArtifact{alice.ID: raised}

	live.clock.advance(backup.IssueRaiseInterval - time.Minute)
	requireRefused(t, live.start(t, live.frameWith(t, live.keysWith(withRaised))), backup.RefusalReplayedKey)

	live.clock.advance(time.Minute)
	requirePublished(t, live.start(t, live.frameWith(t, live.keysWith(withRaised))))

	requireRefused(t, live.start(t, live.frame(t)), backup.RefusalReplayedKey)
	require.Equal(t, 1, live.eventsOf(t, conflictEvent))
}

// The key set's entry for the node must be the node's own newest recovery
// key: a node with no key of the vault, an announcement of the node under
// another public key, and one of another issue are each refused.
func TestTheOwnEntryMustBeTheNodesNewestKey(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	withOwn := func(own pairing.SignedArtifact) []pairing.SignedArtifact {
		keys := live.keysWith(nil)
		keys[0] = own

		return keys
	}

	anotherKey := backuptest.RecoveryPublicKey(t, live.self)

	cases := map[string][]pairing.SignedArtifact{
		"another public key": withOwn(live.announce(t, live.self, live.vaultID, 1, anotherKey)),
		"another issue":      withOwn(live.announce(t, live.self, live.vaultID, 2, live.own.PublicKey)),
	}

	for name, keys := range cases {
		requireRefused(t, live.start(t, live.frameWith(t, keys)), backup.RefusalOwnKeyMismatch)
		require.Equal(t, [4]int{}, live.backupRows(t), name)
	}

	// A second vault of the node, with its account, for which the node has
	// issued no key yet.
	holders := live.all[:3]
	second := live.shape.first(t, holders, backuptest.AnyTwo(holders))
	certified := live.shape.certify(t, holders, second, chains())
	backuptest.StoreNode(t, live.database, live.self, second, &certified)

	unkeyed := &world{
		node: live.node, clock: live.clock, first: second, account: certified, vaultID: ids.VaultID(second.VaultID),
		current: second, members: holders, announced: map[ids.SignerID]pairing.SignedArtifact{},
	}
	unkeyed.own = backup.OwnKey{}

	keys := []pairing.SignedArtifact{
		unkeyed.announce(t, live.self, unkeyed.vaultID, 1, backuptest.RecoveryPublicKey(t, live.self)),
		unkeyed.announce(t, holders[0], unkeyed.vaultID, 1, backuptest.RecoveryPublicKey(t, holders[0])),
		unkeyed.announce(t, holders[2], unkeyed.vaultID, 1, backuptest.RecoveryPublicKey(t, holders[2])),
	}

	requireRefused(t, unkeyed.start(t, unkeyed.frameWith(t, keys)), backup.RefusalOwnKeyMismatch)
	require.Equal(t, [4]int{}, live.backupRows(t))
}

// A round id is a UUIDv7 of the RFC 4122 variant, at most a day ahead of
// the node's clock and greater than every round id the node saw for the
// account. A refused far-future id moves nothing, so an honest start after
// it is taken part in.
func TestRoundIdentifiersAreVersionSevenAndBounded(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	now := live.clock.now()

	withID := func(id ids.RoundID) pairing.BackupFrame {
		frame := live.frame(t)
		frame.RoundID = id

		return frame
	}

	wrongVariant := backuptest.RoundID(t, now)
	wrongVariant[8] &= 0x3f

	for name, refused := range map[string]struct {
		id     ids.RoundID
		reason backup.Refusal
	}{
		"nil":             {ids.RoundID{}, backup.RefusalRoundIDInvalid},
		"version 4":       {ids.RoundID(uuid.New()), backup.RefusalRoundIDInvalid},
		"another variant": {wrongVariant, backup.RefusalRoundIDInvalid},
		"beyond a day ahead": {
			backuptest.RoundID(t, now.Add(backup.MaxRoundIDLead+time.Millisecond)), backup.RefusalRoundIDAhead,
		},
	} {
		requireRefused(t, live.start(t, withID(refused.id)), refused.reason)
		require.Equal(t, [4]int{}, live.backupRows(t), name)
	}

	first := withID(backuptest.RoundID(t, now.Add(-time.Hour)))
	requirePublished(t, live.start(t, first))

	requireRefused(t, live.start(t, withID(backuptest.RoundID(t, now.Add(-2*time.Hour)))), backup.RefusalRoundIDLower)
	requireRefused(t, live.start(t, withID(backuptest.RoundID(t, now.Add(2*backup.MaxRoundIDLead)))),
		backup.RefusalRoundIDAhead)

	record, recorded := live.backupRecord(t, live.account.ID)
	require.True(t, recorded)
	require.Equal(t, first.RoundID, record.GreatestRoundID, "a refused id moved the greatest round id")

	requirePublished(t, live.start(t, withID(backuptest.RoundID(t, now))))
	requirePublished(t, live.start(t, withID(backuptest.RoundID(t, now.Add(backup.MaxRoundIDLead)))))
}

// The node keeps at most eight attested rounds of a version: the ninth start
// is refused, a confirmation makes room for one more, as a confirmed round
// is not counted, and a new final version starts the count again.
func TestTheNodeTakesPartInAtMostEightUnconfirmedRoundsPerVersion(t *testing.T) {
	t.Parallel()

	live := newWorld(t)

	rounds := make([]ids.RoundID, 0, backup.MaxUnconfirmedRounds)

	for range backup.MaxUnconfirmedRounds {
		frame := live.frame(t)
		requirePublished(t, live.start(t, frame))
		live.attest(t, frame.RoundID)

		rounds = append(rounds, frame.RoundID)
	}

	requireRefused(t, live.start(t, live.frame(t)), backup.RefusalRoundLimit)

	live.confirm(t, rounds[0])

	frame := live.frame(t)
	requirePublished(t, live.start(t, frame))
	live.attest(t, frame.RoundID)

	requireRefused(t, live.start(t, live.frame(t)), backup.RefusalRoundLimit)

	live.succeed(t)
	requirePublished(t, live.start(t, live.frame(t)))
}

// A confirmed round whose list names one seat deletes the older copies of
// that seat alone: the older attested rounds keep the other seats' copies,
// and they still count against the limit. With seven full rounds and the
// confirmed one stored, one more round is taken part in, and the start after
// it is refused.
func TestAttestedRoundsOlderThanAConfirmedOneCountAgainstTheLimit(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	full := make([]backup.Round, 0, backup.MaxUnconfirmedRounds-1)
	for range backup.MaxUnconfirmedRounds - 1 {
		full = append(full, live.attestedWith(t, alice, live.self, carol))
	}

	partial := live.attestedWith(t, live.self)
	live.confirmedHonestly(t, partial)

	kept := sortedSeats(live.seatOf(t, alice), live.seatOf(t, carol))

	for _, round := range full {
		stored, found := live.storedRound(t, round.AccountID, round.RoundID)
		require.True(t, found)
		require.Equal(t, backup.RoundStateAttested, stored.State)

		seats := make([]string, 0, len(kept))
		for _, held := range live.copiesOf(t, round) {
			seats = append(seats, held.Seat)
		}

		require.Equal(t, kept, sortedSeats(seats...), "an older round lost a seat the confirmed list does not name")
	}

	live.attestedWith(t, alice, live.self, carol)
	requireRefused(t, live.start(t, live.frame(t)), backup.RefusalRoundLimit)
}

// A start of a round the node stored is answered with the stored copy,
// byte for byte, and nothing is encrypted or signed again.
func TestARepeatedStartIsAnsweredWithTheStoredCopy(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	library := &shareLibrary{Library: live.self.Backend}
	signer := &copySigner{Signer: live.self.Custodian}
	watched := func(p *backupservice.RoundsParams) { p.Library, p.Signer = library, signer }

	frame := live.frame(t)
	first := live.start(t, frame, watched)
	requirePublished(t, first)

	again := live.start(t, frame, watched)
	requirePublished(t, again)

	require.Equal(t, first.Answer, again.Answer)
	require.Equal(t, 1, library.calls())
	require.Equal(t, int32(1), signer.signed.Load())
}

// A newer start replaces the account's unattested round: one started round
// is stored, and the older one is gone with its own copy.
func TestANewerStartReplacesTheUnattestedOne(t *testing.T) {
	t.Parallel()

	live := newWorld(t)

	older := live.frame(t)
	requirePublished(t, live.start(t, older))

	newer := live.frame(t)
	requirePublished(t, live.start(t, newer))

	_, found := live.storedRound(t, live.account.ID, older.RoundID)
	require.False(t, found, "the older unattested round outlived a newer start")

	_, found = live.storedRound(t, live.account.ID, newer.RoundID)
	require.True(t, found)
	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds WHERE state = 'started'"))
	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds"))
}

// A holder without the account takes part under the frame's certificate
// only once it verified it: a frame without one, one relabelled as the
// first layout, one whose shape does not say what it continues, one
// without acceptances and one made under a vault version the node never
// verified are refused; a valid one, of the second layout and made under the
// vault's first version, which the newcomer's chain starts with, is stored
// with its file and the node publishes no copy of a share it does not hold.
//
// A certificate that continues another is valid on its own: the node holds
// no file of the account to check it against, and the certificate is
// signed whole by the holders of a version on the node's chain. Above key
// epoch zero it must be of the second layout and name the certificate it
// continues, and at key epoch zero it names none; each shape outside that
// rule is refused before any core check runs.
func TestAHolderWithoutTheAccountVerifiesTheFramesCertificate(t *testing.T) {
	t.Parallel()

	live := newNewcomerWorld(t)
	require.Equal(t, artifacts.AccountCertificateVersion2, live.account.Certificate.Version)

	// Relabelled as the first layout, the certificate's bytes carry fields
	// that layout does not have, and they do not assemble.
	relabelled := *live.account.Certificate
	relabelled.Version = artifacts.AccountCertificateVersion1
	relabelledFrame := certificateFrame(&relabelled)
	_, err := artifact.AssembleCertificate(relabelledFrame.Canonical, signedOf(relabelledFrame.Acceptances))
	require.ErrorIs(t, err, artifact.ErrCertificateInvalid)

	continuing := backuptest.ContinuingAccount(
		t, live.others[:3], live.first, chains(), 1, live.account.Certificate.Hash())
	require.True(t, continuing.Certificate.Verify(chains()).OK(), "vks-core refuses the continuing certificate")

	unnamed := *continuing.Certificate
	unnamed.PreviousCertificateHash = ""

	namedAtZero := *continuing.Certificate
	namedAtZero.KeyEpoch = 0

	// The first layout embeds a first-layout vault manifest, so that shape is
	// made in a vault of an earlier build.
	earlier := newNewcomerWorldIn(t, earlierShape())
	layoutOneAbove := *earlier.account.Certificate
	layoutOneAbove.KeyEpoch = 1

	for _, shape := range []*artifacts.AccountCertificate{&unnamed, &namedAtZero, &layoutOneAbove} {
		shaped := certificateFrame(shape)
		_, err = artifact.AssembleCertificate(shaped.Canonical, signedOf(shaped.Acceptances))
		require.NoError(t, err, "a shape the continuation rule refuses does not assemble")
	}

	bare := *certificateFrame(live.account.Certificate)
	bare.Acceptances = nil

	elsewhere := live.all[2:5]
	otherVault := live.shape.first(t, elsewhere, backuptest.AnyTwo(elsewhere))
	foreign := live.shape.certify(t, elsewhere, otherVault, chains())

	library := &shareLibrary{Library: live.self.Backend}
	withLibrary := func(p *backupservice.RoundsParams) { p.Library = library }

	for name, refused := range map[string]struct {
		certificate *pairing.CertificateFrame
		account     ids.AccountID
		reason      backup.Refusal
	}{
		"no certificate":      {nil, live.account.ID, backup.RefusalCertificateMissing},
		"a relabelled layout": {relabelledFrame, live.account.ID, backup.RefusalCertificateInvalid},
		"above key epoch 0 without a predecessor": {
			certificateFrame(&unnamed), continuing.ID, backup.RefusalCertificateInvalid,
		},
		"at key epoch 0 with a predecessor": {
			certificateFrame(&namedAtZero), continuing.ID, backup.RefusalCertificateInvalid,
		},
		"no acceptances":       {&bare, live.account.ID, backup.RefusalCertificateInvalid},
		"off the node's chain": {certificateFrame(foreign.Certificate), foreign.ID, backup.RefusalCertificateInvalid},
	} {
		frame := live.frame(t)
		frame.Certificate, frame.AccountID = refused.certificate, refused.account

		requireRefused(t, live.start(t, frame, withLibrary), refused.reason)
		require.Equal(t, [4]int{}, live.backupRows(t), name)
	}

	layoutOneFrame := earlier.frame(t)
	layoutOneFrame.Certificate = certificateFrame(&layoutOneAbove)
	requireRefused(t, earlier.start(t, layoutOneFrame), backup.RefusalCertificateInvalid)
	require.Equal(t, [4]int{}, earlier.backupRows(t), "the first layout above key epoch 0")

	frame := live.frame(t)
	requireNoCopy(t, live.start(t, frame, withLibrary))
	require.Zero(t, library.calls(), "a holder without the account called the library")

	round, found := live.storedRound(t, live.account.ID, frame.RoundID)
	require.True(t, found)
	require.Nil(t, round.OwnCopy)
	require.Equal(t, live.account.Certificate.Hash(), round.CertificateHash)
	require.Equal(t, live.account.Certificate.EncodeFile(), round.CertificateFile)

	continued := live.frame(t)
	continued.Certificate, continued.AccountID = certificateFrame(continuing.Certificate), continuing.ID
	requireNoCopy(t, live.start(t, continued, withLibrary))
	require.Zero(t, library.calls(), "a holder without the account called the library")

	round, found = live.storedRound(t, continuing.ID, continued.RoundID)
	require.True(t, found)
	require.Nil(t, round.OwnCopy)
	require.Equal(t, continuing.Certificate.Hash(), round.CertificateHash)
	require.Equal(t, continuing.Certificate.EncodeFile(), round.CertificateFile)
}

// A first-layout certificate relabelled as the second layout, as a holder
// without the account receives one of an account an earlier build made,
// assembles: what refuses it is verification, not its decoding. The round
// does not start and nothing is stored.
func TestAFirstLayoutCertificateRelabelledAsTheSecondIsRefused(t *testing.T) {
	t.Parallel()

	live := newNewcomerWorldIn(t, earlierShape())
	require.Equal(t, artifacts.AccountCertificateVersion1, live.account.Certificate.Version)

	relabelled := *live.account.Certificate
	relabelled.Version = artifacts.AccountCertificateVersion2
	relabelledFrame := certificateFrame(&relabelled)
	assembled, err := artifact.AssembleCertificate(relabelledFrame.Canonical, signedOf(relabelledFrame.Acceptances))
	require.NoError(t, err)
	require.Equal(t, artifacts.AccountCertificateVersion2, assembled.Version)

	frame := live.frame(t)
	frame.Certificate = relabelledFrame

	requireRefused(t, live.start(t, frame), backup.RefusalCertificateInvalid)
	require.Equal(t, [4]int{}, live.backupRows(t))

	// The certificate as it was made starts the round.
	requireNoCopy(t, live.start(t, live.frame(t)))
}

// A certificate that passes every core check under a manifest of the
// vault's id with keys the hub chose, every holder of it accepting it, is
// refused: it is not made under a version of the node's own chain.
func TestACertificateUnderAVaultVersionTheNodeDidNotVerifyIsRefused(t *testing.T) {
	t.Parallel()

	live := newNewcomerWorld(t)
	chosen := backuptest.NewParties(t, 3)

	forged := live.first
	forged.Participants = nil

	for _, party := range chosen {
		forged.Participants = append(forged.Participants, artifacts.Participant{
			SignerID:                 party.ID.UUID(),
			Seat:                     artifacts.NewSeat(uuid.Must(uuid.NewV7())),
			IdentityKeyFingerprint:   party.Identity.IdentityFingerprint,
			EncryptionKeyFingerprint: party.Identity.EncryptionFingerprint,
		})
	}

	forged.AccessRule = backuptest.AnyTwo(chosen).Canonicalize()
	forged = backuptest.AcceptFirstVersion(t, chosen, forged)

	certified := backuptest.CertifiedAccount(t, chosen, forged, chains())

	frame := live.frame(t)
	frame.AccountID, frame.Certificate = certified.ID, certificateFrame(certified.Certificate)

	requireRefused(t, live.start(t, frame), backup.RefusalCertificateInvalid)
	require.Equal(t, [4]int{}, live.backupRows(t))
}

// A valid certificate of another account than the frame names is refused.
func TestACertificateOfAnotherAccountIsRefused(t *testing.T) {
	t.Parallel()

	live := newNewcomerWorld(t)

	frame := live.frame(t)
	frame.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))

	requireRefused(t, live.start(t, frame), backup.RefusalCertificateInvalid)
	require.Equal(t, [4]int{}, live.backupRows(t))
}

// A node that holds the account publishes a copy only of its seat's active
// share of an active account: an account with no active certificate (failed
// as a closed one is) takes no part, and a share that is not active takes
// part without a copy. (A holder without the account, such as the seat
// taken over by a newcomer, publishes none either; see the holder test
// above.)
func TestANonPublishingSeatPublishesNothing(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	library := &shareLibrary{Library: live.self.Backend}

	closed := func(p *backupservice.RoundsParams) {
		p.Library = library
		p.Accounts = changedAccounts{AccountReader: p.Accounts, account: func(held *account.Account) {
			held.State = account.StateFailed
			held.ActiveCertificateHash = null.Null[string]{}
		}}
	}

	requireRefused(t, live.start(t, live.frame(t), closed), backup.RefusalCertificateMissing)
	require.Equal(t, [4]int{}, live.backupRows(t))

	pending := func(p *backupservice.RoundsParams) {
		p.Library = library
		p.Accounts = changedAccounts{AccountReader: p.Accounts, material: func(material *account.Material) {
			material.State = account.MaterialStatePending
		}}
	}

	frame := live.frame(t)
	requireNoCopy(t, live.start(t, frame, pending))

	round, found := live.storedRound(t, live.account.ID, frame.RoundID)
	require.True(t, found)
	require.Nil(t, round.OwnCopy)
	require.Zero(t, library.calls())
}

// No unit and no consistent read is open while the node's share is opened,
// encrypted or its copy signed.
func TestNothingIsSignedOrEncryptedInsideATransaction(t *testing.T) {
	t.Parallel()

	live := newWorld(t)

	var inside, calls atomic.Int32

	manager := &watchedManager{Manager: nil}
	check := func() {
		calls.Add(1)

		if manager.open.Load() != 0 {
			inside.Add(1)
		}
	}

	outcome := live.start(t, live.frame(t), func(p *backupservice.RoundsParams) {
		manager.Manager = p.Manager
		p.Manager = manager
		p.Library = &shareLibrary{Library: p.Library, before: check}
		p.Custody = &shareCustody{Custody: p.Custody, before: check}
		p.Signer = &copySigner{Signer: p.Signer, before: check}
	})
	requirePublished(t, outcome)

	require.Equal(t, int32(3), calls.Load())
	require.Zero(t, inside.Load(), "a library, custody or identity call ran inside a unit")
}

// The node's opened share is zeroed however a start ends: taken part, the
// library failing or panicking inside the encryption, the signer failing or
// panicking.
func TestTheShareIsZeroedOnEveryPath(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	errFailed := errors.New("the call failed")
	library := &shareLibrary{Library: live.self.Backend}

	requirePublished(t, live.start(t, live.frame(t), func(p *backupservice.RoundsParams) { p.Library = library }))

	failing := &shareLibrary{Library: library, fail: errFailed}

	_, err := live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) {
		p.Library = failing
	}).Start(t.Context(), live.frame(t))
	require.ErrorIs(t, err, errFailed)

	_, err = live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) {
		p.Library, p.Signer = library, &copySigner{Signer: p.Signer, fail: errFailed}
	}).Start(t.Context(), live.frame(t))
	require.ErrorIs(t, err, errFailed)

	panicking := live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) {
		p.Library, p.Signer = library, &copySigner{Signer: p.Signer, before: func() { panic("the signer panicked") }}
	})
	frame := live.frame(t)
	require.Panics(t, func() { _, _ = panicking.Start(t.Context(), frame) })

	// A panic inside the encryption itself: only the deferred zero runs.
	exploding := &shareLibrary{Library: live.self.Backend, before: func() { panic("the library panicked") }}
	inLibrary := live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) { p.Library = exploding })
	frame = live.frame(t)
	require.Panics(t, func() { _, _ = inLibrary.Start(t.Context(), frame) })

	shares := slices.Concat(library.handed(), failing.handed(), exploding.handed())
	require.Len(t, shares, 5)

	for _, share := range shares {
		require.NotZero(t, share.Len(), "an emptied buffer would pass this trivially")
		require.True(t, allZero(share.Bytes()), "the node's share outlived the start that opened it")
	}

	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds"))
}

// Frames of any shape a hub can send are refused without a panic and
// without a row: no keys, keys of garbage, an oversized list, a certificate
// of garbage, zero ids.
func TestAMalformedStartIsRefusedWithoutAPanic(t *testing.T) {
	t.Parallel()

	live := newNewcomerWorld(t)
	garbage := pairing.SignedArtifact{Canonical: []byte{0xff, 0x00, 0x01}, IdentitySignature: make([]byte, 64)}

	frames := map[string]func(*pairing.BackupFrame){
		"no keys":         func(f *pairing.BackupFrame) { f.RecoveryKeys = nil },
		"garbage keys":    func(f *pairing.BackupFrame) { f.RecoveryKeys = []pairing.SignedArtifact{garbage, garbage} },
		"too many keys":   func(f *pairing.BackupFrame) { f.RecoveryKeys = slices.Repeat(f.RecoveryKeys, 3) },
		"short signature": func(f *pairing.BackupFrame) { f.RecoveryKeys[1].IdentitySignature = []byte{1} },
		"garbage certificate": func(f *pairing.BackupFrame) {
			f.Certificate = &pairing.CertificateFrame{
				Canonical: garbage.Canonical, Acceptances: []pairing.SignedArtifact{garbage},
			}
		},
		"zero ids": func(f *pairing.BackupFrame) { f.AccountID, f.RoundID = ids.AccountID{}, ids.RoundID{} },
		"no hash":  func(f *pairing.BackupFrame) { f.VaultHash = "" },
	}

	for name, change := range frames {
		frame := live.frame(t)
		frame.RecoveryKeys = slices.Clone(frame.RecoveryKeys)
		change(&frame)

		outcome := live.start(t, frame)
		require.True(t, outcome.Refused, name)
		require.Equal(t, [4]int{}, live.backupRows(t), name)
	}
}

// A fault of the node's own storage is the node's failure, never a verdict
// on the frame: a first-version certificate of the node's own that is not
// made under the version, an active certificate that is not stored, a later
// version stored without its entry and stored acceptances that no longer
// verify each end the start with an error, no refusal and no row.
func TestTheNodesOwnStorageFaultsAreErrorsNotRefusals(t *testing.T) {
	t.Parallel()

	live := newWorld(t)

	elsewhere := *live.account.Certificate
	elsewhere.VaultHash = "sha256:" + strings.Repeat("1", 64)
	elsewhereRow := &account.Certificate{
		AccountID: live.account.ID, KeyEpoch: 0, CertificateBytes: elsewhere.Canonical(),
		CertificateHash: elsewhere.Hash(), AcceptanceBytes: nil, AcceptanceHash: "",
		CreatedAt: live.clock.now(), UpdatedAt: live.clock.now(),
	}

	requireOwnFault := func(name string, option roundsOption) {
		t.Helper()

		outcome, err := live.rounds(t, live.clock.now, option).Start(t.Context(), live.frame(t))
		require.Error(t, err, name)
		require.False(t, outcome.Refused, name)
		require.Empty(t, outcome.Reason, name)
		require.Equal(t, [4]int{}, live.backupRows(t), name)
	}

	requireOwnFault("a first-version certificate under another version", func(p *backupservice.RoundsParams) {
		p.Accounts = changedAccounts{
			AccountReader: p.Accounts,
			account: func(held *account.Account) {
				held.ActiveCertificateHash = null.From(elsewhere.Hash())
			},
			certificate: func() (*account.Certificate, bool) { return elsewhereRow, true },
		}
	})

	requireOwnFault("an active certificate that is not stored", func(p *backupservice.RoundsParams) {
		p.Accounts = changedAccounts{
			AccountReader: p.Accounts, certificate: func() (*account.Certificate, bool) { return nil, false },
		}
	})

	live.succeed(t)

	requireOwnFault("a later version stored without its entry", func(p *backupservice.RoundsParams) {
		p.Versions = changedVersions{Versions: p.Versions, change: func(memory *vault.Memory) {
			memory.Chain[len(memory.Chain)-1].Entry = nil
		}}
	})

	requireOwnFault("stored acceptances that no longer verify", func(p *backupservice.RoundsParams) {
		p.Versions = changedVersions{Versions: p.Versions, change: func(memory *vault.Memory) {
			last := &memory.Chain[len(memory.Chain)-1]
			entry := *last.Entry
			entry.Acceptances = slices.Clone(entry.Acceptances)

			decision := *entry.Acceptances[0].Acceptance
			decision.IdentitySignature = bytes.Clone(decision.IdentitySignature)
			decision.IdentitySignature[0] ^= 0xff
			entry.Acceptances[0].Acceptance = &decision

			last.Entry = &entry
		}}
	})

	requirePublished(t, live.start(t, live.frame(t)))
}

// A round another start stored between this start's first judgement and its
// unit is answered with the stored copy: one row, and both starts answer the
// same bytes.
func TestARoundStoredMeanwhileIsAnsweredWithTheStoredCopy(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	frame := live.frame(t)

	var inner backup.Outcome

	signer := &copySigner{Signer: live.self.Custodian, before: func() { inner = live.start(t, frame) }}

	outer := live.start(t, frame, func(p *backupservice.RoundsParams) { p.Signer = signer })
	requirePublished(t, inner)
	requirePublished(t, outer)
	require.Equal(t, inner.Answer, outer.Answer)

	round, found := live.storedRound(t, live.account.ID, frame.RoundID)
	require.True(t, found)
	require.Equal(t, inner.Answer, round.OwnCopy)
	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds"))
	require.Equal(t, int32(1), signer.signed.Load())
}

// Two starts of one account at once are decided under the vault's lock: the
// newer round, stored first, stays; the older one, judged again after it,
// is refused as lower, and its copy is discarded.
func TestTwoStartsAtOnceForOneAccount(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	older, newer := live.frame(t), live.frame(t)

	barrier := pgtest.InstallInsertBarrier(t, live.database, "backup_rounds")
	release := pgtest.HoldInsertBarrier(t, live.database, barrier)

	type startResult struct {
		outcome backup.Outcome
		err     error
	}

	run := func(rounds *backupservice.Rounds, frame pairing.BackupFrame, done chan<- startResult) {
		outcome, err := rounds.Start(t.Context(), frame)
		done <- startResult{outcome: outcome, err: err}
	}

	newerRounds, olderRounds := live.rounds(t, live.clock.now), live.rounds(t, live.clock.now)
	newerDone, olderDone := make(chan startResult, 1), make(chan startResult, 1)

	go run(newerRounds, newer, newerDone)
	pgtest.AwaitBlockedWriters(t, live.database, 1, raceWait, "the newer start does not reach the insert")

	go run(olderRounds, older, olderDone)
	pgtest.AwaitRowLockWaiters(t, live.database, 1, raceWait, "the older start does not wait on the vault lock")

	release()

	fromNewer, fromOlder := <-newerDone, <-olderDone
	require.NoError(t, fromNewer.err)
	require.NoError(t, fromOlder.err)
	requirePublished(t, fromNewer.outcome)
	requireRefused(t, fromOlder.outcome, backup.RefusalRoundIDLower)

	_, found := live.storedRound(t, live.account.ID, newer.RoundID)
	require.True(t, found)
	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds"))

	record, recorded := live.backupRecord(t, live.account.ID)
	require.True(t, recorded)
	require.Equal(t, newer.RoundID, record.GreatestRoundID)
}
