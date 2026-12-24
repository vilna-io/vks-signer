package backupservice_test

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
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
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// Of the copies a frame relays, the node attests and stores exactly those
// that pass its own checks: a copy with a bad signature, one made for
// another round, one whose ciphertext the library refuses and one from a
// participant a final version removed are left out and stored nowhere.
// The contract carries at most five copies a frame, so the refused kinds
// come in two frames of one round.
func TestOnlyCopiesThatPassAreAttested(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	removedSeat := seatIn(t, live.first, carol)

	live.succeed(t)

	round := live.started(t)
	honest := live.copyOf(t, alice, round)
	own := ownCopy(t, round)
	otherRound := live.copyWith(t, alice, round, backuptest.CopyMaking{Change: func(b *artifacts.ShareBackup) {
		b.RoundID = backuptest.RoundID(t, live.clock.now()).UUID()
	}})
	failing := live.copyWith(t, alice, round, backuptest.CopyMaking{LabelSeat: live.seatOf(t, live.self)})
	removed := live.copyWith(t, carol, round, backuptest.CopyMaking{Seat: removedSeat})

	library := &verifyLibrary{Library: live.self.Backend}
	withLibrary := func(p *backupservice.RoundsParams) { p.Library = library }

	outcome := live.verify(t, copiesFrame(round, badSignature(honest), otherRound, failing, removed), withLibrary)
	requireRefused(t, outcome, backup.RefusalNothingVerified)
	require.Equal(t, [2]int{}, live.copyRows(t))
	require.Equal(t, 1, library.verifications(), "only the copy that passed every cheap check reached the library")

	outcome = live.verify(t, copiesFrame(round, badSignature(failing), otherRound, removed, honest, own))
	live.requireAttested(t, outcome, round, map[string]pairing.SignedArtifact{
		live.seatOf(t, alice): honest, live.seatOf(t, live.self): own,
	})
	require.Equal(t, []string{live.seatOf(t, alice), live.seatOf(t, live.self)},
		live.pinnedSeats(t, live.account.ID))
}

// A copy the library refuses leaves the frame's other copies attested: the
// node attests exactly the two that pass, stores no copy and no pin of the
// refused seat, and asks the library once for each candidate.
func TestARefusedCopyLeavesTheOthersAttested(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	round := live.started(t)

	refused := live.copyWith(t, alice, round, backuptest.CopyMaking{LabelSeat: live.seatOf(t, carol)})
	honest := live.copyOf(t, carol, round)
	own := ownCopy(t, round)
	library := &verifyLibrary{Library: live.self.Backend}

	outcome := live.verify(t, copiesFrame(round, refused, honest, own),
		func(p *backupservice.RoundsParams) { p.Library = library })
	live.requireAttested(t, outcome, round, map[string]pairing.SignedArtifact{
		live.seatOf(t, carol): honest, live.seatOf(t, live.self): own,
	})
	require.Equal(t, 3, library.verifications())
	require.Equal(t, sortedSeats(live.seatOf(t, live.self), live.seatOf(t, carol)),
		live.pinnedSeats(t, live.account.ID))
}

// Two validly signed copies of one seat in a frame leave that seat out: the
// node keeps neither, and checks neither with the library.
func TestTwoValidCopiesForOneSeatKeepNeither(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)

	first := live.copyOf(t, alice, round)
	second := live.copyWith(t, alice, round, backuptest.CopyMaking{Change: func(b *artifacts.ShareBackup) {
		b.CreatedAtUnixMs--
	}})
	require.NotEqual(t, first.Canonical, second.Canonical)

	own := ownCopy(t, round)
	library := &verifyLibrary{Library: live.self.Backend}

	outcome := live.verify(t, copiesFrame(round, first, own, second),
		func(p *backupservice.RoundsParams) { p.Library = library })
	live.requireAttested(t, outcome, round, map[string]pairing.SignedArtifact{live.seatOf(t, live.self): own})
	require.Equal(t, 1, library.verifications())
	require.Equal(t, []string{live.seatOf(t, live.self)}, live.pinnedSeats(t, live.account.ID))
}

// Under a second-layout certificate, which records every seat's own public
// share, a copy carrying another own public share than its seat's record is
// refused by the round's checks before the library sees it, and the node
// attests nothing: a holder's copy of another share it holds, the node's own
// seat's copy of another share, and a copy that claims another seat's
// recorded share. No pin and no mismatch evidence is written for any.
func TestACopyWhoseOwnShareDiffersFromTheCertificateIsNotAttested(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	other := live.otherAccount(t)
	round := live.started(t)

	recorded := func(party backuptest.Party) []byte {
		t.Helper()

		for _, attestation := range live.account.Certificate.KeyAttestations {
			if attestation.SignerID == party.ID.UUID() {
				return attestation.OwnPublicShare
			}
		}

		require.FailNow(t, "the certificate records no share of the party")

		return nil
	}

	forged := []pairing.SignedArtifact{
		live.copyWith(t, alice, round, backuptest.CopyMaking{Share: other.Shares[alice.ID]}),
		live.copyWith(t, live.self, round, backuptest.CopyMaking{Share: other.Shares[live.self.ID]}),
		live.copyWith(t, carol, round, backuptest.CopyMaking{Change: func(b *artifacts.ShareBackup) {
			b.OwnPublicShare = recorded(alice)
		}}),
	}

	library := &verifyLibrary{Library: live.self.Backend}
	signer := &attestationSigner{Signer: live.self.Custodian}

	outcome := live.verify(t, copiesFrame(round, forged...), func(p *backupservice.RoundsParams) {
		p.Library, p.Signer = library, signer
	})
	requireRefused(t, outcome, backup.RefusalNothingVerified)
	require.Zero(t, library.calls(), "a copy the certificate contradicts reached the library")
	require.Zero(t, signer.signed.Load(), "an attestation was signed")
	require.Equal(t, [2]int{}, live.copyRows(t))
	require.Zero(t, live.eventsOf(t, "backup_share_mismatch_recorded"))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)
}

// Once a seat is pinned, a later round's copy of it carrying another own
// public share is left out, though it is validly signed and its ciphertext
// is valid for the share it carries. The earlier round's copies all stay,
// the pin stays, and the node records the mismatch once for the seat over
// three such frames; the record commits although the frame it came in
// fails afterwards.
//
// Only a first-layout certificate admits such a copy as far as the pin: a
// second-layout one records every seat's own public share, and the round's
// checks refuse a copy that differs from it before any pin is read
// (TestACopyWhoseOwnShareDiffersFromTheCertificateIsNotAttested).
func TestALaterCopyWithAnotherOwnPublicShareIsNotAttested(t *testing.T) {
	t.Parallel()

	live := newWorldIn(t, earlierShape())
	alice, carol := live.all[0], live.all[2]
	other := live.otherAccount(t)

	first := live.started(t)
	listed := map[string]pairing.SignedArtifact{
		live.seatOf(t, alice): live.copyOf(t, alice, first), live.seatOf(t, live.self): ownCopy(t, first),
		live.seatOf(t, carol): live.copyOf(t, carol, first),
	}
	live.requireAttested(t, live.verify(t, copiesFrame(first, slices.Collect(maps.Values(listed))...)), first, listed)

	pins := live.pinsOf(t, live.account.ID)
	errFailed := errors.New("the store failed")

	var firstForged pairing.SignedArtifact

	for attempt := range 3 {
		round := live.started(t)
		forged := live.copyWith(t, alice, round, backuptest.CopyMaking{Share: other.Shares[alice.ID]})
		carolCopy := live.copyOf(t, carol, round)
		frame := copiesFrame(round, forged, ownCopy(t, round), carolCopy)

		if attempt == 0 {
			firstForged = forged

			_, err := live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) {
				p.Copies = failingCopies{CopyStore: p.Copies, fail: errFailed}
			}).Verify(t.Context(), frame)
			require.ErrorIs(t, err, errFailed)
			require.Equal(t, 1, live.eventsOf(t, "backup_share_mismatch_recorded"),
				"the evidence rolled back with the failed unit")
		}

		live.requireAttested(t, live.verify(t, frame), round, map[string]pairing.SignedArtifact{
			live.seatOf(t, live.self): ownCopy(t, round), live.seatOf(t, carol): carolCopy,
		})
	}

	require.Equal(t, 1, live.eventsOf(t, "backup_share_mismatch_recorded"))
	require.Len(t, live.copiesOf(t, first), 3)
	require.Equal(t, pins[0].OwnPublicShare, live.pinsOf(t, live.account.ID)[0].OwnPublicShare)

	pairs := []artifact.Signed{{Canonical: firstForged.Canonical, IdentitySignature: firstForged.IdentitySignature}}
	require.Equal(t, 1, live.count(t, `SELECT count(*) FROM audit_events
		WHERE event_type = 'backup_share_mismatch_recorded' AND event_payload_hash = $1
		AND vault_id = $2 AND account_id = $3`,
		artifact.Hash(pairs[0].Encode()), live.vaultID.UUID(), live.account.ID.UUID()))
}

// Two validly signed copies of one pinned seat, one of them contradicting
// the pin: the evidence is recorded once, and neither copy is kept. Only a
// first-layout certificate admits the contradicting copy as far as the pin;
// a second-layout one refuses it in the round's checks.
func TestTwoCopiesOfAPinnedSeatOneContradictingKeepNeither(t *testing.T) {
	t.Parallel()

	live := newWorldIn(t, earlierShape())
	alice := live.all[0]
	other := live.otherAccount(t)

	first := live.started(t)
	pinned := live.copyOf(t, alice, first)
	live.requireAttested(t, live.verify(t, copiesFrame(first, pinned)), first,
		map[string]pairing.SignedArtifact{live.seatOf(t, alice): pinned})

	round := live.started(t)
	forged := live.copyWith(t, alice, round, backuptest.CopyMaking{Share: other.Shares[alice.ID]})
	honest := live.copyOf(t, alice, round)
	own := ownCopy(t, round)
	library := &verifyLibrary{Library: live.self.Backend}

	outcome := live.verify(t, copiesFrame(round, forged, honest, own),
		func(p *backupservice.RoundsParams) { p.Library = library })
	live.requireAttested(t, outcome, round, map[string]pairing.SignedArtifact{live.seatOf(t, live.self): own})
	require.Equal(t, 1, library.verifications(), "a copy of the contested seat reached the library")
	require.Equal(t, 1, live.eventsOf(t, "backup_share_mismatch_recorded"))
}

// A fault of the node's own stored version, which the round's checks would
// meet whatever copy they judge, is the node's error before any copy is
// judged, never the refusal of every copy: here its current version records
// for a holder another holder's identity key fingerprint.
func TestAFaultOfTheNodesOwnVersionIsAnErrorNotARefusal(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))
	library := &verifyLibrary{Library: live.self.Backend}

	_, err := live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) {
		p.Library = library
		p.Versions = changedVersions{Versions: p.Versions, change: func(memory *vault.Memory) {
			last := len(memory.Chain) - 1
			if last < 0 {
				return
			}

			manifest := &memory.Chain[last].Manifest
			manifest.Participants = slices.Clone(manifest.Participants)

			for index, participant := range manifest.Participants {
				if participant.SignerID == alice.ID.UUID() {
					manifest.Participants[index].IdentityKeyFingerprint = carol.Identity.IdentityPublicKey.Fingerprint()
				}
			}
		}}
	}).Verify(t.Context(), frame)
	require.Error(t, err)
	require.Zero(t, library.calls())
	require.Equal(t, [2]int{}, live.copyRows(t))
}

// A copy of the node's own seat must carry the share the node holds: one
// validly signed by the node itself over another share is left out before
// the library checks it. Only a first-layout certificate leaves this check
// to the node's own share; a second-layout one records the seat's own
// public share, and the round's checks refuse the copy first.
func TestTheOwnSeatsCopyMustCarryTheShareTheNodeHolds(t *testing.T) {
	t.Parallel()

	live := newWorldIn(t, earlierShape())
	alice := live.all[0]
	other := live.otherAccount(t)
	round := live.started(t)

	forged := live.copyWith(t, live.self, round, backuptest.CopyMaking{Share: other.Shares[live.self.ID]})
	honest := live.copyOf(t, alice, round)
	library := &verifyLibrary{Library: live.self.Backend}

	outcome := live.verify(t, copiesFrame(round, forged, honest),
		func(p *backupservice.RoundsParams) { p.Library = library })
	live.requireAttested(t, outcome, round, map[string]pairing.SignedArtifact{live.seatOf(t, alice): honest})
	require.Equal(t, 1, library.verifications(), "the forged copy of the own seat reached the library")
	require.Len(t, library.ownShares(), 1)
	require.Equal(t, []string{live.seatOf(t, alice)}, live.pinnedSeats(t, live.account.ID))
}

// A failure of the node's own -- the library's check handed a context
// cancelled before the call, its store failing as it records the
// attestation, the library's check handed a context whose deadline passed
// before the call -- is an error: nothing is attested, stored or pinned,
// and the repeated frame is handled again and attested.
func TestAnOwnFailureAttestsNothingAndTheRepeatAttests(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	round := live.started(t)

	listed := map[string]pairing.SignedArtifact{
		live.seatOf(t, alice): live.copyOf(t, alice, round), live.seatOf(t, live.self): ownCopy(t, round),
		live.seatOf(t, carol): live.copyOf(t, carol, round),
	}
	frame := copiesFrame(round, slices.Collect(maps.Values(listed))...)
	errFailed := errors.New("the store failed")

	for name, failure := range map[string]struct {
		option roundsOption
		is     error
	}{
		"a context cancelled before the check": {func(p *backupservice.RoundsParams) {
			p.Library = &verifyLibrary{Library: p.Library, verify: func(
				ctx context.Context, _ mpc.VerifyShareRequest, next func(context.Context) error,
			) error {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()

				return next(cancelled)
			}}
		}, context.Canceled},
		"the store failing": {func(p *backupservice.RoundsParams) {
			p.Copies = failingCopies{CopyStore: p.Copies, fail: errFailed}
		}, errFailed},
		"a context past its deadline before the check": {func(p *backupservice.RoundsParams) {
			p.Library = &verifyLibrary{Library: p.Library, verify: func(
				ctx context.Context, _ mpc.VerifyShareRequest, next func(context.Context) error,
			) error {
				expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()

				return next(expired)
			}}
		}, context.DeadlineExceeded},
	} {
		_, err := live.rounds(t, live.clock.now, failure.option).Verify(t.Context(), frame)
		require.ErrorIs(t, err, failure.is, name)
		require.Equal(t, [2]int{}, live.copyRows(t), name)

		stored, found := live.storedRound(t, round.AccountID, round.RoundID)
		require.True(t, found)
		require.Equal(t, backup.RoundStateStarted, stored.State, name)
		require.Nil(t, stored.Attestation, name)
	}

	live.requireAttested(t, live.verify(t, frame), round, listed)
}

// Copies of a round the node holds no start of are dropped with nothing
// stored and nothing computed: an unknown round of the account, and a round
// of an account the node never saw.
func TestShareBackupsWithoutAStoredStartAreDropped(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	library := &verifyLibrary{Library: live.self.Backend}
	withLibrary := func(p *backupservice.RoundsParams) { p.Library = library }
	before := live.backupRows(t)

	unknownRound := frame
	unknownRound.RoundID = live.roundID(t)
	requireRefused(t, live.verify(t, unknownRound, withLibrary), backup.RefusalNoStart)

	unknownAccount := frame
	unknownAccount.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))
	requireRefused(t, live.verify(t, unknownAccount, withLibrary), backup.RefusalNoStart)

	require.Equal(t, before, live.backupRows(t))
	require.Equal(t, [2]int{}, live.copyRows(t))
	require.Zero(t, library.calls())
}

// A frame of a round the node attested is answered with the stored
// attestation, byte for byte, without a check or a signature, whatever
// copies it carries; so is one of a round the node confirmed.
func TestARepeatedShareBackupsIsAnsweredWithTheStoredAttestation(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	first := live.verify(t, frame)
	require.NotNil(t, first.Answer)

	library := &verifyLibrary{Library: live.self.Backend}
	signer := &attestationSigner{Signer: live.self.Custodian}
	watched := func(p *backupservice.RoundsParams) { p.Library, p.Signer = library, signer }
	rows := live.copyRows(t)

	require.Equal(t, first, live.verify(t, frame, watched))
	require.Equal(t, first, live.verify(t, copiesFrame(round, ownCopy(t, round)), watched))

	live.confirm(t, round.RoundID)
	require.Equal(t, first, live.verify(t, frame, watched))

	require.Zero(t, library.calls())
	require.Zero(t, signer.signed.Load())
	require.Equal(t, rows, live.copyRows(t))
}

// When no copy passes, nothing is signed or stored, and the round stays
// started.
func TestNoCopyPassesSoNothingIsAttested(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)

	failing := live.copyWith(t, alice, round, backuptest.CopyMaking{LabelSeat: live.seatOf(t, live.self)})
	signer := &attestationSigner{Signer: live.self.Custodian}

	outcome := live.verify(t, copiesFrame(round, badSignature(ownCopy(t, round)), failing),
		func(p *backupservice.RoundsParams) { p.Signer = signer })
	requireRefused(t, outcome, backup.RefusalNothingVerified)
	require.Zero(t, signer.signed.Load())
	require.Equal(t, [2]int{}, live.copyRows(t))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)
}

// A holder that joined after the account was made verifies the copies of
// the account's holders under the certificate file it stored with the
// round, made under the vault's earlier version, and attests them.
func TestAHolderThatJoinedLaterVerifiesCopiesOfAnAccountOnTheEarlierVersion(t *testing.T) {
	t.Parallel()

	live := newNewcomerWorld(t)
	alice, bob := live.members[0], live.members[1]

	round := live.started(t)
	require.Nil(t, round.OwnCopy)
	require.NotEmpty(t, round.CertificateFile)
	require.NotEqual(t, live.first.Hash(), live.current.Hash())

	listed := map[string]pairing.SignedArtifact{
		live.seatOf(t, alice): live.copyOf(t, alice, round), live.seatOf(t, bob): live.copyOf(t, bob, round),
	}

	library := &verifyLibrary{Library: live.self.Backend}
	outcome := live.verify(t, copiesFrame(round, slices.Collect(maps.Values(listed))...),
		func(p *backupservice.RoundsParams) { p.Library = library })
	live.requireAttested(t, outcome, round, listed)
	require.Equal(t, 2, library.verifications())
	require.Empty(t, library.ownShares(), "a holder without the account read a share")
}

// Copies of a round stored under a version that is no longer the node's
// current final one are not checked: the round's version moved.
func TestCopiesAreCheckedOnlyAgainstTheCurrentFinalVersion(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	live.succeed(t)

	library := &verifyLibrary{Library: live.self.Backend}
	requireRefused(t, live.verify(t, frame, func(p *backupservice.RoundsParams) { p.Library = library }),
		backup.RefusalVersionMoved)
	require.Zero(t, library.calls())
	require.Equal(t, [2]int{}, live.copyRows(t))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)
}

// A seat is pinned only from a copy the node verified: a copy the library
// refuses pins nothing, and the honest copy that follows pins the seat.
func TestAPinIsWrittenOnlyFromAVerifiedCopy(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)

	failing := live.copyWith(t, alice, round, backuptest.CopyMaking{LabelSeat: live.seatOf(t, live.self)})
	requireRefused(t, live.verify(t, copiesFrame(round, failing)), backup.RefusalNothingVerified)
	require.Empty(t, live.pinsOf(t, live.account.ID))

	honest := live.copyOf(t, alice, round)
	live.requireAttested(t, live.verify(t, copiesFrame(round, honest)), round,
		map[string]pairing.SignedArtifact{live.seatOf(t, alice): honest})

	pins := live.pinsOf(t, live.account.ID)
	require.Len(t, pins, 1)

	copied, err := artifacts.DecodeShareBackup(honest.Canonical)
	require.NoError(t, err)
	require.Equal(t, copied.OwnPublicShare, pins[0].OwnPublicShare)
}

// A node that no longer holds the recovery key issue its own entry of the
// round's key set names signs no attestation.
func TestAnAttestationNeedsTheOwnIssueStillHeld(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	signer := &attestationSigner{Signer: live.self.Custodian}

	outcome := live.verify(t, copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round)),
		func(p *backupservice.RoundsParams) { p.Keys, p.Signer = heldNoIssue{KeyStore: p.Keys}, signer })
	requireRefused(t, outcome, backup.RefusalOwnKeyMismatch)
	require.Zero(t, signer.signed.Load())
	require.Equal(t, [2]int{}, live.copyRows(t))
}

// The node's share, opened to read its own public share, is zeroed however
// the check ends: passed, the library failing, the library panicking.
func TestTheShareOpenedForTheOwnSeatsCheckIsZeroedOnEveryPath(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	errFailed := errors.New("the call failed")

	passing := &verifyLibrary{Library: live.self.Backend}
	failing := &verifyLibrary{Library: live.self.Backend, failOwn: errFailed}
	panicking := &verifyLibrary{Library: live.self.Backend, ownShare: func() { panic("the library panicked") }}

	round := live.started(t)
	frame := copiesFrame(round, ownCopy(t, round))

	_, err := live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) {
		p.Library = failing
	}).Verify(t.Context(), frame)
	require.ErrorIs(t, err, errFailed)

	exploding := live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) { p.Library = panicking })
	require.Panics(t, func() { _, _ = exploding.Verify(t.Context(), frame) })

	require.False(t, live.verify(t, frame, func(p *backupservice.RoundsParams) { p.Library = passing }).Refused)

	shares := slices.Concat(passing.ownShares(), failing.ownShares(), panicking.ownShares())
	require.Len(t, shares, 3)

	for _, share := range shares {
		require.NotZero(t, share.Len(), "an emptied buffer would pass this trivially")
		require.True(t, allZero(share.Bytes()), "the node's share outlived the check that opened it")
	}
}

// No unit and no consistent read is open while the node opens its share,
// calls the library or signs its attestation.
func TestNothingIsCheckedOrSignedInsideATransaction(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round), live.copyOf(t, carol, round))

	var inside, calls atomic.Int32

	manager := &watchedManager{Manager: nil}
	check := func() {
		calls.Add(1)

		if manager.open.Load() != 0 {
			inside.Add(1)
		}
	}

	outcome := live.verify(t, frame, func(p *backupservice.RoundsParams) {
		manager.Manager = p.Manager
		p.Manager = manager
		p.Library = &verifyLibrary{Library: p.Library, ownShare: check, verify: func(
			ctx context.Context, _ mpc.VerifyShareRequest, next func(context.Context) error,
		) error {
			check()

			return next(ctx)
		}}
		p.Custody = &shareCustody{Custody: p.Custody, before: check}
		p.Signer = &attestationSigner{Signer: p.Signer, before: check}
	})
	require.False(t, outcome.Refused)

	require.Equal(t, int32(6), calls.Load())
	require.Zero(t, inside.Load(), "a library, custody or identity call ran inside a unit")
}

// A version that moves between the first judgement and the unit is judged
// again under the vault's lock: the signed attestation is discarded and
// nothing is stored.
func TestAVersionThatMovesBeforeTheUnitDiscardsTheAttestation(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	signer := &attestationSigner{Signer: live.self.Custodian, before: func() { live.succeed(t) }}

	requireRefused(t, live.verify(t, frame, func(p *backupservice.RoundsParams) { p.Signer = signer }),
		backup.RefusalVersionMoved)
	require.Equal(t, int32(1), signer.signed.Load())
	require.Equal(t, [2]int{}, live.copyRows(t))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)
}

// Verifying a round repeats the judgement of taking part a start makes,
// from the node's own stored state: a node that gave up its seat, was
// marked restored or lost its seat in a final successor after the round
// started checks nothing, attests nothing and stores nothing for it. Each
// state has a test of its own, so each test holds one database.
func TestAVerifyAfterTheSeatWasGivenUpIsRefused(t *testing.T) {
	t.Parallel()

	requireNoPartTaken(t, backup.RefusalNotMember, func(live *world) {
		backuptest.GiveUpSeat(t, live.database, live.self, live.leaving(t))
	})
}

func TestAVerifyAfterTheVaultWasMarkedRestoredIsRefused(t *testing.T) {
	t.Parallel()

	requireNoPartTaken(t, backup.RefusalRestored, func(live *world) { live.markRestored(t, live.vaultID) })
}

func TestAVerifyAfterTheSeatWasLostInAFinalSuccessorIsRefused(t *testing.T) {
	t.Parallel()

	requireNoPartTaken(t, backup.RefusalVersionMoved, func(live *world) {
		backuptest.StoreFinalSuccessor(t, live.database, live.self, live.leaving(t))
	})
}

// requireNoPartTaken starts a round, applies change to the node's stored
// state, and checks that the round's copies are refused with reason before
// any library call or signature, with nothing stored.
func requireNoPartTaken(t *testing.T, reason backup.Refusal, change func(live *world)) {
	t.Helper()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	change(live)

	library := &verifyLibrary{Library: live.self.Backend}
	signer := &attestationSigner{Signer: live.self.Custodian}

	requireRefused(t, live.verify(t, frame, func(p *backupservice.RoundsParams) {
		p.Library, p.Signer = library, signer
	}), reason)
	require.Zero(t, library.calls())
	require.Zero(t, signer.signed.Load())
	require.Equal(t, [2]int{}, live.copyRows(t))
}

// When the active certificate of the node's own account is no longer the
// one the round started under, the round's copies are not checked: the
// certificate moved.
func TestACertificateThatIsNoLongerTheRoundsIsRefused(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))
	moved := live.otherAccount(t).Certificate

	library := &verifyLibrary{Library: live.self.Backend}

	requireRefused(t, live.verify(t, frame, func(p *backupservice.RoundsParams) {
		p.Library = library
		p.Accounts = changedAccounts{
			AccountReader: p.Accounts,
			account:       func(held *account.Account) { held.ActiveCertificateHash = null.From(moved.Hash()) },
			certificate: func() (*account.Certificate, bool) {
				return &account.Certificate{
					AccountID: live.account.ID, KeyEpoch: 0, CertificateBytes: moved.Canonical(),
				}, true
			},
		}
	}), backup.RefusalCertificateMoved)
	require.Zero(t, library.calls())
	require.Equal(t, [2]int{}, live.copyRows(t))
}

// An active certificate of the node's own account that changes between the
// first look and the unit is judged again under the vault's lock: the
// signed attestation is discarded, and no copy and no pin is stored.
func TestACertificateThatMovesBeforeTheUnitDiscardsTheAttestation(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	var moved atomic.Bool

	signer := &attestationSigner{Signer: live.self.Custodian, before: func() { moved.Store(true) }}

	requireRefused(t, live.verify(t, frame, live.movingCertificate(t, &moved),
		func(p *backupservice.RoundsParams) { p.Signer = signer }), backup.RefusalCertificateMoved)
	require.Equal(t, int32(1), signer.signed.Load())
	require.Equal(t, [2]int{}, live.copyRows(t))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)
	require.Nil(t, stored.Attestation)
}

// An account the first look held and the unit no longer finds is judged a
// moved certificate under the vault's lock: the signed attestation is
// discarded, and no copy and no pin is stored.
func TestAnAccountThatGoesBeforeTheUnitDiscardsTheAttestation(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	var gone atomic.Bool

	signer := &attestationSigner{Signer: live.self.Custodian, before: func() { gone.Store(true) }}

	requireRefused(t, live.verify(t, frame, vanishingAccount(&gone),
		func(p *backupservice.RoundsParams) { p.Signer = signer }), backup.RefusalCertificateMoved)
	require.Equal(t, int32(1), signer.signed.Load())
	require.Equal(t, [2]int{}, live.copyRows(t))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)
	require.Nil(t, stored.Attestation)
}

// A seat given up between the first look and the unit is refused under the
// vault's lock: the signed attestation is discarded, and no copy and no pin
// is stored.
func TestASeatGivenUpBeforeTheUnitDiscardsTheAttestation(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	frame := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	signer := &attestationSigner{Signer: live.self.Custodian, before: func() {
		backuptest.GiveUpSeat(t, live.database, live.self, live.leaving(t))
	}}

	requireRefused(t, live.verify(t, frame, func(p *backupservice.RoundsParams) { p.Signer = signer }),
		backup.RefusalNotMember)
	require.Equal(t, int32(1), signer.signed.Load())
	require.Equal(t, [2]int{}, live.copyRows(t))

	stored, found := live.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateStarted, stored.State)
	require.Nil(t, stored.Attestation)
}

// Frames of any shape a hub can send are refused without a panic, a row or
// a library call: no copies, more than the contract allows, garbage, an
// oversized copy, a short signature, and five validly signed copies of one
// seat, which cost the node no check at all.
func TestAMalformedShareBackupsIsRefusedWithoutAPanic(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]
	round := live.started(t)
	honest := live.copyOf(t, alice, round)
	garbage := pairing.SignedArtifact{Canonical: []byte{0xff, 0x00, 0x01}, IdentitySignature: make([]byte, 64)}

	repeated := make([]pairing.SignedArtifact, 0, 5)
	for shift := range 5 {
		earlier := backuptest.CopyMaking{Change: func(b *artifacts.ShareBackup) { b.CreatedAtUnixMs -= int64(shift) }}
		repeated = append(repeated, live.copyWith(t, alice, round, earlier))
	}

	oversized := pairing.SignedArtifact{
		Canonical:         bytes.Repeat([]byte{0x01}, backup.MaxShareBackupCanonicalBytes+1),
		IdentitySignature: honest.IdentitySignature,
	}

	library := &verifyLibrary{Library: live.self.Backend}

	for name, copies := range map[string][]pairing.SignedArtifact{
		"no copies":             nil,
		"six copies":            slices.Repeat([]pairing.SignedArtifact{garbage}, 6),
		"garbage":               {garbage, garbage},
		"an oversized copy":     {oversized},
		"a short signature":     {{Canonical: honest.Canonical, IdentitySignature: honest.IdentitySignature[:10]}},
		"one seat, five copies": repeated,
	} {
		outcome := live.verify(t, copiesFrame(round, copies...),
			func(p *backupservice.RoundsParams) { p.Library = library })
		requireRefused(t, outcome, backup.RefusalNothingVerified)
		require.Equal(t, [2]int{}, live.copyRows(t), name)
	}

	require.Zero(t, library.calls())
}

// seatIn is party's seat in version.
func seatIn(t *testing.T, version artifacts.VaultManifest, party backuptest.Party) string {
	t.Helper()

	seat, seated := version.SeatOf(party.ID.UUID())
	require.True(t, seated)

	return seat
}

// sortedSeats is seats in ascending order.
func sortedSeats(seats ...string) []string {
	slices.Sort(seats)

	return seats
}
