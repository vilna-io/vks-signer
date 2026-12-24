package backupservice_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// A result confirms the round only when every holder attests exactly the
// list the node itself attested: another list, even one the node's own
// signature stands over, the same seats with one copy's hash changed, an
// attestation from a party that holds no seat, a
// missing attestation, and attestations over another key set, as when a hub
// handed the holders different sets, confirm nothing and delete nothing.
func TestAResultConfirmsOnlyTheExactListTheNodeAttested(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol, dave := live.all[0], live.all[2], live.all[3]

	earlier := live.attestedWith(t, alice, live.self, carol)
	live.confirmedHonestly(t, earlier)

	round := live.attestedWith(t, alice, live.self, carol)
	refs := listOf(t, round)
	shorter := refs[:2]
	otherSet := func(a *artifacts.BackupAttestation) { a.KeySetHash = artifact.Hash([]byte("another key set")) }
	otherHash := slices.Clone(refs)
	otherHash[1].BackupHash = artifact.Hash([]byte("another copy"))

	for name, attestations := range map[string][]pairing.SignedBackupAttestation{
		"the others attest another list": {
			live.ownAttestation(t, round),
			live.attestationBy(t, alice, round, shorter, nil), live.attestationBy(t, carol, round, shorter, nil),
		},
		"every holder attests another list": {
			live.attestationBy(t, live.self, round, shorter, nil),
			live.attestationBy(t, alice, round, shorter, nil), live.attestationBy(t, carol, round, shorter, nil),
		},
		"every holder attests the same seats with another copy hash": {
			live.attestationBy(t, live.self, round, otherHash, nil),
			live.attestationBy(t, alice, round, otherHash, nil), live.attestationBy(t, carol, round, otherHash, nil),
		},
		"a party without a seat attests": {
			live.ownAttestation(t, round),
			live.attestationBy(t, alice, round, refs, nil), live.attestationBy(t, dave, round, refs, nil),
		},
		"a holder's attestation is missing": {
			live.ownAttestation(t, round), live.attestationBy(t, alice, round, refs, nil),
		},
		"the attestations name another key set": {
			live.attestationBy(t, live.self, round, refs, otherSet),
			live.attestationBy(t, alice, round, refs, otherSet), live.attestationBy(t, carol, round, refs, otherSet),
		},
	} {
		copies := live.copyRows(t)

		requireRefused(t, live.result(t, resultFrame(round, attestations...)), backup.RefusalAttestationMismatch)
		live.requireStillAttested(t, round)
		require.Equal(t, copies, live.copyRows(t), name)
		require.Len(t, live.copiesOf(t, earlier), 3, name)
		require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"), name)

		record, recorded := live.backupRecord(t, live.account.ID)
		require.True(t, recorded)
		require.Equal(t, null.From(earlier.RoundID), record.ConfirmedRoundID, name)
	}
}

// A confirmed round deletes the older copies of the seats it lists and no
// other: R1 {A, B, C} and then R2 {A, B} confirmed leave R1's copy of C,
// and R1's row with it.
func TestAConfirmationDeletesOnlyOlderCopiesOfTheListedSeats(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	first := live.attestedWith(t, alice, live.self, carol)
	live.confirmedHonestly(t, first)

	carolsCopy := live.copyHashes(t, first)[live.seatOf(t, carol)]

	second := live.attestedWith(t, alice, live.self)
	live.confirmedHonestly(t, second)

	require.Equal(t, map[string]string{live.seatOf(t, carol): carolsCopy}, live.copyHashes(t, first))
	require.Len(t, live.copiesOf(t, second), 2)

	_, found := live.storedRound(t, first.AccountID, first.RoundID)
	require.True(t, found, "a round that still holds a copy was deleted")

	record, recorded := live.backupRecord(t, live.account.ID)
	require.True(t, recorded)
	require.Equal(t, null.From(second.RoundID), record.ConfirmedRoundID)
}

// The copy of a seat whose holder left the vault survives every later round
// of the new version that does not list the seat: R1 under the first version
// confirmed {A, B, C}; the next version gives C's seat to D, who has no
// share to publish; four confirmed rounds listing {A, B} keep R1's copy of
// C's seat, with the same hash.
func TestTheLeavingSeatsCopySurvivesFourRoundsOfTheNewVersion(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	leavingSeat := live.seatOf(t, carol)

	first := live.attestedWith(t, alice, live.self, carol)
	live.confirmedHonestly(t, first)

	kept := live.copyHashes(t, first)[leavingSeat]
	require.NotEmpty(t, kept)

	live.succeed(t)

	for range 4 {
		round := live.attestedWith(t, alice, live.self)
		live.confirmedHonestly(t, round)
		require.Len(t, live.copiesOf(t, round), 2)
	}

	require.Equal(t, map[string]string{leavingSeat: kept}, live.copyHashes(t, first))
}

// A result that arrives after the node's current final version moved on is
// refused, and deletes nothing: R1 attested under the first version, the
// next version final, R2 of it started and attested, then R1's result.
func TestAResultForAnEarlierVersionDeletesNothing(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	firstHolders := slices.Clone(live.members)

	first := live.attestedWith(t, alice, live.self, carol)
	late := live.honestResult(t, first, firstHolders)
	kept := live.copyHashes(t, first)

	live.succeed(t)

	second := live.attestedWith(t, alice, live.self)
	rows := live.copyRows(t)

	requireRefused(t, live.result(t, late), backup.RefusalVersionMoved)
	live.requireStillAttested(t, first)
	require.Equal(t, kept, live.copyHashes(t, first))
	require.Len(t, live.copiesOf(t, second), 2)
	require.Equal(t, rows, live.copyRows(t))
	require.Zero(t, live.eventsOf(t, "backup_round_confirmed"))
}

// Attested rounds that are never confirmed delete nothing: eight attested
// rounds of one version keep every copy, and results in which one holder,
// away for all of them, never attests change nothing.
func TestAttestedCopiesStayWithoutConfirmation(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	rounds := make([]backup.Round, 0, backup.MaxUnconfirmedRounds)
	for range backup.MaxUnconfirmedRounds {
		rounds = append(rounds, live.attestedWith(t, alice, live.self, carol))
	}

	before := live.copiesSnapshot(t, rounds)

	for _, round := range rounds {
		without := live.honestResult(t, round, []backuptest.Party{alice, live.self})
		requireRefused(t, live.result(t, without), backup.RefusalAttestationMismatch)
	}

	for _, round := range rounds {
		live.requireStillAttested(t, round)
		require.Len(t, live.copiesOf(t, round), 3)
	}

	require.Equal(t, before, live.copiesSnapshot(t, rounds))

	require.Equal(t, 3*backup.MaxUnconfirmedRounds, live.copyRows(t)[0])
	require.Zero(t, live.eventsOf(t, "backup_round_confirmed"))

	_, recorded := live.backupRecord(t, live.account.ID)
	require.True(t, recorded)
}

// Results are applied in round order whatever order they arrive in: R2's
// result first, then R1's. R1 is confirmed, but the account's newest
// confirmed round stays R2 with R2's target, R1's confirmation deletes
// nothing R2 holds, and no event is written for R1's older target.
func TestResultsAreAppliedInRoundOrder(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	first := live.attestedWith(t, carol)

	// Alice raises her recovery key, so the next round runs under another
	// key set and makes the account restorable under another target.
	live.clock.advance(backup.IssueRaiseInterval + time.Minute)
	live.announced[alice.ID] = live.announce(t, alice, live.vaultID, 2, backuptest.RecoveryPublicKey(t, alice))

	second := live.attestedWith(t, alice, live.self)
	require.NotEqual(t, first.Target().Key(), second.Target().Key())

	live.confirmedHonestly(t, second)
	require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))

	held := live.copyHashes(t, second)

	live.confirmedHonestly(t, first)

	record, recorded := live.backupRecord(t, live.account.ID)
	require.True(t, recorded)
	require.Equal(t, null.From(second.RoundID), record.ConfirmedRoundID)
	require.Equal(t, null.From(second.Target().Key()), record.ConfirmedTarget)
	require.Equal(t, held, live.copyHashes(t, second))
	require.Len(t, live.copiesOf(t, first), 1)
	require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
}

// One confirmation event is written per account and target: fifty genuine
// rounds for one target write one, over the node's attestation of the first
// of them; a round under a new target writes one more. The rounds the
// confirmations emptied are gone.
func TestOneConfirmationEventPerAccountAndTarget(t *testing.T) {
	t.Parallel()

	live := newWorld(t)

	const rounds = 50

	var first backup.Round

	for index := range rounds {
		round := live.attestedWith(t, live.self)
		live.confirmedHonestly(t, round)

		if index == 0 {
			first = round
		}
	}

	require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
	require.Equal(t, 1, live.count(t, `SELECT count(*) FROM audit_events
		WHERE event_type = 'backup_round_confirmed' AND event_payload_hash = $1
		AND vault_id = $2 AND account_id = $3`,
		confirmationPayload(first), live.vaultID.UUID(), live.account.ID.UUID()))
	require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds"))

	live.succeed(t)

	next := live.attestedWith(t, live.self)
	live.confirmedHonestly(t, next)

	require.Equal(t, 2, live.eventsOf(t, "backup_round_confirmed"))
	require.Equal(t, 1, live.count(t, `SELECT count(*) FROM audit_events
		WHERE event_type = 'backup_round_confirmed' AND event_payload_hash = $1`, confirmationPayload(next)))
}

// A round is confirmed although its list leaves publishing seats out, and
// the older copies of the seats it leaves out stay: R1 {A, B, C} confirmed,
// then R2 listing the node's own seat alone.
func TestARoundConfirmedWithoutEveryPublishingSeatKeepsTheOthersCopies(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	first := live.attestedWith(t, alice, live.self, carol)
	live.confirmedHonestly(t, first)

	before := live.copyHashes(t, first)

	second := live.attestedWith(t, live.self)
	live.confirmedHonestly(t, second)

	require.Equal(t, map[string]string{
		live.seatOf(t, alice): before[live.seatOf(t, alice)], live.seatOf(t, carol): before[live.seatOf(t, carol)],
	}, live.copyHashes(t, first))
	require.Len(t, live.copiesOf(t, second), 1)
}

// A failure of the node's own while it verifies the copies, and then while
// it confirms -- its store failing after the round moved, the audit chain
// failing, its context cancelled before the unit -- is an error: nothing is
// confirmed, deleted or recorded, and the repeated frames attest and
// confirm.
func TestAnOwnFailureThenTheRepeatConfirms(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]
	errFailed := errors.New("the store failed")

	earlier := live.attestedWith(t, alice, live.self, carol)
	live.confirmedHonestly(t, earlier)

	// Alice raises her recovery key, so the round makes a new target the
	// account's and its confirmation writes an event: the audit chain is
	// reached.
	live.clock.advance(backup.IssueRaiseInterval + time.Minute)
	live.announced[alice.ID] = live.announce(t, alice, live.vaultID, 2, backuptest.RecoveryPublicKey(t, alice))

	round := live.started(t)
	copies := copiesFrame(round, live.copyOf(t, alice, round), ownCopy(t, round))

	_, err := live.rounds(t, live.clock.now, func(p *backupservice.RoundsParams) {
		p.Copies = failingCopies{CopyStore: p.Copies, fail: errFailed}
	}).Verify(t.Context(), copies)
	require.ErrorIs(t, err, errFailed)
	require.False(t, live.verify(t, copies).Refused)

	round, _ = live.storedRound(t, round.AccountID, round.RoundID)
	frame := live.honestResult(t, round, live.members)
	held := live.copyHashes(t, earlier)

	for name, failure := range map[string]struct {
		option func(cancel context.CancelFunc) roundsOption
		is     error
	}{
		"the store failing": {func(context.CancelFunc) roundsOption {
			return func(p *backupservice.RoundsParams) {
				p.Results = failingResults{ResultStore: p.Results, fail: errFailed}
			}
		}, errFailed},
		"the audit chain failing": {func(context.CancelFunc) roundsOption {
			return func(p *backupservice.RoundsParams) { p.Auditor = failingAuditor{fail: errFailed} }
		}, errFailed},
		"the context cancelled before the unit": {func(cancel context.CancelFunc) roundsOption {
			return func(p *backupservice.RoundsParams) { p.Manager = &beforeUnit{Manager: p.Manager, before: cancel} }
		}, context.Canceled},
	} {
		ctx, cancel := context.WithCancel(t.Context())

		_, err = live.rounds(t, live.clock.now, failure.option(cancel)).Confirm(ctx, frame)

		cancel()
		require.ErrorIs(t, err, failure.is, name)
		live.requireStillAttested(t, round)
		require.Equal(t, held, live.copyHashes(t, earlier), name)
		require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"), name)
	}

	require.NotEqual(t, earlier.Target().Key(), round.Target().Key())

	live.requireConfirmed(t, live.result(t, frame), round)
	require.Equal(t, map[string]string{live.seatOf(t, carol): held[live.seatOf(t, carol)]},
		live.copyHashes(t, earlier))
	require.Equal(t, 2, live.eventsOf(t, "backup_round_confirmed"))
}

// A result of a round the node holds no attested round of is dropped with
// nothing written: an unknown round, an unknown account and a round the
// node only started. A result of a round it confirmed already is answered
// with nothing and changes nothing.
func TestAResultForAnUnknownRoundIsDropped(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice := live.all[0]

	confirmed := live.attestedWith(t, alice, live.self)
	frame := live.honestResult(t, confirmed, live.members)
	live.requireConfirmed(t, live.result(t, frame), confirmed)

	started := live.started(t)
	rows, copies, snapshot := live.backupRows(t), live.copyRows(t), live.roundsSnapshot(t)

	unknownRound := frame
	unknownRound.RoundID = live.roundID(t)
	requireRefused(t, live.result(t, unknownRound), backup.RefusalNoStart)

	unknownAccount := frame
	unknownAccount.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))
	requireRefused(t, live.result(t, unknownAccount), backup.RefusalNoStart)

	onlyStarted := frame
	onlyStarted.RoundID = started.RoundID
	requireRefused(t, live.result(t, onlyStarted), backup.RefusalNoStart)

	repeated := live.result(t, frame)
	require.Equal(t, backup.Outcome{Answer: nil, Refused: false, Reason: ""}, repeated)

	require.Equal(t, rows, live.backupRows(t))
	require.Equal(t, copies, live.copyRows(t))
	require.Equal(t, snapshot, live.roundsSnapshot(t))
	require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
}

// Confirming a round repeats the judgement of taking part a start makes,
// from the node's own stored state: a node that gave up its seat, was
// marked restored or lost its seat in a final successor confirms nothing
// and deletes nothing. Each state has a test of its own, so each test holds
// one database.
func TestAResultAfterTheSeatWasGivenUpDeletesNothing(t *testing.T) {
	t.Parallel()

	requireNothingConfirmed(t, backup.RefusalNotMember, func(live *world) {
		backuptest.GiveUpSeat(t, live.database, live.self, live.leaving(t))
	})
}

func TestAResultAfterTheVaultWasMarkedRestoredDeletesNothing(t *testing.T) {
	t.Parallel()

	requireNothingConfirmed(t, backup.RefusalRestored, func(live *world) { live.markRestored(t, live.vaultID) })
}

func TestAResultAfterTheSeatWasLostInAFinalSuccessorDeletesNothing(t *testing.T) {
	t.Parallel()

	requireNothingConfirmed(t, backup.RefusalVersionMoved, func(live *world) {
		backuptest.StoreFinalSuccessor(t, live.database, live.self, live.leaving(t))
	})
}

// A seat given up between the first look and the unit is judged again
// under the vault's lock: nothing is confirmed and nothing is deleted.
func TestASeatGivenUpBeforeTheUnitConfirmsNothing(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	earlier := live.attestedWith(t, alice, live.self, carol)
	live.confirmedHonestly(t, earlier)

	round := live.attestedWith(t, alice, live.self)
	frame := live.honestResult(t, round, live.members)
	copies := live.copyRows(t)

	requireRefused(t, live.result(t, frame, func(p *backupservice.RoundsParams) {
		p.Manager = &beforeUnit{Manager: p.Manager, before: func() {
			backuptest.GiveUpSeat(t, live.database, live.self, live.leaving(t))
		}}
	}), backup.RefusalNotMember)
	live.requireStillAttested(t, round)
	require.Equal(t, copies, live.copyRows(t))
	require.Len(t, live.copiesOf(t, earlier), 3)
	require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
}

// requireNothingConfirmed confirms a round, attests a newer one, applies
// change to the node's stored state, and checks that the newer round's
// result is refused with reason, with nothing confirmed or deleted.
func requireNothingConfirmed(t *testing.T, reason backup.Refusal, change func(live *world)) {
	t.Helper()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	earlier := live.attestedWith(t, alice, live.self, carol)
	live.confirmedHonestly(t, earlier)

	round := live.attestedWith(t, alice, live.self)
	frame := live.honestResult(t, round, live.members)
	copies := live.copyRows(t)

	change(live)

	requireRefused(t, live.result(t, frame), reason)
	live.requireStillAttested(t, round)
	require.Equal(t, copies, live.copyRows(t))
	require.Len(t, live.copiesOf(t, earlier), 3)
	require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
}

// A result whose copies the node no longer stores all is not confirmed: R1
// {A, B, C} and R2 {A, B} attested, R2 confirmed first, which deletes R1's
// copies of A and B; R1's result then lists copies the node does not hold.
func TestAResultListingCopiesTheNodeNoLongerHoldsIsRefused(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	first := live.attestedWith(t, alice, live.self, carol)
	late := live.honestResult(t, first, live.members)

	second := live.attestedWith(t, alice, live.self)
	live.confirmedHonestly(t, second)

	requireRefused(t, live.result(t, late), backup.RefusalCopiesMissing)
	live.requireStillAttested(t, first)
	require.Len(t, live.copiesOf(t, first), 1)
	require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
}

// Results of any shape a hub can send are refused without a panic or a
// row: no attestations, one, more than the contract allows, garbage, an
// oversized attestation, a short signature, a short public key, another
// holder's identity key beside an attestation, and one attestation five
// times.
func TestAMalformedResultIsRefusedWithoutAPanic(t *testing.T) {
	t.Parallel()

	live := newWorld(t)
	alice, carol := live.all[0], live.all[2]

	round := live.attestedWith(t, alice, live.self, carol)
	honest := live.honestResult(t, round, live.members).Attestations
	own := honest[slices.IndexFunc(honest, func(a pairing.SignedBackupAttestation) bool {
		return bytes.Equal(a.Canonical, round.Attestation.Canonical)
	})]

	garbage := pairing.SignedBackupAttestation{
		Canonical: []byte{0xff, 0x00, 0x01}, IdentitySignature: make([]byte, 64), IdentityPublicKey: make([]byte, 32),
	}
	oversized := own
	oversized.Canonical = bytes.Repeat([]byte{0x01}, backup.MaxAttestationCanonicalBytes+1)
	shortSignature := own
	shortSignature.IdentitySignature = own.IdentitySignature[:10]
	shortKey := own
	shortKey.IdentityPublicKey = own.IdentityPublicKey[:10]
	foreignKey := own
	foreignKey.IdentityPublicKey = bytes.Clone(alice.Identity.IdentityPublicKey)

	withOwn := func(replaced pairing.SignedBackupAttestation) []pairing.SignedBackupAttestation {
		list := slices.Clone(honest)
		list[slices.IndexFunc(list, func(a pairing.SignedBackupAttestation) bool {
			return bytes.Equal(a.Canonical, own.Canonical)
		})] = replaced

		return list
	}

	for name, attestations := range map[string][]pairing.SignedBackupAttestation{
		"no attestations":            nil,
		"six attestations":           slices.Repeat([]pairing.SignedBackupAttestation{own}, 6),
		"garbage":                    {garbage, garbage, garbage},
		"an oversized attestation":   withOwn(oversized),
		"a short signature":          withOwn(shortSignature),
		"a short public key":         withOwn(shortKey),
		"another holder's key":       withOwn(foreignKey),
		"one attestation five times": slices.Repeat([]pairing.SignedBackupAttestation{own}, 5),
		"one attestation":            {own},
	} {
		requireRefused(t, live.result(t, resultFrame(round, attestations...)), backup.RefusalAttestationMismatch)
		live.requireStillAttested(t, round)
		require.Len(t, live.copiesOf(t, round), 3, name)
	}

	require.Zero(t, live.eventsOf(t, "backup_round_confirmed"))
}

// A holder that does not hold the account records the round's confirmation
// under the vault alone: the event names no account.
func TestAConfirmationByAHolderWithoutTheAccountNamesTheVaultAlone(t *testing.T) {
	t.Parallel()

	live := newNewcomerWorld(t)
	alice, bob := live.members[0], live.members[1]

	round := live.attestedWith(t, alice, bob)
	require.Nil(t, round.OwnCopy)

	live.confirmedHonestly(t, round)

	require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
	require.Equal(t, 1, live.count(t, `SELECT count(*) FROM audit_events
		WHERE event_type = 'backup_round_confirmed' AND event_payload_hash = $1
		AND vault_id = $2 AND account_id IS NULL`, confirmationPayload(round), live.vaultID.UUID()))
}
