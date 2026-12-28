package backupservice_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// onceAndAgain is how many times a claim of no growth sends one input: once
// to make the state, and once more to show that the state stays as it was.
const onceAndAgain = 1 + 1

// A hub is not trusted, and nothing it sends across the backup paths, alone
// or with one holder's genuine artifacts, makes the node's stored state grow
// without bound. Each subtest drives one bound with genuine artifacts signed
// by the fixture's parties and forged ones, and reads the node's tables after
// every frame. The subtests run one after another, each on a node of its
// own, so the test holds one database at a time.
//
//nolint:tparallel // each subtest takes a database of its own; they run in turn so the test holds one at a time.
func TestAHostileHubCannotGrowBackupState(t *testing.T) {
	t.Parallel()

	// One round more than the round limit for one target, each started,
	// copied, attested and confirmed: after each result the node holds
	// exactly one copy per seat, all in the confirmed round, one round row
	// (two at most before the result), one pin per seat and one
	// confirmation event, and writes no other audit row.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("endless genuine rounds for one target", func(t *testing.T) {
		const rounds = backup.MaxUnconfirmedRounds + 1

		live := newWorld(t)
		alice, carol := live.all[0], live.all[2]
		seats := len(live.members)
		audited := live.count(t, "SELECT count(*) FROM audit_events")

		mostRounds, mostCopies := 0, 0

		for range rounds {
			round := live.attestedWith(t, alice, live.self, carol)
			mostRounds = max(mostRounds, live.count(t, "SELECT count(*) FROM backup_rounds"))
			mostCopies = max(mostCopies, live.count(t, "SELECT count(*) FROM backup_copies"))
			require.LessOrEqual(t, live.count(t, "SELECT count(*) FROM backup_rounds"), 2)

			live.confirmedHonestly(t, round)

			require.Equal(t, 1, live.copiesPerSeat(t), "a seat holds more or fewer than one copy")
			require.Equal(t, seats, live.count(t, "SELECT count(*) FROM backup_copies"))
			require.Equal(t, seats, live.count(t,
				"SELECT count(*) FROM backup_copies WHERE round_id = $1", round.RoundID.UUID()),
				"the confirmed round does not hold every seat's copy")
			require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds"))
			// A pin is one row per account and seat by the table's key, so its
			// total is the bound.
			require.Equal(t, seats, live.count(t, "SELECT count(*) FROM backup_pins"))
			require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
		}

		require.Equal(t, audited+1, live.count(t, "SELECT count(*) FROM audit_events"),
			"a start, a copy or an attestation wrote an audit row")
		// One account record; the one round left holds a key set entry per
		// seat.
		require.Equal(t, [2]int{1, seats}, live.accountsAndKeys(t))
		t.Logf("most round rows %d, most copies before a result %d, after the last result: copies %d, rounds %d",
			mostRounds, mostCopies, live.count(t, "SELECT count(*) FROM backup_copies"),
			live.count(t, "SELECT count(*) FROM backup_rounds"))
	})

	// Nine genuine rounds, one past the round limit, whose copies the hub
	// relays and whose result it never sends: the node attests eight rounds
	// of the version, refuses the start of the ninth for the round limit,
	// stores no copy of a round it refused and keeps no unattested round.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("rounds never confirmed", func(t *testing.T) {
		const rounds = backup.MaxUnconfirmedRounds + 1

		live := newWorld(t)
		alice, carol := live.all[0], live.all[2]

		for index := range rounds {
			frame := live.frame(t)
			outcome := live.start(t, frame)

			if index < backup.MaxUnconfirmedRounds {
				requirePublished(t, outcome)

				round, found := live.storedRound(t, live.account.ID, frame.RoundID)
				require.True(t, found)

				attested := live.verify(t, copiesFrame(round,
					live.copyOf(t, alice, round), ownCopy(t, round), live.copyOf(t, carol, round)))
				require.False(t, attested.Refused, "refused: %s", attested.Reason)

				continue
			}

			requireRefused(t, outcome, backup.RefusalRoundLimit)

			// The copies of a round the node refused are judged against no
			// round and stored nowhere.
			unstarted := backup.Round{
				AccountID: live.account.ID, RoundID: frame.RoundID, VaultHash: frame.VaultHash,
				KeySet: live.keySet(t, frame),
			}
			requireRefused(t, live.verify(t, copiesFrame(unstarted,
				live.copyOf(t, alice, unstarted), live.copyOf(t, carol, unstarted))), backup.RefusalNoStart)
		}

		require.Equal(t, backup.MaxUnconfirmedRounds, live.count(t,
			"SELECT count(*) FROM backup_rounds WHERE state = 'attested' AND vault_hash = $1", live.current.Hash()))
		require.Equal(t, backup.MaxUnconfirmedRounds, live.count(t, "SELECT count(*) FROM backup_rounds"))
		require.Zero(t, live.count(t, "SELECT count(*) FROM backup_rounds WHERE state = 'started'"))
		require.Equal(t, backup.MaxUnconfirmedRounds*len(live.members),
			live.count(t, "SELECT count(*) FROM backup_copies"))
		require.Zero(t, live.eventsOf(t, "backup_round_confirmed"))
		// One account record; each of the eight attested rounds holds a key
		// set entry per seat, and a refused start stores none: 8 × 3.
		require.Equal(t, [2]int{1, backup.MaxUnconfirmedRounds * len(live.members)}, live.accountsAndKeys(t))
		t.Logf("attested rounds %d, copies %d",
			live.count(t, "SELECT count(*) FROM backup_rounds"), live.count(t, "SELECT count(*) FROM backup_copies"))
	})

	// Twice over, with honest holders, the hub runs seven full rounds,
	// one round in which it relays the node's own copy alone and has every
	// holder confirm that list, then one more full round; a start it cannot
	// make is refused for the round limit. A confirmed list deletes the
	// older copies of the seats it names, and nothing else, so after the
	// first time the node holds, of three seats:
	//   - rounds 1 to 7 attested, each with the copies of A and C (14): the
	//     confirmed round 8 deleted their copies of B, the seat it names;
	//   - round 8 confirmed, with B's copy (1);
	//   - round 9 attested, with every seat's copy (3);
	// 18 copies in 9 round rows, 8 attested rounds holding copies. Every
	// later start is refused, so the second time changes nothing.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("partial confirmations", func(t *testing.T) {
		const (
			cycles     = onceAndAgain
			fullBefore = backup.MaxUnconfirmedRounds - 1
		)

		live := newWorld(t)
		alice, carol := live.all[0], live.all[2]
		current := live.current.Hash()

		attestedOf := func() int {
			return live.count(t, `SELECT count(*) FROM backup_rounds
				WHERE state = 'attested' AND vault_hash = $1`, current)
		}

		// full takes part in a round with every seat's copy, or is refused
		// for the round limit.
		full := func() {
			frame := live.frame(t)
			outcome := live.start(t, frame)

			if outcome.Refused {
				require.Equal(t, backup.RefusalRoundLimit, outcome.Reason)

				return
			}

			round, found := live.storedRound(t, live.account.ID, frame.RoundID)
			require.True(t, found)

			attested := live.verify(t, copiesFrame(round,
				live.copyOf(t, alice, round), ownCopy(t, round), live.copyOf(t, carol, round)))
			require.False(t, attested.Refused, "refused: %s", attested.Reason)
		}

		for cycle := range cycles {
			for range fullBefore {
				full()
				require.LessOrEqual(t, attestedOf(), backup.MaxUnconfirmedRounds)
			}

			frame := live.frame(t)
			if outcome := live.start(t, frame); outcome.Refused {
				require.Equal(t, backup.RefusalRoundLimit, outcome.Reason)
			} else {
				round, found := live.storedRound(t, live.account.ID, frame.RoundID)
				require.True(t, found)

				attested := live.verify(t, copiesFrame(round, ownCopy(t, round)))
				require.False(t, attested.Refused, "refused: %s", attested.Reason)

				stored, _ := live.storedRound(t, live.account.ID, frame.RoundID)
				live.confirmedHonestly(t, stored)
			}

			full()

			require.Equal(t, backup.MaxUnconfirmedRounds, attestedOf(), "cycle %d", cycle)
			require.Equal(t, 18, live.count(t, "SELECT count(*) FROM backup_copies"), "cycle %d", cycle)
			require.Equal(t, 9, live.count(t, "SELECT count(*) FROM backup_rounds"), "cycle %d", cycle)
			require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds WHERE state = 'confirmed'"))
			requireRefused(t, live.start(t, live.frame(t)), backup.RefusalRoundLimit)
		}

		require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
		// One account record; each of the nine round rows holds a key set
		// entry per seat: 9 × 3.
		require.Equal(t, [2]int{1, 9 * len(live.members)}, live.accountsAndKeys(t))
		t.Logf("attested rounds %d, copies %d, round rows %d", attestedOf(),
			live.count(t, "SELECT count(*) FROM backup_copies"), live.count(t, "SELECT count(*) FROM backup_rounds"))
	})

	// Nine rounds, one past the round limit, each attested and confirmed
	// with the copy of one seat, the seats taken in turn A, B, C: confirmed
	// rounds are never counted against the limit, yet each confirmation
	// deletes the older copies of its seat, and the round it empties goes.
	// From the third round on the node holds the three newest confirmed
	// rounds, one copy each, one per seat.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("confirmations of one seat in turn", func(t *testing.T) {
		const rounds = backup.MaxUnconfirmedRounds + 1

		live := newWorld(t)
		parties := []backuptest.Party{live.all[0], live.self, live.all[2]}

		for index := range rounds {
			round := live.attestedWith(t, parties[index%len(parties)])
			live.confirmedHonestly(t, round)

			held := min(index+1, len(parties))
			require.Equal(t, held, live.count(t, "SELECT count(*) FROM backup_rounds"))
			require.Equal(t, held, live.count(t, "SELECT count(*) FROM backup_rounds WHERE state = 'confirmed'"))
			require.Equal(t, held, live.count(t, "SELECT count(*) FROM backup_copies"))
			require.Equal(t, 1, live.copiesPerSeat(t), "a seat holds more than one copy")
		}

		// One account record; each of the three confirmed rounds left holds
		// a key set entry per seat: 3 × 3.
		require.Equal(t, [2]int{1, len(parties) * len(live.members)}, live.accountsAndKeys(t))
	})

	// One holder announces issue after issue, each thirteen hours after the
	// last, up to one past the most issues an announcement lists, and under
	// every issue a second key of the same issue: the node keeps one
	// announcement row per other holder and records the conflict once for
	// the holder, whatever the number of issues.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("unlimited issues with two keys each", func(t *testing.T) {
		const issues = artifacts.MaxHeldRecoveryIssues + 1

		live := newWorld(t)
		alice := live.all[0]
		const conflictEvent = "recovery_key_conflict_recorded"
		others := len(live.members) - 1
		audited := live.count(t, "SELECT count(*) FROM audit_events")

		for issue := uint64(1); issue <= issues; issue++ {
			live.clock.advance(backup.IssueRaiseInterval + time.Hour)

			held := heldWindow(issue)
			first := backuptest.Announce(t, alice, live.vaultID, issue, held, backuptest.RecoveryPublicKey(t, alice),
				live.clock.now())
			second := backuptest.Announce(t, alice, live.vaultID, issue, held, backuptest.RecoveryPublicKey(t, alice),
				live.clock.now())

			requirePublished(t, live.start(t,
				live.frameWith(t, live.keysWith(map[ids.SignerID]pairing.SignedArtifact{alice.ID: first}))))
			requireRefused(t, live.start(t,
				live.frameWith(t, live.keysWith(map[ids.SignerID]pairing.SignedArtifact{alice.ID: second}))),
				backup.RefusalReplayedKey)

			require.Equal(t, others, live.count(t, "SELECT count(*) FROM recovery_keys_seen"))
			require.Equal(t, 1, live.eventsOf(t, conflictEvent))
			require.Equal(t, audited+1, live.count(t, "SELECT count(*) FROM audit_events"),
				"a raised or a refused announcement wrote an audit row")
			require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds"))
		}

		require.Equal(t, 1, live.count(t, `SELECT count(*) FROM recovery_keys_seen
			WHERE signer_id = $1 AND conflict_recorded_at IS NOT NULL`, alice.ID.UUID()),
			"the conflicting holder's row carries no conflict mark")

		require.Equal(t, int64(issues), live.seenIssueOf(t, alice.ID))
		require.Equal(t, 1, live.count(t, `SELECT count(*) FROM audit_events
			WHERE event_type = $1 AND vault_id = $2`, conflictEvent, live.vaultID.UUID()))
		// One account record; each published start replaces the started
		// round before it and a refused one stores nothing, so one round
		// holds a key set entry per seat.
		require.Equal(t, [2]int{1, len(live.members)}, live.accountsAndKeys(t))
		t.Logf("announcement rows %d, conflict events %d",
			live.count(t, "SELECT count(*) FROM recovery_keys_seen"), live.eventsOf(t, conflictEvent))
	})

	// The announcements the node holds, replayed in starts of new rounds an
	// hour apart, one more than the greater of the issue raise interval's
	// hours and the round limit, are taken part in and write no audit row
	// and change no recorded announcement, not even the time it was
	// accepted. The raise interval makes a replay come after the time a
	// raise would be admitted; the round limit makes the starts pass it, so
	// a limit that counted starts would refuse one.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("replays", func(t *testing.T) {
		const (
			apart  = time.Hour
			starts = max(int(backup.IssueRaiseInterval/apart), backup.MaxUnconfirmedRounds) + 1
		)

		live := newWorld(t)
		requirePublished(t, live.start(t, live.frame(t)))

		audited := live.count(t, "SELECT count(*) FROM audit_events")
		seen := live.seenSnapshot(t)

		for range starts {
			live.clock.advance(apart)
			requirePublished(t, live.start(t, live.frame(t)))
		}

		require.Equal(t, audited, live.count(t, "SELECT count(*) FROM audit_events"), "a replay wrote an audit row")
		require.Equal(t, seen, live.seenSnapshot(t), "a replay changed a recorded announcement")
		require.Equal(t, [4]int{1, 1, len(live.members), len(live.members) - 1}, live.backupRows(t))
		t.Logf("audit rows added 0, rows %v", live.backupRows(t))
	})

	// A start whose round id lies a year ahead of the node's clock is
	// refused, before and after the node saw an honest round, and moves
	// nothing: the greatest round id stays, and a later honest start is
	// taken part in.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("far-future id", func(t *testing.T) {
		live := newWorld(t)

		farFuture := func() pairing.BackupFrame {
			frame := live.frame(t)
			frame.RoundID = backuptest.RoundID(t, live.clock.now().AddDate(1, 0, 0))

			return frame
		}

		requireRefused(t, live.start(t, farFuture()), backup.RefusalRoundIDAhead)
		require.Equal(t, [4]int{}, live.backupRows(t))

		honest := live.frame(t)
		requirePublished(t, live.start(t, honest))

		rows := live.backupRows(t)

		requireRefused(t, live.start(t, farFuture()), backup.RefusalRoundIDAhead)
		require.Equal(t, rows, live.backupRows(t))

		record, recorded := live.backupRecord(t, live.account.ID)
		require.True(t, recorded)
		require.Equal(t, honest.RoundID, record.GreatestRoundID, "a refused id moved the greatest round id")

		later := live.frame(t)
		requirePublished(t, live.start(t, later))

		record, _ = live.backupRecord(t, live.account.ID)
		require.Equal(t, later.RoundID, record.GreatestRoundID)

		// One account record; the later start replaced the honest one, so
		// one round holds a key set entry per seat.
		require.Equal(t, [2]int{1, len(live.members)}, live.accountsAndKeys(t))
	})

	// On a holder without the account: two starts for random accounts with
	// no certificate, two for the vault's account with its certificate
	// stripped of its acceptances, and copies and a result
	// for an unknown account. The node records no account, round, key,
	// announcement, copy, pin or audit row.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("unknown accounts", func(t *testing.T) {
		const starts = onceAndAgain

		live := newNewcomerWorld(t)
		audited := live.count(t, "SELECT count(*) FROM audit_events")
		stripped := *live.certificate
		stripped.Acceptances = nil

		unknown := func() pairing.BackupFrame {
			frame := live.frame(t)
			frame.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))
			frame.Certificate = nil

			return frame
		}

		for range starts {
			requireRefused(t, live.start(t, unknown()), backup.RefusalCertificateMissing)

			bare := live.frame(t)
			bare.Certificate = &stripped
			requireRefused(t, live.start(t, bare), backup.RefusalCertificateInvalid)
		}

		frame := unknown()
		round := backup.Round{
			AccountID: frame.AccountID, RoundID: frame.RoundID, VaultHash: frame.VaultHash,
			VaultID: live.vaultID, KeySet: live.keySet(t, frame),
		}
		alicesCopy := live.copyOf(t, live.members[0], round)
		copied, err := artifacts.DecodeShareBackup(alicesCopy.Canonical)
		require.NoError(t, err)

		refs := []artifacts.BackupRef{{Seat: copied.Seat, BackupHash: copied.Hash()}}

		requireRefused(t, live.verify(t, copiesFrame(round, alicesCopy)), backup.RefusalNoStart)
		requireRefused(t, live.result(t, resultFrame(round,
			live.attestationBy(t, live.members[0], round, refs, nil))), backup.RefusalNoStart)

		require.Equal(t, [4]int{}, live.backupRows(t))
		require.Equal(t, [2]int{}, live.copyRows(t))
		require.Equal(t, audited, live.count(t, "SELECT count(*) FROM audit_events"))
	})

	// A holder without the account takes part in rounds under the frame's
	// certificate while the hub alternates honest and forged copies of one
	// seat: the node pins each seat once, keeps the certificate on its round
	// rows alone and holds no account or certificate row of the account. The
	// forged copy reaches the pin under a first-layout certificate only, and
	// the node records the seat's mismatch once: a second-layout certificate
	// records every seat's own public share, and the round's checks refuse
	// the copy before any pin is read, so nothing is recorded. Either way the
	// forged copy is never attested. The rounds come in pairs of an honest
	// and a forged one, until past the round limit.
	//nolint:paralleltest // the subtests run in turn; see above.
	for name, made := range map[string]struct {
		shape      shape
		mismatches int
	}{
		"pins and certificates":                         {currentShape(), 0},
		"pins and certificates, a first-layout account": {earlierShape(), 1},
	} {
		t.Run(name, func(t *testing.T) {
			const rounds = 2 * (backup.MaxUnconfirmedRounds/2 + 1)

			live := newNewcomerWorldIn(t, made.shape)
			alice, bob := live.members[0], live.members[1]
			other := live.otherAccount(t)
			seats := len(live.members) - 1
			audited := live.count(t, "SELECT count(*) FROM audit_events")

			for index := range rounds {
				round := live.started(t)
				require.Nil(t, round.OwnCopy)

				bobsCopy := live.copyOf(t, bob, round)
				if index%2 == 1 {
					bobsCopy = live.copyWith(t, bob, round, backuptest.CopyMaking{Share: other.Shares[bob.ID]})
				}

				attested := live.verify(t, copiesFrame(round, live.copyOf(t, alice, round), bobsCopy))
				require.False(t, attested.Refused, "refused: %s", attested.Reason)

				stored, found := live.storedRound(t, round.AccountID, round.RoundID)
				require.True(t, found)
				live.confirmedHonestly(t, stored)

				// A pin is one row per account and seat by the table's key, so
				// its total is the bound.
				require.Equal(t, seats, live.count(t, "SELECT count(*) FROM backup_pins"))
				require.LessOrEqual(t, live.copiesPerSeat(t), 1, "a seat holds more than one copy")
				require.LessOrEqual(t, live.count(t, "SELECT count(*) FROM backup_copies"), seats)
				require.Equal(t, 1, live.eventsOf(t, "backup_round_confirmed"))
				require.LessOrEqual(t, live.eventsOf(t, "backup_share_mismatch_recorded"), made.mismatches)
				require.LessOrEqual(t, live.count(t, "SELECT count(*) FROM backup_rounds"), 2)
				require.Equal(t, live.count(t, "SELECT count(*) FROM backup_rounds"),
					live.count(t, "SELECT count(*) FROM backup_rounds WHERE certificate_file IS NOT NULL"))
			}

			require.Equal(t, made.mismatches, live.eventsOf(t, "backup_share_mismatch_recorded"))
			require.Equal(t, audited+1+made.mismatches, live.count(t, "SELECT count(*) FROM audit_events"),
				"a round wrote an audit row beyond its confirmation and the mismatch")
			require.Zero(t, live.count(t, "SELECT count(*) FROM accounts"))
			require.Zero(t, live.count(t, "SELECT count(*) FROM account_certificates"))
			// One account record. The last round, whose copy of B is forged, is
			// confirmed with A's copy alone and deletes A's older copy only, so
			// the round before it stays with B's copy: two rounds, each with a
			// key set entry per seat of the version, 2 × 3.
			require.Equal(t, 2, live.count(t, "SELECT count(*) FROM backup_rounds"))
			require.Equal(t, [2]int{1, 2 * len(live.members)}, live.accountsAndKeys(t))
			t.Logf("pins %d, mismatch events %d, round rows %d",
				live.count(t, "SELECT count(*) FROM backup_pins"), live.eventsOf(t, "backup_share_mismatch_recorded"),
				live.count(t, "SELECT count(*) FROM backup_rounds"))
		})
	}

	// One start of a new round more than the round limit, none of them
	// attested: each replaces the one before, so the node holds one started
	// round and its copy.
	//nolint:paralleltest // the subtests run in turn; see above.
	t.Run("own copies", func(t *testing.T) {
		const starts = backup.MaxUnconfirmedRounds + 1

		live := newWorld(t)

		for range starts {
			frame := live.frame(t)
			requirePublished(t, live.start(t, frame))

			require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds WHERE state = 'started'"))
			require.Equal(t, 1, live.count(t, "SELECT count(*) FROM backup_rounds"))
			require.Equal(t, 1, live.count(t, `SELECT count(*) FROM backup_rounds
				WHERE round_id = $1 AND own_copy_canonical IS NOT NULL`, frame.RoundID.UUID()))
		}

		// One account record; the one started round holds a key set entry
		// per seat.
		require.Equal(t, [2]int{1, len(live.members)}, live.accountsAndKeys(t))
	})
}

// accountsAndKeys is how many account records and key set entries of
// rounds the node holds.
func (nd *node) accountsAndKeys(t *testing.T) [2]int {
	t.Helper()

	return [2]int{
		nd.count(t, "SELECT count(*) FROM backup_accounts"),
		nd.count(t, "SELECT count(*) FROM backup_round_keys"),
	}
}

// copiesPerSeat is the most copies the node holds of one seat of one
// account.
func (nd *node) copiesPerSeat(t *testing.T) int {
	t.Helper()

	return nd.count(t, `SELECT coalesce(max(n), 0) FROM
		(SELECT count(*) AS n FROM backup_copies GROUP BY account_id, seat) AS per_seat`)
}

// seenIssueOf is the issue of the announcement the node holds from signer.
func (nd *node) seenIssueOf(t *testing.T, signerID ids.SignerID) int64 {
	t.Helper()

	var issue int64
	require.NoError(t, nd.database.Owner.QueryRow(t.Context(),
		"SELECT issue FROM recovery_keys_seen WHERE signer_id = $1", signerID.UUID()).Scan(&issue))

	return issue
}

// heldWindow is the issues a holder announcing issue still holds: the
// newest ones, at most as many as an announcement may list.
func heldWindow(issue uint64) []uint64 {
	const most = artifacts.MaxHeldRecoveryIssues

	first := uint64(1)
	if issue > most {
		first = issue - most + 1
	}

	held := make([]uint64, 0, most)
	for number := first; number <= issue; number++ {
		held = append(held, number)
	}

	return held
}
