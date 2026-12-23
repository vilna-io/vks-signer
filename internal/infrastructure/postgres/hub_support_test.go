package postgres_test

import (
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// hub_support is the worker's record of what it announced, what the Hub last
// answered and the latest verified policy. These tests pin the three rules a
// reader relies on: the answer columns describe exactly the last answer, an
// answer never touches the policy, and a policy is never replaced by one that
// is not strictly newer.

func supportRelease(t *testing.T, text string) support.Release {
	t.Helper()

	release, err := support.ParseRelease(text)
	require.NoError(t, err)

	return release
}

func supportAnnouncement(t *testing.T) pairing.Announcement {
	t.Helper()

	capabilities, err := support.NormalizeCapabilities([]string{
		"transaction.sign.v1", "account.dkg.v1", "family.evm.v1",
	})
	require.NoError(t, err)

	return pairing.Announcement{Release: supportRelease(t, "1.4.2"), Capabilities: capabilities}
}

func supportObservedAt() time.Time {
	return time.UnixMilli(1_790_000_000_123).UTC()
}

func admittedAnswer(t *testing.T) pairing.SupportAnswer {
	t.Helper()

	return pairing.SupportAnswer{
		Admission: &pairing.SupportAdmission{
			HubRelease: supportRelease(t, "2.0.1"),
			Status: support.Status{
				State:                support.StateUpdateAvailable,
				LatestRelease:        supportRelease(t, "1.5.0"),
				SupportedUntilUnixMs: 1_800_000_000_000,
				UpdateRequired:       true,
				Reason:               support.ReasonPatchRequired,
				Detail:               "line 1.4 ends in March",
			},
		},
		Refusal:    nil,
		ObservedAt: supportObservedAt(),
	}
}

func refusedAnswer(t *testing.T) pairing.SupportAnswer {
	t.Helper()

	return pairing.SupportAnswer{
		Admission: nil,
		Refusal: &pairing.SupportRefusal{
			MinimumRelease: supportRelease(t, "1.5.0"),
			Reason:         support.ReasonLineExpired,
			Detail:         "line 1.4 ended",
		},
		ObservedAt: supportObservedAt().Add(time.Minute),
	}
}

func supportPolicy(issuedAtUnixMs int64, fill byte) pairing.SupportPolicy {
	return pairing.SupportPolicy{
		Signed: pairing.SignedArtifact{
			Canonical:         []byte{fill, 0x01, 0x02},
			IdentitySignature: []byte{fill, 0x03, 0x04},
		},
		IssuedAtUnixMs: issuedAtUnixMs,
	}
}

func newHubSupportFixture(t *testing.T) (*testDatabase, *postgres.HubSupportRepo, ids.HubID) {
	t.Helper()

	testDB := newTestDatabase(t)
	paired := seedHubPairing(t, postgres.NewHandle(testDB.owner))
	signer := connectAsRole(t, testDB.adminDSN, testDB.name, signerRole)

	return testDB, postgres.NewHubSupportRepo(postgres.NewHandle(signer)), paired.HubID
}

// answerColumns reads the answer columns as stored, so a test sees a column
// a decoder would ignore.
type answerColumns struct {
	HubRelease     *string
	State          string
	LatestRelease  *string
	MinimumRelease *string
	SupportedUntil *int64
	UpdateRequired *bool
	Reason         string
	Detail         string
}

func storedAnswerColumns(t *testing.T, conn *pgx.Conn) answerColumns {
	t.Helper()

	var columns answerColumns
	require.NoError(t, conn.QueryRow(t.Context(), `
		SELECT hub_release, state, latest_release, minimum_release,
		       supported_until_unix_ms, update_required, reason, detail
		FROM hub_support`).Scan(
		&columns.HubRelease, &columns.State, &columns.LatestRelease, &columns.MinimumRelease,
		&columns.SupportedUntil, &columns.UpdateRequired, &columns.Reason, &columns.Detail,
	))

	return columns
}

func TestHubSupportRepo_GetWithoutARowReportsAbsence(t *testing.T) {
	t.Parallel()

	_, repo, _ := newHubSupportFixture(t)

	_, found, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.False(t, found)
}

func TestHubSupportRepo_RecordAnswerStoresAnAdmission(t *testing.T) {
	t.Parallel()

	_, repo, hubID := newHubSupportFixture(t)
	announcement := supportAnnouncement(t)
	answer := admittedAnswer(t)

	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, answer))

	stored, found, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, &pairing.HubSupport{
		HubID:        hubID,
		Announcement: announcement,
		Answer:       answer,
		Policy:       nil,
	}, stored)
}

func TestHubSupportRepo_RefusalAfterAdmissionLeavesOnlyTheRefusal(t *testing.T) {
	t.Parallel()

	testDB, repo, hubID := newHubSupportFixture(t)
	announcement := supportAnnouncement(t)

	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, admittedAnswer(t)))
	refusal := refusedAnswer(t)
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, refusal))

	stored, found, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, refusal, stored.Answer)

	minimum := "1.5.0"
	require.Equal(t, answerColumns{
		HubRelease:     nil,
		State:          "update_required",
		LatestRelease:  nil,
		MinimumRelease: &minimum,
		SupportedUntil: nil,
		UpdateRequired: nil,
		Reason:         "line_expired",
		Detail:         "line 1.4 ended",
	}, storedAnswerColumns(t, testDB.owner), "a refusal must clear every column only an admission carries")
}

func TestHubSupportRepo_AdmissionAfterRefusalLeavesOnlyTheAdmission(t *testing.T) {
	t.Parallel()

	testDB, repo, hubID := newHubSupportFixture(t)
	announcement := supportAnnouncement(t)

	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, refusedAnswer(t)))

	admission := admittedAnswer(t)
	admission.Admission.Status = support.Status{
		State:                support.StateSupported,
		LatestRelease:        supportRelease(t, "1.4.2"),
		SupportedUntilUnixMs: 0,
		UpdateRequired:       false,
		Reason:               support.ReasonNone,
		Detail:               "",
	}
	admission.ObservedAt = supportObservedAt().Add(2 * time.Minute)
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, admission))

	stored, found, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, admission, stored.Answer)

	hubRelease, latest, deadline, pending := "2.0.1", "1.4.2", int64(0), false
	require.Equal(t, answerColumns{
		HubRelease:     &hubRelease,
		State:          "supported",
		LatestRelease:  &latest,
		MinimumRelease: nil,
		SupportedUntil: &deadline,
		UpdateRequired: &pending,
		Reason:         "",
		Detail:         "",
	}, storedAnswerColumns(t, testDB.owner), "an admission must clear the refusal's minimum release")
}

// A Hub's signed artifacts admit a negative deadline and U+0000 in reason or
// detail; neither fits the table as is. The answer is still stored, in a form
// the table holds, so the API never keeps showing the answer before it.
func TestHubSupportRepo_RecordAnswerStoresWhatTheTableCannotHoldAsIs(t *testing.T) {
	t.Parallel()

	_, repo, hubID := newHubSupportFixture(t)
	announcement := supportAnnouncement(t)

	admission := admittedAnswer(t)
	admission.Admission.Status.SupportedUntilUnixMs = -5
	admission.Admission.Status.Reason = "patch\x00required"
	admission.Admission.Status.Detail = "line\x00ends"
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, admission))

	stored, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, int64(0), stored.Answer.Admission.Status.SupportedUntilUnixMs, "a negative deadline is none")
	require.Equal(t, support.Reason("patch\uFFFDrequired"), stored.Answer.Admission.Status.Reason)
	require.Equal(t, "line\uFFFDends", stored.Answer.Admission.Status.Detail)

	// At the byte limit, every NUL tripled: the text is cut back to the
	// limit at a character boundary, never split, never emptied.
	refusal := refusedAnswer(t)
	refusal.Refusal.Reason = support.Reason(strings.Repeat("\x00", support.MaxReasonBytes))
	refusal.Refusal.Detail = strings.Repeat("d\x00", support.MaxDetailBytes/2)
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, refusal))

	stored, _, err = repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, support.Reason(strings.Repeat("\uFFFD", support.MaxReasonBytes/3)), stored.Answer.Refusal.Reason)
	require.LessOrEqual(t, len(stored.Answer.Refusal.Detail), support.MaxDetailBytes)
	require.True(t, utf8.ValidString(stored.Answer.Refusal.Detail))
	require.True(t, strings.HasPrefix(stored.Answer.Refusal.Detail, "d\uFFFDd\uFFFD"))
	require.NotContains(t, stored.Answer.Refusal.Detail, "\x00")
}

// The observation time is kept to the millisecond, the column's unit.
func TestHubSupportRepo_RecordAnswerKeepsObservedAtToTheMillisecond(t *testing.T) {
	t.Parallel()

	_, repo, hubID := newHubSupportFixture(t)

	answer := admittedAnswer(t)
	answer.ObservedAt = supportObservedAt().Add(456 * time.Microsecond)
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, supportAnnouncement(t), answer))

	stored, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, supportObservedAt(), stored.Answer.ObservedAt)
}

func TestHubSupportRepo_RecordAnswerReplacesTheAnnouncement(t *testing.T) {
	t.Parallel()

	_, repo, hubID := newHubSupportFixture(t)

	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, supportAnnouncement(t), admittedAnswer(t)))

	next := pairing.Announcement{Release: supportRelease(t, "0.0.0"), Capabilities: nil}
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, next, admittedAnswer(t)))

	stored, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, next.Release, stored.Announcement.Release)
	require.Empty(t, stored.Announcement.Capabilities)
}

func TestHubSupportRepo_RecordAnswerKeepsThePolicy(t *testing.T) {
	t.Parallel()

	_, repo, hubID := newHubSupportFixture(t)
	announcement := supportAnnouncement(t)

	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, admittedAnswer(t)))
	policy := supportPolicy(1_790_000_000_000, 0xa1)
	wrote, err := repo.RecordPolicy(t.Context(), hubID, policy)
	require.NoError(t, err)
	require.Equal(t, pairing.PolicyRecordStored, wrote)

	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, refusedAnswer(t)))
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, announcement, admittedAnswer(t)))

	stored, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, &policy, stored.Policy, "an answer must leave the stored policy as it was")
}

func TestHubSupportRepo_RecordPolicyWritesOnlyAStrictlyNewerPolicy(t *testing.T) {
	t.Parallel()

	_, repo, hubID := newHubSupportFixture(t)
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, supportAnnouncement(t), admittedAnswer(t)))

	const issued int64 = 1_790_000_000_000

	first := supportPolicy(issued, 0x01)
	wrote, err := repo.RecordPolicy(t.Context(), hubID, first)
	require.NoError(t, err)
	require.Equal(t, pairing.PolicyRecordStored, wrote, "the first policy must be stored")

	for _, attempt := range []struct {
		name   string
		policy pairing.SupportPolicy
	}{
		{"older", supportPolicy(issued-1, 0x02)},
		{"equal", supportPolicy(issued, 0x03)},
	} {
		wrote, err = repo.RecordPolicy(t.Context(), hubID, attempt.policy)
		require.NoError(t, err)
		require.Equal(t, pairing.PolicyRecordNotNewer, wrote, "an %s policy must not be stored", attempt.name)

		stored, _, getErr := repo.Get(t.Context())
		require.NoError(t, getErr)
		require.Equal(t, &first, stored.Policy, "an %s policy replaced the stored one", attempt.name)
	}

	newer := supportPolicy(issued+1, 0x04)
	wrote, err = repo.RecordPolicy(t.Context(), hubID, newer)
	require.NoError(t, err)
	require.Equal(t, pairing.PolicyRecordStored, wrote, "a newer policy must replace the stored one")

	stored, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, &newer, stored.Policy)
}

// The policy is fetched after a handshake outcome has been recorded; with no
// row there is no announcement to keep it beside, and nothing is written.
func TestHubSupportRepo_RecordPolicyWithoutAnAnswerWritesNothing(t *testing.T) {
	t.Parallel()

	_, repo, hubID := newHubSupportFixture(t)

	wrote, err := repo.RecordPolicy(t.Context(), hubID, supportPolicy(1_790_000_000_000, 0x01))
	require.NoError(t, err)
	require.Equal(t, pairing.PolicyRecordUnanswered, wrote, "no answer is recorded, so nothing was written")

	_, found, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.False(t, found)
}

func TestHubSupportRepo_RecordForAnotherHubIsAStorageFailure(t *testing.T) {
	t.Parallel()

	_, repo, _ := newHubSupportFixture(t)
	other := ids.HubID(uuid.Must(uuid.NewV7()))

	err := repo.RecordAnswer(t.Context(), other, supportAnnouncement(t), admittedAnswer(t))
	require.ErrorIs(t, err, errorz.StorageFailure, "a row must belong to the paired Hub")
}

func TestHubSupportRepo_RecordAnswerRefusesAnAnswerOfNeitherKind(t *testing.T) {
	t.Parallel()

	_, repo, hubID := newHubSupportFixture(t)

	neither := pairing.SupportAnswer{Admission: nil, Refusal: nil, ObservedAt: supportObservedAt()}
	require.ErrorIs(t, repo.RecordAnswer(t.Context(), hubID, supportAnnouncement(t), neither), errorz.BackendFailure)

	both := admittedAnswer(t)
	both.Refusal = refusedAnswer(t).Refusal
	require.ErrorIs(t, repo.RecordAnswer(t.Context(), hubID, supportAnnouncement(t), both), errorz.BackendFailure)
}

// A state this build does not name -- a later contract's, or the zero value
// -- is an admission all the same. It is stored as unknown and reads back as
// the zero state; everything else the Hub said is kept.
func TestHubSupportRepo_RecordAnswerStoresAStateThisBuildDoesNotNameAsUnknown(t *testing.T) {
	t.Parallel()

	for name, state := range map[string]support.State{"a later state": 7, "the zero state": 0} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testDB, repo, hubID := newHubSupportFixture(t)

			answer := admittedAnswer(t)
			answer.Admission.Status.State = state
			require.NoError(t, repo.RecordAnswer(t.Context(), hubID, supportAnnouncement(t), answer))

			require.Equal(t, "unknown", storedAnswerColumns(t, testDB.owner).State)

			stored, found, err := repo.Get(t.Context())
			require.NoError(t, err)
			require.True(t, found)

			want := admittedAnswer(t)
			want.Admission.Status.State = 0
			require.Equal(t, want, stored.Answer)
		})
	}
}

// Unpairing removes the support row with the pairing: what one Hub said must
// never be shown as the answer of the next.
func TestHubSupportRowGoesWithThePairing(t *testing.T) {
	t.Parallel()

	testDB, repo, hubID := newHubSupportFixture(t)
	require.NoError(t, repo.RecordAnswer(t.Context(), hubID, supportAnnouncement(t), admittedAnswer(t)))

	_, err := testDB.owner.Exec(t.Context(), "DELETE FROM hub_pairing WHERE hub_id = $1", hubID.UUID())
	require.NoError(t, err)

	_, found, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.False(t, found)
}

// The schema refuses a row a reader could not interpret, whoever writes it.
func TestHubSupportConstraintsRefuseAnInconsistentRow(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	paired := seedHubPairing(t, postgres.NewHandle(testDB.owner))

	insert := func(tx pgx.Tx, columns, values string) error {
		_, err := tx.Exec(t.Context(), `
			INSERT INTO hub_support (
				hub_id, announced_release, announced_capabilities, state, reason, detail,
				observed_at_unix_ms`+columns+`
			) VALUES ($1, '1.4.2', ARRAY['transaction.sign.v1'], `+values+`)`, paired.HubID.UUID())

		return err
	}

	const admitted = `, hub_release, latest_release, supported_until_unix_ms, update_required`

	for _, probe := range []struct {
		name, columns, values, constraint string
	}{
		{
			"a release with a v", admitted,
			`'supported', '', '', 1, 'v2.0.1', '2.0.1', 0, false`, "hub_support_hub_release_check",
		},
		{
			"a release number above 999999", admitted,
			`'supported', '', '', 1, '2.0.1', '1000000.0.0', 0, false`, "hub_support_latest_release_check",
		},
		{
			"an unknown state", admitted,
			`'retired', '', '', 1, '2.0.1', '2.0.1', 0, false`, "hub_support_state_check",
		},
		{
			"an admission without its status", `, hub_release`,
			`'supported', '', '', 1, '2.0.1'`, "hub_support_answer_shape_check",
		},
		{
			"an admission with a minimum release", admitted + `, minimum_release`,
			`'supported', '', '', 1, '2.0.1', '2.0.1', 0, false, '1.5.0'`, "hub_support_answer_shape_check",
		},
		{
			"a refusal with a Hub release", `, minimum_release, hub_release`,
			`'update_required', 'line_expired', '', 1, '1.5.0', '2.0.1'`, "hub_support_answer_shape_check",
		},
		{
			"a refusal without a reason", `, minimum_release`,
			`'update_required', '', '', 1, '1.5.0'`, "hub_support_answer_shape_check",
		},
		{
			"a reason longer than 64 bytes", `, minimum_release`,
			`'update_required', repeat('r', 65), '', 1, '1.5.0'`, "hub_support_reason_check",
		},
		{
			"a detail longer than 256 bytes", `, minimum_release`,
			`'update_required', 'line_expired', repeat('d', 257), 1, '1.5.0'`, "hub_support_detail_check",
		},
		{
			"half a policy", `, minimum_release, policy_bytes`,
			`'update_required', 'line_expired', '', 1, '1.5.0', '\x01'::bytea`, "hub_support_policy_shape_check",
		},
	} {
		err := inRollback(t, testDB.owner, func(tx pgx.Tx) error { return insert(tx, probe.columns, probe.values) })
		require.Equal(t, "23514", postgresCode(t, err), probe.name)
		require.ErrorContains(t, err, probe.constraint, probe.name)
	}

	err := inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		_, execErr := tx.Exec(t.Context(), `
			INSERT INTO hub_support (
				hub_id, announced_release, announced_capabilities, state, reason, detail,
				observed_at_unix_ms, minimum_release
			) VALUES ($1, '1.4.2', array_fill('family.evm.v1'::text, ARRAY[65]),
				'update_required', 'line_expired', '', 1, '1.5.0')`, paired.HubID.UUID())

		return execErr
	})
	require.ErrorContains(t, err, "hub_support_announced_capabilities_check", "more than 64 capabilities")
}

// Migration 000024 adds only hub_support, and its down removes only that.
func TestHubSupportMigrationRoundTrips(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	runTestMigration(t, testDB.databaseDSN, "goto", "24")
	tables := publicTables(t, testDB.owner)
	require.Contains(t, tables, "hub_support")

	runTestMigration(t, testDB.databaseDSN, "down", "1")
	require.Equal(t, slices.DeleteFunc(tables, func(table string) bool { return table == "hub_support" }),
		publicTables(t, testDB.owner), "the down removed more than its own table")

	runTestMigration(t, testDB.databaseDSN, "up")
	require.Contains(t, publicTables(t, testDB.owner), "hub_support")
}
