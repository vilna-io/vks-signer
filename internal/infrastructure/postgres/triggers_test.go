package postgres_test

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// versionSchema is a migrated database with the three connections the vault
// version rules are about: the owner that seeds rows, and the two runtime
// roles whose statements the grants and guards admit or refuse.
type versionSchema struct {
	owner  *pgx.Conn
	api    *pgx.Conn
	signer *pgx.Conn
	now    time.Time
}

func newVersionSchema(t *testing.T, testDB *testDatabase) *versionSchema {
	t.Helper()

	return &versionSchema{
		owner:  testDB.owner,
		api:    connectAsRole(t, testDB, apiRole),
		signer: connectAsRole(t, testDB, signerRole),
		now:    time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC),
	}
}

func randomHash(t *testing.T) string {
	t.Helper()

	digest := make([]byte, 32)
	_, err := rand.Read(digest)
	require.NoError(t, err)

	return "sha256:" + hex.EncodeToString(digest)
}

// vault seeds a vaults row in the given state the way the node reaches it: a
// vault is created as invited or joining, a decided or expired one is updated
// from invited, and a joined one is updated from joining once its managers
// accepted a proposal, which the fixture seeds with it.
func (s *versionSchema) vault(t *testing.T, state string) uuid.UUID {
	t.Helper()

	vaultID := uuid.Must(uuid.NewV7())
	created := "invited"

	if state == "joining" || state == "joined" {
		created = "joining"
	}

	_, err := s.owner.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical, received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $5, $5)`,
		vaultID, randomHash(t), created, []byte("first version manifest"), s.now, s.now.Add(time.Hour))
	require.NoError(t, err)

	switch state {
	case "accepted", "rejected":
		_, err = s.owner.Exec(t.Context(), `
			UPDATE vaults
			SET state = $2, decision = $2, decision_artifact_bytes = $3,
			    decision_artifact_hash = $4, decided_at = $5, updated_at = $5
			WHERE vault_id = $1`,
			vaultID, state, []byte("manager decision artifact"), randomHash(t), s.now)
	case "expired":
		_, err = s.owner.Exec(t.Context(), `UPDATE vaults SET state = 'expired' WHERE vault_id = $1`, vaultID)
	case "joined":
		_, invitationID := s.invitedVersion(t, vaultID)
		s.decide(t, invitationID, "accepted")
		_, err = s.owner.Exec(t.Context(),
			`UPDATE vaults SET state = 'joined', final_sequence = 1 WHERE vault_id = $1`, vaultID)
	default:
	}

	require.NoError(t, err)

	return vaultID
}

// version seeds a later version of a vault in the given status, with the
// columns that status requires, and returns its hash.
func (s *versionSchema) version(t *testing.T, vaultID uuid.UUID, sequence int, status string) string {
	t.Helper()

	hash := randomHash(t)

	var cause *string

	var entry []byte

	switch status {
	case "final":
		entry = []byte("final entry")
	case "provisional":
		entry = []byte("provisional entry")
	case "withdrawn":
		cause = new("rejected")
	default:
	}

	_, err := s.owner.Exec(t.Context(), `
		INSERT INTO vault_versions (
			vault_hash, vault_id, sequence, previous_vault_hash, manifest_canonical, status,
			entry_canonical, withdrawal_cause, expires_at, received_at, status_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`,
		hash, vaultID, sequence, randomHash(t), []byte("later version manifest"), status,
		entry, cause, s.now.Add(time.Hour), s.now)
	require.NoError(t, err)

	return hash
}

// invitation seeds the undecided invitation of a stored version.
func (s *versionSchema) invitation(t *testing.T, vaultID uuid.UUID, hash string) uuid.UUID {
	t.Helper()

	invitationID := uuid.Must(uuid.NewV7())
	_, err := s.owner.Exec(t.Context(), `
		INSERT INTO vault_invitations (
			invitation_id, vault_hash, vault_id, expires_at, received_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $5, $5)`,
		invitationID, hash, vaultID, s.now.Add(time.Hour), s.now)
	require.NoError(t, err)

	return invitationID
}

func (s *versionSchema) decide(t *testing.T, invitationID uuid.UUID, decision string) {
	t.Helper()

	_, err := s.owner.Exec(t.Context(), `
		UPDATE vault_invitations
		SET manager_decision = $2, manager_artifact_bytes = $3, manager_artifact_hash = $4,
		    manager_decided_at = $5, updated_at = $5
		WHERE invitation_id = $1`,
		invitationID, decision, []byte("manager decision artifact"), randomHash(t), s.now)
	require.NoError(t, err)
}

func (s *versionSchema) revoke(t *testing.T, invitationID uuid.UUID) {
	t.Helper()

	_, err := s.owner.Exec(t.Context(), `
		UPDATE vault_invitations
		SET revocation_artifact_bytes = $2, revocation_artifact_hash = $3, revoked_at = $4, updated_at = $4
		WHERE invitation_id = $1`,
		invitationID, []byte("manager revocation artifact"), randomHash(t), s.now)
	require.NoError(t, err)
}

func (s *versionSchema) nodeReject(t *testing.T, invitationID uuid.UUID) {
	t.Helper()

	_, err := s.owner.Exec(t.Context(), `
		UPDATE vault_invitations
		SET node_rejection_bytes = $2, node_rejection_hash = $3, node_rejected_at = $4, updated_at = $4
		WHERE invitation_id = $1`,
		invitationID, []byte("node rejection artifact"), randomHash(t), s.now)
	require.NoError(t, err)
}

// invitedVersion seeds a pending version of the vault and its invitation.
func (s *versionSchema) invitedVersion(t *testing.T, vaultID uuid.UUID) (string, uuid.UUID) {
	t.Helper()

	hash := s.version(t, vaultID, 1, "pending")

	return hash, s.invitation(t, vaultID, hash)
}

// The guards' refusals, by the message each raises.
const (
	refusedDelete          = "only an undecided joining vault may be deleted"
	refusedIntoJoining     = "a vault becomes joining only when it is created"
	refusedLeavingJoining  = "a joining vault leaves joining only to become joined"
	refusedIntoJoined      = "a vault becomes joined only from joining"
	refusedLeavingJoined   = "a joined vault stays joined"
	refusedLeavingEnd      = "an accepted, rejected or expired vault keeps its state"
	refusedDecisionRewrite = "the managers' decision on a first version does not change"
	refusedRootChange      = "the first version of a vault is immutable"
	refusedRootEntry       = "the acceptances of a first version are written once"
	refusedSeatTakenBack   = "a seat given up is not taken back"
	refusedFinalDelete     = "a final vault version cannot be deleted"
	refusedTerminalStatus  = "a final or withdrawn vault version keeps its status"
	refusedFinalEntry      = "the entry of a final vault version does not change"
	refusedChainShortened  = "the chain of a vault never shortens"
	refusedDecidedDelete   = "an invitation with a manager decision cannot be deleted"
	refusedManagerRewrite  = "a manager decision on an invitation does not change"
	refusedRevokeRewrite   = "a revocation of an invitation does not change"
	refusedRejectedRewrite = "the node's rejection of an invitation does not change"
)

// requireRefusedBy asserts a check violation and who raised it: a guard's
// message or the name of the constraint.
func requireRefusedBy(t *testing.T, err error, reason string) {
	t.Helper()

	require.Equal(t, "23514", postgresCode(t, err))
	require.ErrorContains(t, err, reason)
}

func execInRollback(t *testing.T, conn *pgx.Conn, statement string, arguments ...any) (int64, error) {
	t.Helper()

	var affected int64

	err := inRollback(t, conn, func(tx pgx.Tx) error {
		tag, err := tx.Exec(t.Context(), statement, arguments...)
		affected = tag.RowsAffected()

		return err
	})

	return affected, err
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestADecidedInvitationCannotBeDeleted(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")

	_, accepted := schema.invitedVersion(t, vaultID)
	schema.decide(t, accepted, "accepted")

	_, rejected := schema.invitedVersion(t, vaultID)
	schema.decide(t, rejected, "rejected")

	_, revoked := schema.invitedVersion(t, vaultID)
	schema.decide(t, revoked, "accepted")
	schema.revoke(t, revoked)

	for name, invitationID := range map[string]uuid.UUID{
		"accepted by the managers": accepted,
		"rejected by the managers": rejected,
		"revoked by the managers":  revoked,
	} {
		for role, conn := range map[string]*pgx.Conn{"signer": schema.signer, "owner": schema.owner} {
			t.Run(name+" as "+role, func(t *testing.T) {
				_, err := execInRollback(t, conn,
					`DELETE FROM vault_invitations WHERE invitation_id = $1`, invitationID)
				requireRefusedBy(t, err, refusedDecidedDelete)
			})
		}
	}
}

// The guard does not read the clock: when a node-rejected invitation may be
// evicted is the eviction statement's rule, so a node-rejected invitation
// whose deadline is still ahead is deletable as far as the trigger goes.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestANodeRejectedInvitationCanBeDeletedStructurally(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")

	_, rejected := schema.invitedVersion(t, vaultID)
	schema.nodeReject(t, rejected)

	_, undecided := schema.invitedVersion(t, vaultID)

	_, expired := schema.invitedVersion(t, vaultID)
	_, err := schema.owner.Exec(t.Context(),
		`UPDATE vault_invitations SET expired_at = $2 WHERE invitation_id = $1`, expired, schema.now)
	require.NoError(t, err)

	for name, invitationID := range map[string]uuid.UUID{
		"rejected by the node, deadline ahead": rejected,
		"undecided":                            undecided,
		"expired without a decision":           expired,
	} {
		t.Run(name, func(t *testing.T) {
			affected, err := execInRollback(t, schema.signer,
				`DELETE FROM vault_invitations WHERE invitation_id = $1`, invitationID)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestAFinalVersionCannotBeDeleted(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")
	final := schema.version(t, vaultID, 1, "final")

	for role, conn := range map[string]*pgx.Conn{"signer": schema.signer, "owner": schema.owner} {
		t.Run("final as "+role, func(t *testing.T) {
			_, err := execInRollback(t, conn, `DELETE FROM vault_versions WHERE vault_hash = $1`, final)
			requireRefusedBy(t, err, refusedFinalDelete)
		})
	}

	for _, status := range []string{"provisional", "pending", "removal_offer", "withdrawn"} {
		hash := schema.version(t, vaultID, 2, status)
		t.Run(status+" as signer", func(t *testing.T) {
			affected, err := execInRollback(t, schema.signer, `DELETE FROM vault_versions WHERE vault_hash = $1`, hash)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}
}

// final and withdrawn are terminal statuses, and a final version's entry is
// the one it was made final with, whoever writes: the signer's grants and the
// owner alike. A version that is neither moves as before.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestATerminalVersionKeepsItsStatusAndAFinalOneItsEntry(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")
	final := schema.version(t, vaultID, 1, "final")
	withdrawn := schema.version(t, vaultID, 2, "withdrawn")
	pending := schema.version(t, vaultID, 2, "pending")

	moves := map[string]struct {
		hash, statement string
		arguments       []any
	}{
		"a final version withdrawn": {final, `UPDATE vault_versions
			SET status = 'withdrawn', withdrawal_cause = 'rejected', entry_canonical = NULL WHERE vault_hash = $1`, nil},
		"a withdrawn version pending": {withdrawn, `UPDATE vault_versions
			SET status = 'pending', withdrawal_cause = NULL WHERE vault_hash = $1`, nil},
		"a withdrawn version final": {withdrawn, `UPDATE vault_versions
			SET status = 'final', withdrawal_cause = NULL, entry_canonical = $2 WHERE vault_hash = $1`,
			[]any{[]byte("another entry")}},
	}

	for name, move := range moves {
		for role, conn := range map[string]*pgx.Conn{"signer": schema.signer, "owner": schema.owner} {
			t.Run(name+" as "+role, func(t *testing.T) {
				_, err := execInRollback(t, conn, move.statement, append([]any{move.hash}, move.arguments...)...)
				requireRefusedBy(t, err, refusedTerminalStatus)
			})
		}
	}

	for role, conn := range map[string]*pgx.Conn{"signer": schema.signer, "owner": schema.owner} {
		t.Run("a final entry rewritten as "+role, func(t *testing.T) {
			_, err := execInRollback(t, conn,
				`UPDATE vault_versions SET entry_canonical = $2 WHERE vault_hash = $1`, final, []byte("another entry"))
			requireRefusedBy(t, err, refusedFinalEntry)
		})
	}

	t.Run("an undecided version is made final", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer, `UPDATE vault_versions
			SET status = 'final', entry_canonical = $2, status_at = $3 WHERE vault_hash = $1`,
			pending, []byte("final entry"), schema.now)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// A vault's chain only grows: its final sequence never goes back, whoever
// writes it.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestAVaultChainNeverShortens(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")
	_, err := schema.owner.Exec(t.Context(), `UPDATE vaults SET final_sequence = 2 WHERE vault_id = $1`, vaultID)
	require.NoError(t, err)

	for role, conn := range map[string]*pgx.Conn{"signer": schema.signer, "owner": schema.owner} {
		t.Run("shortened as "+role, func(t *testing.T) {
			_, err := execInRollback(t, conn, `UPDATE vaults SET final_sequence = 1 WHERE vault_id = $1`, vaultID)
			requireRefusedBy(t, err, refusedChainShortened)
		})
	}

	t.Run("grown by the signer", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET final_sequence = 3 WHERE vault_id = $1`, vaultID)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

func TestAVersionWithADecidedInvitationCannotBeDeleted(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")
	hash, invitationID := schema.invitedVersion(t, vaultID)
	schema.decide(t, invitationID, "accepted")

	_, err := execInRollback(t, schema.signer, `DELETE FROM vault_versions WHERE vault_hash = $1`, hash)
	require.Equal(t, "23001", postgresCode(t, err), "the invitation's foreign key keeps its version")
	require.ErrorContains(t, err, "vault_invitations_version_fkey")
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestOnlyAnUndecidedJoiningVaultCanBeDeleted(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))

	joiningAccepted := schema.vault(t, "joining")
	_, accepted := schema.invitedVersion(t, joiningAccepted)
	schema.decide(t, accepted, "accepted")

	joiningRejected := schema.vault(t, "joining")
	_, rejected := schema.invitedVersion(t, joiningRejected)
	schema.decide(t, rejected, "rejected")

	for name, vaultID := range map[string]uuid.UUID{
		"accepted":                          schema.vault(t, "accepted"),
		"rejected":                          schema.vault(t, "rejected"),
		"invited":                           schema.vault(t, "invited"),
		"expired":                           schema.vault(t, "expired"),
		"joined":                            schema.vault(t, "joined"),
		"joining with an accepted proposal": joiningAccepted,
		"joining with a rejected proposal":  joiningRejected,
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, `DELETE FROM vaults WHERE vault_id = $1`, vaultID)
			requireRefusedBy(t, err, refusedDelete)
		})
	}

	t.Run("undecided joining is deleted", func(t *testing.T) {
		vaultID := schema.vault(t, "joining")
		affected, err := execInRollback(t, schema.signer, `DELETE FROM vaults WHERE vault_id = $1`, vaultID)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})

	t.Run("joining with only the node's rejection is deleted with its proposal", func(t *testing.T) {
		vaultID := schema.vault(t, "joining")
		provisional := schema.version(t, vaultID, 1, "provisional")
		hash, invitationID := schema.invitedVersion(t, vaultID)
		schema.nodeReject(t, invitationID)

		err := inRollback(t, schema.signer, func(tx pgx.Tx) error {
			for _, statement := range []struct {
				sql string
				arg any
			}{
				{`DELETE FROM vault_invitations WHERE invitation_id = $1`, invitationID},
				{`DELETE FROM vault_versions WHERE vault_hash = $1`, hash},
				{`DELETE FROM vault_versions WHERE vault_hash = $1`, provisional},
				{`DELETE FROM vaults WHERE vault_id = $1`, vaultID},
			} {
				tag, err := tx.Exec(t.Context(), statement.sql, statement.arg)
				if err != nil {
					return err
				}

				require.Equal(t, int64(1), tag.RowsAffected(), statement.sql)
			}

			return nil
		})
		require.NoError(t, err)
	})
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestNoVaultMovesIntoJoining(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))

	for _, state := range []string{"invited", "expired", "joined"} {
		vaultID := schema.vault(t, state)
		t.Run(state, func(t *testing.T) {
			_, err := execInRollback(t, schema.signer,
				`UPDATE vaults SET state = 'joining', updated_at = $2 WHERE vault_id = $1`, vaultID, schema.now)
			requireRefusedBy(t, err, refusedIntoJoining)
		})
	}

	t.Run("accepted, through the API's decision columns", func(t *testing.T) {
		vaultID := schema.vault(t, "accepted")
		_, err := execInRollback(t, schema.api, `
			UPDATE vaults
			SET state = 'joining', decision = NULL, decision_artifact_bytes = NULL,
			    decision_artifact_hash = NULL, decided_at = NULL, updated_at = $2
			WHERE vault_id = $1`, vaultID, schema.now)
		requireRefusedBy(t, err, refusedIntoJoining)
	})
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestAJoinedVaultStaysJoined(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "joined")

	t.Run("the signer cannot expire it", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET state = 'expired', updated_at = $2 WHERE vault_id = $1`, vaultID, schema.now)
		requireRefusedBy(t, err, refusedLeavingJoined)
	})

	t.Run("the API cannot decide it", func(t *testing.T) {
		_, err := execInRollback(t, schema.api, `
			UPDATE vaults
			SET state = 'rejected', decision = 'rejected',
			    decision_artifact_bytes = $2, decision_artifact_hash = $3, decided_at = $4, updated_at = $4
			WHERE vault_id = $1`, vaultID, []byte("manager decision artifact"), randomHash(t), schema.now)
		requireRefusedBy(t, err, refusedLeavingJoined)
	})

	t.Run("it may be touched and stay joined", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET final_sequence = 2, updated_at = $2 WHERE vault_id = $1`, vaultID, schema.now)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// The managers' decision on a first version is written once: a vault that
// was accepted, rejected or expired keeps its state, and the decision it
// carries keeps its values, whatever the API writes over it.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestADecidedFirstVersionStaysDecided(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))

	decide := `
		UPDATE vaults
		SET state = $2, decision = $2, decision_artifact_bytes = $3, decision_artifact_hash = $4,
		    decided_at = $5, updated_at = $5
		WHERE vault_id = $1`

	for _, move := range []struct{ from, to string }{
		{"accepted", "rejected"},
		{"rejected", "accepted"},
		{"expired", "accepted"},
	} {
		vaultID := schema.vault(t, move.from)
		t.Run(move.from+" to "+move.to+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.api, decide,
				vaultID, move.to, []byte("another decision artifact"), randomHash(t), schema.now.Add(time.Minute))
			requireRefusedBy(t, err, refusedLeavingEnd)
		})
	}

	expired := schema.vault(t, "expired")

	t.Run("expired to invited is refused as the signer", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET state = 'invited', updated_at = $2 WHERE vault_id = $1`,
			expired, schema.now.Add(time.Minute))
		requireRefusedBy(t, err, refusedLeavingEnd)
	})

	accepted := schema.vault(t, "accepted")

	t.Run("the artifact of an accepted vault cannot be rewritten", func(t *testing.T) {
		_, err := execInRollback(t, schema.api,
			`UPDATE vaults SET decision_artifact_bytes = $2, decision_artifact_hash = $3 WHERE vault_id = $1`,
			accepted, []byte("another decision artifact"), randomHash(t))
		requireRefusedBy(t, err, refusedDecisionRewrite)
	})

	t.Run("an accepted vault may be touched and keep its decision", func(t *testing.T) {
		affected, err := execInRollback(t, schema.api,
			`UPDATE vaults SET updated_at = $2 WHERE vault_id = $1`, accepted, schema.now.Add(time.Minute))
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestTheFirstVersionIsImmutable(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))

	accepted := schema.vault(t, "accepted")
	decidedJoining := schema.vault(t, "joining")
	_, invitationID := schema.invitedVersion(t, decidedJoining)
	schema.decide(t, invitationID, "accepted")

	undecidedJoining := schema.vault(t, "joining")
	_, rejectedByNode := schema.invitedVersion(t, undecidedJoining)
	schema.nodeReject(t, rejectedByNode)

	rootChanges := map[string]func() []any{
		"vault_hash":         func() []any { return []any{randomHash(t)} },
		"manifest_canonical": func() []any { return []any{[]byte("another first version")} },
		"received_at":        func() []any { return []any{schema.now.Add(-time.Minute)} },
		"expires_at":         func() []any { return []any{schema.now.Add(2 * time.Hour)} },
	}

	for column, value := range rootChanges {
		statement := `UPDATE vaults SET ` + pgx.Identifier{column}.Sanitize() + ` = $2 WHERE vault_id = $1`

		t.Run(column+" of an accepted vault", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, statement, append([]any{accepted}, value()...)...)
			requireRefusedBy(t, err, refusedRootChange)
		})
		t.Run(column+" of an accepted vault, as the owner", func(t *testing.T) {
			_, err := execInRollback(t, schema.owner, statement, append([]any{accepted}, value()...)...)
			requireRefusedBy(t, err, refusedRootChange)
		})
		t.Run(column+" of a joining vault whose managers accepted a proposal", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, statement, append([]any{decidedJoining}, value()...)...)
			requireRefusedBy(t, err, refusedRootChange)
		})
		t.Run(column+" of an undecided joining vault", func(t *testing.T) {
			affected, err := execInRollback(t, schema.signer, statement, append([]any{undecidedJoining}, value()...)...)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}

	t.Run("a root change while the vault becomes joined", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET state = 'joined', final_sequence = 1, vault_hash = $2 WHERE vault_id = $1`,
			decidedJoining, randomHash(t))
		requireRefusedBy(t, err, refusedRootChange)
	})

	t.Run("the same vault becomes joined with its first version kept", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET state = 'joined', final_sequence = 1 WHERE vault_id = $1`, decidedJoining)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// The acceptances of a first version are written once: the column goes from
// empty to a value and keeps it, whoever writes. Only an undecided joining
// row, which may take another first version, changes it together with that
// first version, and never alone. The API cannot write it at all.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestTheRootEntryIsWrittenOnce(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	first, second := []byte("first root entry"), []byte("another root entry")

	withEntry := func(t *testing.T, state string) uuid.UUID {
		t.Helper()

		vaultID := schema.vault(t, state)
		affected, err := schema.signer.Exec(t.Context(),
			`UPDATE vaults SET root_entry_canonical = $2 WHERE vault_id = $1`, vaultID, first)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected.RowsAffected())

		return vaultID
	}

	setEntry := `UPDATE vaults SET root_entry_canonical = $2 WHERE vault_id = $1`

	for _, state := range []string{"invited", "accepted", "joining", "joined"} {
		t.Run("empty to a value on "+state, func(t *testing.T) {
			affected, err := execInRollback(t, schema.signer, setEntry, schema.vault(t, state), first)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}

	accepted := withEntry(t, "accepted")

	t.Run("the same value again", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer, setEntry, accepted, first)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})

	for _, conn := range []struct {
		name string
		conn *pgx.Conn
	}{{"the signer", schema.signer}, {"the owner", schema.owner}} {
		t.Run(conn.name+" cannot write another value", func(t *testing.T) {
			_, err := execInRollback(t, conn.conn, setEntry, accepted, second)
			requireRefusedBy(t, err, refusedRootEntry)
		})
		t.Run(conn.name+" cannot empty it", func(t *testing.T) {
			_, err := execInRollback(t, conn.conn, setEntry, accepted, nil)
			requireRefusedBy(t, err, refusedRootEntry)
		})
	}

	t.Run("the API cannot write it", func(t *testing.T) {
		_, err := execInRollback(t, schema.api, setEntry, schema.vault(t, "accepted"), first)
		require.Equal(t, "42501", postgresCode(t, err))
	})

	undecided := withEntry(t, "joining")
	withRoot := `UPDATE vaults SET vault_hash = $2, manifest_canonical = $3, root_entry_canonical = $4 WHERE vault_id = $1`

	t.Run("an undecided joining row changes it with its first version", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer, withRoot,
			undecided, randomHash(t), []byte("another first version"), second)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})

	t.Run("an undecided joining row empties it with its first version", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer, withRoot,
			undecided, randomHash(t), []byte("another first version"), nil)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})

	t.Run("an undecided joining row does not change it alone", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer, setEntry, undecided, second)
		requireRefusedBy(t, err, refusedRootEntry)
	})

	decided := withEntry(t, "joining")
	_, invitationID := schema.invitedVersion(t, decided)
	schema.decide(t, invitationID, "accepted")

	t.Run("a decided joining row keeps it with its first version", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer, withRoot,
			decided, randomHash(t), []byte("another first version"), second)
		requireRefusedBy(t, err, refusedRootChange)
	})

	t.Run("the signer inserts a joining row with it", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer, `
			INSERT INTO vaults (
				vault_id, vault_hash, state, manifest_canonical, root_entry_canonical,
				received_at, expires_at, created_at, updated_at
			) VALUES ($1, $2, 'joining', $3, $4, $5, $6, $5, $5)`,
			uuid.Must(uuid.NewV7()), randomHash(t), []byte("first version manifest"), first,
			schema.now, schema.now.Add(time.Hour))
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})

	t.Run("an empty value is refused", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer, setEntry, schema.vault(t, "accepted"), []byte{})
		requireRefusedBy(t, err, "vaults_root_entry_canonical_check")
	})
}

// A vault this node joins as a newcomer exists only through a proposal its
// managers accepted: the signer process, which talks to the Hub, cannot make
// one up, and nothing else reaches joined.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestAVaultIsJoinedOnlyThroughAnAcceptedProposal(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))

	toJoined := `UPDATE vaults SET state = 'joined', final_sequence = 1, updated_at = $2 WHERE vault_id = $1`

	for _, state := range []string{"invited", "expired"} {
		vaultID := schema.vault(t, state)
		t.Run(state+" to joined is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, toJoined, vaultID, schema.now)
			requireRefusedBy(t, err, refusedIntoJoined)
		})
	}

	accepted := schema.vault(t, "accepted")
	t.Run("accepted to joined is refused", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer, toJoined, accepted, schema.now)
		requireRefusedBy(t, err, refusedIntoJoined)
		_, err = execInRollback(t, schema.api, `
			UPDATE vaults
			SET state = 'joined', decision = NULL, decision_artifact_bytes = NULL,
			    decision_artifact_hash = NULL, decided_at = NULL, updated_at = $2
			WHERE vault_id = $1`, accepted, schema.now)
		requireRefusedBy(t, err, refusedIntoJoined)
	})

	withInvitation := func(t *testing.T, outcome string) uuid.UUID {
		t.Helper()

		vaultID := schema.vault(t, "joining")
		if outcome == "none" {
			return vaultID
		}

		_, invitationID := schema.invitedVersion(t, vaultID)

		switch outcome {
		case "accepted", "rejected":
			schema.decide(t, invitationID, outcome)
		case "revoked":
			schema.decide(t, invitationID, "accepted")
			schema.revoke(t, invitationID)
		case "node-rejected":
			schema.nodeReject(t, invitationID)
		default:
		}

		return vaultID
	}

	for _, outcome := range []string{"none", "pending", "rejected", "node-rejected", "revoked"} {
		vaultID := withInvitation(t, outcome)
		t.Run("joining to joined with invitation "+outcome+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, toJoined, vaultID, schema.now)
			requireRefusedBy(t, err, refusedIntoJoined)
		})
	}

	acceptedProposal := withInvitation(t, "accepted")

	// The API holds UPDATE on state but not on final_sequence, and a joined
	// vault has a later version as its current final one.
	t.Run("the API cannot make a vault joined", func(t *testing.T) {
		_, err := execInRollback(t, schema.api,
			`UPDATE vaults SET state = 'joined', updated_at = $2 WHERE vault_id = $1`, acceptedProposal, schema.now)
		requireRefusedBy(t, err, "vaults_joined_sequence_check")
	})

	t.Run("the signer cannot make it joined without a later final version", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET state = 'joined', updated_at = $2 WHERE vault_id = $1`, acceptedProposal, schema.now)
		requireRefusedBy(t, err, "vaults_joined_sequence_check")
	})

	t.Run("joining to joined with an accepted invitation is admitted", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer, toJoined, acceptedProposal, schema.now)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// A joining vault is a newcomer's record of a proposal, never a first version
// it was invited to, so it leaves joining only to become joined.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestAJoiningVaultLeavesJoiningOnlyToBecomeJoined(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "joining")

	for _, state := range []string{"invited", "expired"} {
		t.Run("to "+state+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer,
				`UPDATE vaults SET state = $2 WHERE vault_id = $1`, vaultID, state)
			requireRefusedBy(t, err, refusedLeavingJoining)
		})
	}

	for _, state := range []string{"accepted", "rejected"} {
		t.Run("to "+state+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.api, `
				UPDATE vaults
				SET state = $2, decision = $2, decision_artifact_bytes = $3,
				    decision_artifact_hash = $4, decided_at = $5, updated_at = $5
				WHERE vault_id = $1`,
				vaultID, state, []byte("manager decision artifact"), randomHash(t), schema.now)
			requireRefusedBy(t, err, refusedLeavingJoining)
		})
	}

	t.Run("staying joining is admitted", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET updated_at = $2 WHERE vault_id = $1`, vaultID, schema.now)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// The guard does not run on insert, so that a data-only restore by the
// table owner admits rows as they were stored. The signer's insert is held
// by its column grants and the constraints instead: it names neither
// final_sequence nor any decision column, so it can create an invitation or
// a joining record and nothing decided.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestTheSignerCreatesOnlyUndecidedVaults(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))

	insert := func(t *testing.T, state string) (int64, error) {
		t.Helper()

		return execInRollback(t, schema.signer, `
			INSERT INTO vaults (
				vault_id, vault_hash, state, manifest_canonical, received_at, expires_at, created_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, $5, $5)`,
			uuid.Must(uuid.NewV7()), randomHash(t), state, []byte("first version manifest"),
			schema.now, schema.now.Add(time.Hour))
	}

	for state, constraint := range map[string]string{
		"joined":   "vaults_joined_sequence_check",
		"accepted": "vaults_lifecycle_shape_check",
		"rejected": "vaults_lifecycle_shape_check",
	} {
		t.Run(state+" is refused", func(t *testing.T) {
			_, err := insert(t, state)
			requireRefusedBy(t, err, constraint)
		})
	}

	t.Run("naming final_sequence is refused", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer, `
			INSERT INTO vaults (
				vault_id, vault_hash, state, manifest_canonical, final_sequence,
				received_at, expires_at, created_at, updated_at
			) VALUES ($1, $2, 'joined', $3, 1, $4, $4, $4, $4)`,
			uuid.Must(uuid.NewV7()), randomHash(t), []byte("first version manifest"), schema.now)
		require.Equal(t, "42501", postgresCode(t, err))
	})

	for _, state := range []string{"invited", "joining"} {
		t.Run(state+" is admitted", func(t *testing.T) {
			affected, err := insert(t, state)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}
}

// A data-only restore inserts every row as it was stored, decided ones
// included; under the table owner the schema admits them.
func TestADataOnlyRestoreByTheOwnerAdmitsDecidedVaults(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))

	err := inRollback(t, schema.owner, func(tx pgx.Tx) error {
		accepted, joined := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
		for _, row := range []struct {
			id            uuid.UUID
			state         string
			finalSequence int
			decision      *string
		}{
			{accepted, "accepted", 1, new("accepted")},
			{joined, "joined", 1, nil},
		} {
			var artifactHash *string

			var artifact []byte

			var decidedAt *time.Time

			if row.decision != nil {
				artifactHash, decidedAt = new(randomHash(t)), new(schema.now)
				artifact = []byte("manager decision artifact")
			}

			_, err := tx.Exec(t.Context(), `
				INSERT INTO vaults (
					vault_id, vault_hash, state, manifest_canonical, decision,
					decision_artifact_bytes, decision_artifact_hash, decided_at, final_sequence,
					received_at, expires_at, created_at, updated_at
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $10, $10)`,
				row.id, randomHash(t), row.state, []byte("first version manifest"), row.decision,
				artifact, artifactHash, decidedAt, row.finalSequence, schema.now, schema.now.Add(time.Hour),
			)
			if err != nil {
				return err
			}

			hash := randomHash(t)
			_, err = tx.Exec(t.Context(), `
				INSERT INTO vault_versions (
					vault_hash, vault_id, sequence, previous_vault_hash, manifest_canonical, status,
					entry_canonical, expires_at, received_at, status_at
				) VALUES ($1, $2, 1, $3, $4, 'final', $5, $6, $7, $7)`,
				hash, row.id, randomHash(t), []byte("later manifest"), []byte("final entry"),
				schema.now.Add(time.Hour), schema.now,
			)
			if err != nil {
				return err
			}

			_, err = tx.Exec(t.Context(), `
				INSERT INTO vault_invitations (
					invitation_id, vault_hash, vault_id, manager_decision, manager_artifact_bytes,
					manager_artifact_hash, manager_decided_at, expires_at, received_at, created_at, updated_at
				) VALUES ($1, $2, $3, 'accepted', $4, $5, $6, $7, $6, $6, $6)`,
				uuid.Must(uuid.NewV7()), hash, row.id, []byte("manager decision artifact"), randomHash(t),
				schema.now, schema.now.Add(time.Hour),
			)
			if err != nil {
				return err
			}
		}

		return nil
	})
	require.NoError(t, err)
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestTheInvitationStateIsDerived(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")

	type columns struct {
		managerDecision      *string
		managerBytes         []byte
		managerHash          *string
		managerAt            *time.Time
		nodeBytes            []byte
		nodeHash             *string
		nodeAt               *time.Time
		revocationBytes      []byte
		revocationHash       *string
		revokedAt, expiredAt *time.Time
		expiryNotice         []byte
		expiryNoticeAt       *time.Time
	}

	manager := func(decision string) columns {
		return columns{
			managerDecision: new(decision), managerBytes: []byte("manager artifact"),
			managerHash: new(randomHash(t)), managerAt: new(schema.now),
		}
	}
	node := func(cols columns) columns {
		cols.nodeBytes, cols.nodeHash, cols.nodeAt = []byte("node rejection"), new(randomHash(t)), new(schema.now)

		return cols
	}
	revoked := func(cols columns) columns {
		cols.revocationBytes, cols.revocationHash = []byte("revocation"), new(randomHash(t))
		cols.revokedAt = new(schema.now)

		return cols
	}
	expired := func(cols columns) columns {
		cols.expiredAt = new(schema.now)

		return cols
	}
	noticed := func(cols columns) columns {
		cols.expiryNotice, cols.expiryNoticeAt = []byte("expiry notice"), new(schema.now)

		return cols
	}
	halfManager := manager("accepted")
	halfManager.managerHash = nil
	halfNode := node(columns{})
	halfNode.nodeBytes = nil

	insert := func(t *testing.T, cols columns) (string, error) {
		t.Helper()

		hash := schema.version(t, vaultID, 1, "pending")

		var state string

		err := inRollback(t, schema.owner, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `
				INSERT INTO vault_invitations (
					invitation_id, vault_hash, vault_id,
					manager_decision, manager_artifact_bytes, manager_artifact_hash, manager_decided_at,
					node_rejection_bytes, node_rejection_hash, node_rejected_at,
					revocation_artifact_bytes, revocation_artifact_hash, revoked_at,
					expired_at, expiry_notice_canonical, expiry_notice_at,
					expires_at, received_at, created_at, updated_at
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $18, $18)
				RETURNING state`,
				uuid.Must(uuid.NewV7()), hash, vaultID,
				cols.managerDecision, cols.managerBytes, cols.managerHash, cols.managerAt,
				cols.nodeBytes, cols.nodeHash, cols.nodeAt,
				cols.revocationBytes, cols.revocationHash, cols.revokedAt,
				cols.expiredAt, cols.expiryNotice, cols.expiryNoticeAt,
				schema.now.Add(time.Hour), schema.now).Scan(&state)
		})

		return state, err
	}

	for _, tc := range []struct {
		name    string
		columns columns
		state   string
	}{
		{"nothing decided", columns{}, "pending"},
		{"an expiry notice alone", noticed(columns{}), "pending"},
		{"the deadline passed", expired(columns{}), "expired"},
		{"the deadline passed and the notice came", noticed(expired(columns{})), "expired"},
		{"the managers accepted", manager("accepted"), "accepted"},
		{"the managers accepted, then revoked", revoked(manager("accepted")), "accepted"},
		{"the managers rejected", manager("rejected"), "rejected"},
		{"the node rejected", node(columns{}), "rejected"},
		{"the managers accepted and the notice came", noticed(manager("accepted")), "accepted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, err := insert(t, tc.columns)
			require.NoError(t, err)
			require.Equal(t, tc.state, state)
		})
	}

	for _, tc := range []struct {
		name       string
		columns    columns
		constraint string
	}{
		{"a manager decision and the node's rejection", node(manager("rejected")), "vault_invitations_one_decision_check"},
		{"a revocation without an acceptance", revoked(manager("rejected")), "vault_invitations_revocation_shape_check"},
		{"a revocation without any decision", revoked(columns{}), "vault_invitations_revocation_shape_check"},
		{"expired with a manager decision", expired(manager("accepted")), "vault_invitations_expired_shape_check"},
		{"expired with the node's rejection", expired(node(columns{})), "vault_invitations_expired_shape_check"},
		{"a manager decision without its artifact hash", halfManager, "vault_invitations_manager_shape_check"},
		{"the node's rejection without its bytes", halfNode, "vault_invitations_node_shape_check"},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			_, err := insert(t, tc.columns)
			requireRefusedBy(t, err, tc.constraint)
		})
	}
}

func TestOneFinalVersionPerDepth(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")
	schema.version(t, vaultID, 1, "final")

	insert := func(t *testing.T, vaultID uuid.UUID, status string) error {
		t.Helper()

		var entry []byte
		if status == "final" {
			entry = []byte("final entry")
		}

		_, err := execInRollback(t, schema.owner, `
			INSERT INTO vault_versions (
				vault_hash, vault_id, sequence, previous_vault_hash, manifest_canonical, status,
				entry_canonical, expires_at, received_at, status_at
			) VALUES ($1, $2, 1, $3, $4, $5, $6, $7, $8, $8)`,
			randomHash(t), vaultID, randomHash(t), []byte("sibling manifest"), status, entry,
			schema.now.Add(time.Hour), schema.now)

		return err
	}

	require.Equal(t, "23505", postgresCode(t, insert(t, vaultID, "final")), "a second final version at one depth")
	require.NoError(t, insert(t, vaultID, "pending"), "a sibling that is not final")
	require.NoError(t, insert(t, schema.vault(t, "accepted"), "final"), "the same depth of another vault")
}

// The vaults constraints the new columns and states carry, each made to
// refuse what it is for under the role that writes the column.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestTheVaultConstraintsRefuseWhatTheyClaim(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	accepted := schema.vault(t, "accepted")
	invited := schema.vault(t, "invited")
	joining := schema.vault(t, "joining")

	setSequence := `UPDATE vaults SET final_sequence = $2 WHERE vault_id = $1`

	t.Run("a chain longer than a lineage", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer, setSequence, accepted, 64)
		requireRefusedBy(t, err, "vaults_final_sequence_check")

		affected, err := execInRollback(t, schema.signer, setSequence, accepted, 63)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})

	for name, vaultID := range map[string]uuid.UUID{"an invited vault": invited, "a joining vault": joining} {
		t.Run("a later final version on "+name, func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, setSequence, vaultID, 1)
			requireRefusedBy(t, err, "vaults_final_sequence_shape_check")
		})
	}

	t.Run("a manager decision on a joining vault", func(t *testing.T) {
		_, err := execInRollback(t, schema.api, `
			UPDATE vaults
			SET decision = 'accepted', decision_artifact_bytes = $2,
			    decision_artifact_hash = $3, decided_at = $4, updated_at = $4
			WHERE vault_id = $1`, joining, []byte("manager decision artifact"), randomHash(t), schema.now)
		requireRefusedBy(t, err, "vaults_lifecycle_shape_check")
	})

	t.Run("a manager decision on an invited vault is admitted", func(t *testing.T) {
		affected, err := execInRollback(t, schema.api, `
			UPDATE vaults
			SET state = 'accepted', decision = 'accepted', decision_artifact_bytes = $2,
			    decision_artifact_hash = $3, decided_at = $4, updated_at = $4
			WHERE vault_id = $1`, invited, []byte("manager decision artifact"), randomHash(t), schema.now)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestTheVersionConstraintsRefuseWhatTheyClaim(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")

	insert := func(t *testing.T, sequence int, status string, entry []byte, cause *string) error {
		t.Helper()

		_, err := execInRollback(t, schema.signer, `
			INSERT INTO vault_versions (
				vault_hash, vault_id, sequence, previous_vault_hash, manifest_canonical, status,
				entry_canonical, withdrawal_cause, expires_at, received_at, status_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`,
			randomHash(t), vaultID, sequence, randomHash(t), []byte("later manifest"), status,
			entry, cause, schema.now.Add(time.Hour), schema.now)

		return err
	}

	entry := []byte("signed entry")

	for _, tc := range []struct {
		name       string
		sequence   int
		status     string
		entry      []byte
		cause      *string
		constraint string
	}{
		{"a sequence of 0", 0, "pending", nil, nil, "vault_versions_sequence_check"},
		{"a sequence of 64", 64, "pending", nil, nil, "vault_versions_sequence_check"},
		{"a final version without its entry", 1, "final", nil, nil, "vault_versions_shape_check"},
		{"a pending version with an entry", 1, "pending", entry, nil, "vault_versions_shape_check"},
		{"a withdrawn version without its cause", 1, "withdrawn", nil, nil, "vault_versions_shape_check"},
		{"a pending version with a withdrawal cause", 1, "pending", nil, new("rejected"), "vault_versions_shape_check"},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			requireRefusedBy(t, insert(t, tc.sequence, tc.status, tc.entry, tc.cause), tc.constraint)
		})
	}

	for _, tc := range []struct {
		name     string
		sequence int
		status   string
		entry    []byte
		cause    *string
	}{
		{"pending at 1", 1, "pending", nil, nil},
		{"final at 63", 63, "final", entry, nil},
		{"provisional", 2, "provisional", entry, nil},
		{"withdrawn", 2, "withdrawn", nil, new("sibling_final")},
	} {
		t.Run(tc.name+" is admitted", func(t *testing.T) {
			require.NoError(t, insert(t, tc.sequence, tc.status, tc.entry, tc.cause))
		})
	}
}

// Every hash column of the later-version and vault memory tables holds the
// hash form the rest of the schema uses, under a constraint named after it.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestEveryNewHashColumnHoldsTheHashFormat(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")
	stored := schema.version(t, vaultID, 1, "pending")
	uninvited := schema.version(t, vaultID, 1, "pending")
	now := schema.now

	manager := map[string]any{
		"manager_decision": "accepted", "manager_artifact_bytes": []byte("a"),
		"manager_artifact_hash": randomHash(t), "manager_decided_at": now,
	}
	rows := map[string]func() map[string]any{
		"vault_versions": func() map[string]any {
			return map[string]any{
				"vault_hash": randomHash(t), "vault_id": vaultID, "sequence": 1,
				"previous_vault_hash": randomHash(t), "manifest_canonical": []byte("m"), "status": "provisional",
				"entry_canonical": []byte("e"),
				"expires_at":      now, "received_at": now, "status_at": now,
			}
		},
		"vault_invitations": func() map[string]any {
			row := map[string]any{
				"invitation_id": uuid.Must(uuid.NewV7()), "vault_hash": uninvited, "vault_id": vaultID,
				"expires_at": now, "received_at": now, "created_at": now, "updated_at": now,
				"revocation_artifact_bytes": []byte("r"), "revocation_artifact_hash": randomHash(t), "revoked_at": now,
			}
			maps.Copy(row, manager)

			return row
		},
		"vault_known_participants": func() map[string]any {
			return map[string]any{
				"vault_id": vaultID, "signer_id": uuid.Must(uuid.NewV7()), "identity_fingerprint": randomHash(t),
				"encryption_fingerprint": randomHash(t), "seat": "s", "origin": "accepted_proposal",
				"source_vault_hash": randomHash(t), "previous_vault_hash": randomHash(t), "recorded_at": now,
			}
		},
		"vault_removed_participants": func() map[string]any {
			return map[string]any{
				"vault_id": vaultID, "signer_id": uuid.Must(uuid.NewV7()), "identity_fingerprint": randomHash(t),
				"encryption_fingerprint": randomHash(t), "removed_by_vault_hash": randomHash(t), "recorded_at": now,
			}
		},
		"vault_conflicts": func() map[string]any {
			return map[string]any{
				"vault_id": vaultID, "own_vault_hash": randomHash(t), "conflicting_vault_hash": randomHash(t),
				"own_entry_canonical": []byte("o"), "conflicting_entry_canonical": []byte("c"), "recorded_at": now,
			}
		},
		"vault_removal_records": func() map[string]any {
			return map[string]any{
				"vault_id": vaultID, "previous_vault_hash": randomHash(t), "removing_vault_hash": stored,
				"recorded_at": now,
			}
		},
		"vault_pending_lineages": func() map[string]any {
			return map[string]any{
				"vault_id": uuid.Must(uuid.NewV7()), "last_vault_hash": randomHash(t),
				"lineage_canonical": []byte("l"), "received_at": now,
			}
		},
	}
	hashColumns := map[string][]string{
		"vault_versions":    {"vault_hash", "previous_vault_hash"},
		"vault_invitations": {"vault_hash", "manager_artifact_hash", "revocation_artifact_hash"},
		"vault_known_participants": {
			"identity_fingerprint", "encryption_fingerprint", "source_vault_hash", "previous_vault_hash",
		},
		"vault_removed_participants": {"identity_fingerprint", "encryption_fingerprint", "removed_by_vault_hash"},
		"vault_conflicts":            {"own_vault_hash", "conflicting_vault_hash"},
		"vault_removal_records":      {"previous_vault_hash", "removing_vault_hash"},
		"vault_pending_lineages":     {"last_vault_hash"},
	}

	insert := func(t *testing.T, table string, row map[string]any) error {
		t.Helper()

		columns := make([]string, 0, len(row))
		for column := range row {
			columns = append(columns, column)
		}

		slices.Sort(columns)

		placeholders := make([]string, len(columns))
		values := make([]any, len(columns))

		for index, column := range columns {
			placeholders[index] = fmt.Sprintf("$%d", index+1)
			values[index] = row[column]
		}

		_, err := execInRollback(t, schema.owner, fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
			table, strings.Join(columns, ", "), strings.Join(placeholders, ", ")), values...)

		return err
	}

	for table, columns := range hashColumns {
		t.Run(table+" admits well-formed hashes", func(t *testing.T) {
			require.NoError(t, insert(t, table, rows[table]()))
		})

		for _, column := range columns {
			t.Run(table+"."+column+" refuses a malformed hash", func(t *testing.T) {
				row := rows[table]()
				row[column] = "sha256:" + strings.Repeat("0", 63)
				requireRefusedBy(t, insert(t, table, row), table+"_"+column+"_check")
			})
		}
	}

	t.Run("vault_invitations.node_rejection_hash refuses a malformed hash", func(t *testing.T) {
		row := rows["vault_invitations"]()
		for _, column := range []string{
			"manager_decision", "manager_artifact_bytes", "manager_artifact_hash", "manager_decided_at",
			"revocation_artifact_bytes", "revocation_artifact_hash", "revoked_at",
		} {
			delete(row, column)
		}

		row["node_rejection_bytes"], row["node_rejected_at"] = []byte("n"), now
		row["node_rejection_hash"] = randomHash(t)
		require.NoError(t, insert(t, "vault_invitations", row))

		row["node_rejection_hash"] = "md5:" + strings.Repeat("0", 32)
		requireRefusedBy(t, insert(t, "vault_invitations", row), "vault_invitations_node_rejection_hash_check")
	})
}

// A seat given up is not taken back.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestASeatGivenUpIsNotTakenBack(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	member := schema.vault(t, "accepted")
	replaced := schema.vault(t, "accepted")
	_, err := schema.owner.Exec(t.Context(),
		`UPDATE vaults SET membership = 'replaced' WHERE vault_id = $1`, replaced)
	require.NoError(t, err)

	setMembership := `UPDATE vaults SET membership = $2 WHERE vault_id = $1`

	t.Run("a member gives up its seat", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer, setMembership, member, "replaced")
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})

	t.Run("a replaced node is not made a member again", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer, setMembership, replaced, "member")
		requireRefusedBy(t, err, refusedSeatTakenBack)
	})

	t.Run("writing replaced again is admitted", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer, setMembership, replaced, "replaced")
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// Each decision on an invitation is written once, under the role that owns
// it: a later statement may write the same values again and nothing else.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestEachInvitationDecisionIsWrittenOnce(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	vaultID := schema.vault(t, "accepted")

	_, pending := schema.invitedVersion(t, vaultID)
	_, accepted := schema.invitedVersion(t, vaultID)
	schema.decide(t, accepted, "accepted")

	_, revoked := schema.invitedVersion(t, vaultID)
	schema.decide(t, revoked, "accepted")
	schema.revoke(t, revoked)

	_, rejected := schema.invitedVersion(t, vaultID)
	schema.nodeReject(t, rejected)

	_, nodePending := schema.invitedVersion(t, vaultID)

	for _, tc := range []struct {
		name      string
		conn      *pgx.Conn
		statement string
		arguments []any
		refusedBy string
	}{
		{
			name: "the managers decide a pending invitation", conn: schema.api,
			statement: `UPDATE vault_invitations SET manager_decision = 'accepted', manager_artifact_bytes = $2,
				manager_artifact_hash = $3, manager_decided_at = $4 WHERE invitation_id = $1`,
			arguments: []any{pending, []byte("artifact"), randomHash(t), schema.now},
		},
		{
			name: "the managers change their decision", conn: schema.api,
			statement: `UPDATE vault_invitations SET manager_decision = 'rejected' WHERE invitation_id = $1`,
			arguments: []any{accepted}, refusedBy: refusedManagerRewrite,
		},
		{
			name: "the managers replace their decision artifact", conn: schema.api,
			statement: `UPDATE vault_invitations SET manager_artifact_hash = $2 WHERE invitation_id = $1`,
			arguments: []any{accepted, randomHash(t)}, refusedBy: refusedManagerRewrite,
		},
		{
			name: "the managers write their decision again", conn: schema.api,
			statement: `UPDATE vault_invitations SET manager_decision = manager_decision,
				manager_artifact_bytes = manager_artifact_bytes, manager_artifact_hash = manager_artifact_hash,
				manager_decided_at = manager_decided_at, updated_at = $2 WHERE invitation_id = $1`,
			arguments: []any{accepted, schema.now},
		},
		{
			name: "the managers revoke an acceptance", conn: schema.api,
			statement: `UPDATE vault_invitations SET revocation_artifact_bytes = $2, revocation_artifact_hash = $3,
				revoked_at = $4 WHERE invitation_id = $1`,
			arguments: []any{accepted, []byte("revocation"), randomHash(t), schema.now},
		},
		{
			name: "the managers move their revocation", conn: schema.api,
			statement: `UPDATE vault_invitations SET revoked_at = $2 WHERE invitation_id = $1`,
			arguments: []any{revoked, schema.now.Add(time.Minute)}, refusedBy: refusedRevokeRewrite,
		},
		{
			name: "the managers write their revocation again", conn: schema.api,
			statement: `UPDATE vault_invitations SET revoked_at = revoked_at,
				revocation_artifact_hash = revocation_artifact_hash WHERE invitation_id = $1`,
			arguments: []any{revoked},
		},
		{
			name: "the node rejects a pending invitation", conn: schema.signer,
			statement: `UPDATE vault_invitations SET node_rejection_bytes = $2, node_rejection_hash = $3,
				node_rejected_at = $4 WHERE invitation_id = $1`,
			arguments: []any{nodePending, []byte("rejection"), randomHash(t), schema.now},
		},
		{
			name: "the node replaces its rejection", conn: schema.signer,
			statement: `UPDATE vault_invitations SET node_rejection_hash = $2 WHERE invitation_id = $1`,
			arguments: []any{rejected, randomHash(t)}, refusedBy: refusedRejectedRewrite,
		},
		{
			name: "the node withdraws its rejection", conn: schema.signer,
			statement: `UPDATE vault_invitations SET node_rejection_bytes = NULL, node_rejection_hash = NULL,
				node_rejected_at = NULL WHERE invitation_id = $1`,
			arguments: []any{rejected}, refusedBy: refusedRejectedRewrite,
		},
		{
			name: "the node writes its rejection again", conn: schema.signer,
			statement: `UPDATE vault_invitations SET node_rejected_at = node_rejected_at,
				updated_at = $2 WHERE invitation_id = $1`,
			arguments: []any{rejected, schema.now},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			affected, err := execInRollback(t, tc.conn, tc.statement, tc.arguments...)
			if tc.refusedBy != "" {
				requireRefusedBy(t, err, tc.refusedBy)

				return
			}

			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}
}

// A row that refers to a version names the version's own vault: the pair is
// the foreign key, so a version of one vault is never filed under another.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestRowsReferToAVersionOfTheirOwnVault(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabaseOnShared(t))
	own := schema.vault(t, "accepted")
	other := schema.vault(t, "accepted")
	hash := schema.version(t, own, 1, "pending")

	invitation := `INSERT INTO vault_invitations (
			invitation_id, vault_hash, vault_id, expires_at, received_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $5, $5)`
	removal := `INSERT INTO vault_removal_records (vault_id, previous_vault_hash, removing_vault_hash, recorded_at)
		VALUES ($1, $2, $3, $4)`

	for _, tc := range []struct {
		name       string
		conn       *pgx.Conn
		statement  string
		arguments  func(vaultID uuid.UUID) []any
		constraint string
	}{
		{
			name: "the signer's invitation", conn: schema.signer, statement: invitation,
			arguments: func(vaultID uuid.UUID) []any {
				return []any{uuid.Must(uuid.NewV7()), hash, vaultID, schema.now.Add(time.Hour), schema.now}
			},
			constraint: "vault_invitations_version_fkey",
		},
		{
			name: "the API's removal record", conn: schema.api, statement: removal,
			arguments: func(vaultID uuid.UUID) []any {
				return []any{vaultID, randomHash(t), hash, schema.now}
			},
			constraint: "vault_removal_records_version_fkey",
		},
	} {
		t.Run(tc.name+" under another vault is refused", func(t *testing.T) {
			_, err := execInRollback(t, tc.conn, tc.statement, tc.arguments(other)...)
			require.Equal(t, "23503", postgresCode(t, err))
			require.ErrorContains(t, err, tc.constraint)
		})

		t.Run(tc.name+" under its own vault is admitted", func(t *testing.T) {
			affected, err := execInRollback(t, tc.conn, tc.statement, tc.arguments(own)...)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}
}
