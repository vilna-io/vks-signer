package postgres_test

import (
	"crypto/rand"
	"encoding/hex"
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

func newVersionSchema(t *testing.T) *versionSchema {
	t.Helper()

	testDB := newTestDatabase(t)

	return &versionSchema{
		owner:  testDB.owner,
		api:    connectAsRole(t, testDB.adminDSN, testDB.name, apiRole),
		signer: connectAsRole(t, testDB.adminDSN, testDB.name, signerRole),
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
			SET state = $2, decision = $2, decision_source = 'manager', decision_artifact_bytes = $3,
			    decision_artifact_hash = $4, decided_at = $5, updated_at = $5
			WHERE vault_id = $1`,
			vaultID, state, []byte("manager decision artifact"), randomHash(t), s.now)
	case "expired":
		_, err = s.owner.Exec(t.Context(), `UPDATE vaults SET state = 'expired' WHERE vault_id = $1`, vaultID)
	case "joined":
		_, invitationID := s.invitedVersion(t, vaultID)
		s.decide(t, invitationID, "accepted")
		_, err = s.owner.Exec(t.Context(), `UPDATE vaults SET state = 'joined' WHERE vault_id = $1`, vaultID)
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

	var boundTo, cause *string

	var entry []byte

	switch status {
	case "final":
		entry = []byte("final entry")
	case "provisional":
		entry = []byte("provisional entry")
		boundTo = new(randomHash(t))
	case "withdrawn":
		cause = new("rejected")
	default:
	}

	_, err := s.owner.Exec(t.Context(), `
		INSERT INTO vault_versions (
			vault_hash, vault_id, sequence, previous_vault_hash, manifest_canonical, status,
			bound_to_hash, entry_canonical, withdrawal_cause, expires_at, received_at, status_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)`,
		hash, vaultID, sequence, randomHash(t), []byte("later version manifest"), status,
		boundTo, entry, cause, s.now.Add(time.Hour), s.now)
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

	schema := newVersionSchema(t)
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
				require.Equal(t, "23514", postgresCode(t, err))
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

	schema := newVersionSchema(t)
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

	schema := newVersionSchema(t)
	vaultID := schema.vault(t, "accepted")
	final := schema.version(t, vaultID, 1, "final")

	for role, conn := range map[string]*pgx.Conn{"signer": schema.signer, "owner": schema.owner} {
		t.Run("final as "+role, func(t *testing.T) {
			_, err := execInRollback(t, conn, `DELETE FROM vault_versions WHERE vault_hash = $1`, final)
			require.Equal(t, "23514", postgresCode(t, err))
		})
	}

	for _, status := range []string{"provisional", "pending", "expired_only", "removal_offer", "withdrawn"} {
		hash := schema.version(t, vaultID, 2, status)
		t.Run(status+" as signer", func(t *testing.T) {
			affected, err := execInRollback(t, schema.signer, `DELETE FROM vault_versions WHERE vault_hash = $1`, hash)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}
}

func TestAVersionWithADecidedInvitationCannotBeDeleted(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)
	vaultID := schema.vault(t, "accepted")
	hash, invitationID := schema.invitedVersion(t, vaultID)
	schema.decide(t, invitationID, "accepted")

	_, err := execInRollback(t, schema.signer, `DELETE FROM vault_versions WHERE vault_hash = $1`, hash)
	require.Equal(t, "23001", postgresCode(t, err), "the invitation's foreign key keeps its version")
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestOnlyAnUndecidedJoiningVaultCanBeDeleted(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)

	joiningAccepted := schema.vault(t, "joining")
	_, accepted := schema.invitedVersion(t, joiningAccepted)
	schema.decide(t, accepted, "accepted")

	for name, vaultID := range map[string]uuid.UUID{
		"accepted":                          schema.vault(t, "accepted"),
		"rejected":                          schema.vault(t, "rejected"),
		"invited":                           schema.vault(t, "invited"),
		"expired":                           schema.vault(t, "expired"),
		"joined":                            schema.vault(t, "joined"),
		"joining with an accepted proposal": joiningAccepted,
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, `DELETE FROM vaults WHERE vault_id = $1`, vaultID)
			require.Equal(t, "23514", postgresCode(t, err))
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

	schema := newVersionSchema(t)

	for _, state := range []string{"invited", "expired", "joined"} {
		vaultID := schema.vault(t, state)
		t.Run(state, func(t *testing.T) {
			_, err := execInRollback(t, schema.signer,
				`UPDATE vaults SET state = 'joining', updated_at = $2 WHERE vault_id = $1`, vaultID, schema.now)
			require.Equal(t, "23514", postgresCode(t, err))
		})
	}

	t.Run("accepted, through the API's decision columns", func(t *testing.T) {
		vaultID := schema.vault(t, "accepted")
		_, err := execInRollback(t, schema.api, `
			UPDATE vaults
			SET state = 'joining', decision = NULL, decision_source = NULL, decision_artifact_bytes = NULL,
			    decision_artifact_hash = NULL, decided_at = NULL, updated_at = $2
			WHERE vault_id = $1`, vaultID, schema.now)
		require.Equal(t, "23514", postgresCode(t, err))
	})
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestAJoinedVaultStaysJoined(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)
	vaultID := schema.vault(t, "joined")

	t.Run("the signer cannot expire it", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET state = 'expired', updated_at = $2 WHERE vault_id = $1`, vaultID, schema.now)
		require.Equal(t, "23514", postgresCode(t, err))
	})

	t.Run("the API cannot decide it", func(t *testing.T) {
		_, err := execInRollback(t, schema.api, `
			UPDATE vaults
			SET state = 'rejected', decision = 'rejected', decision_source = 'manager',
			    decision_artifact_bytes = $2, decision_artifact_hash = $3, decided_at = $4, updated_at = $4
			WHERE vault_id = $1`, vaultID, []byte("manager decision artifact"), randomHash(t), schema.now)
		require.Equal(t, "23514", postgresCode(t, err))
	})

	t.Run("it may be touched and stay joined", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET final_sequence = 2, updated_at = $2 WHERE vault_id = $1`, vaultID, schema.now)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestTheFirstVersionIsImmutable(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)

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
			require.Equal(t, "23514", postgresCode(t, err))
		})
		t.Run(column+" of an accepted vault, as the owner", func(t *testing.T) {
			_, err := execInRollback(t, schema.owner, statement, append([]any{accepted}, value()...)...)
			require.Equal(t, "23514", postgresCode(t, err))
		})
		t.Run(column+" of a joining vault whose managers accepted a proposal", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, statement, append([]any{decidedJoining}, value()...)...)
			require.Equal(t, "23514", postgresCode(t, err))
		})
		t.Run(column+" of an undecided joining vault", func(t *testing.T) {
			affected, err := execInRollback(t, schema.signer, statement, append([]any{undecidedJoining}, value()...)...)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}

	t.Run("a root change while the vault becomes joined", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET state = 'joined', vault_hash = $2 WHERE vault_id = $1`,
			decidedJoining, randomHash(t))
		require.Equal(t, "23514", postgresCode(t, err))
	})

	t.Run("the same vault becomes joined with its first version kept", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET state = 'joined', final_sequence = 1 WHERE vault_id = $1`, decidedJoining)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// A vault this node joins as a newcomer exists only through a proposal its
// managers accepted: the signer process, which talks to the Hub, cannot make
// one up, and nothing else reaches joined.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestAVaultIsJoinedOnlyThroughAnAcceptedProposal(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)

	toJoined := `UPDATE vaults SET state = 'joined', updated_at = $2 WHERE vault_id = $1`

	for _, state := range []string{"invited", "expired"} {
		vaultID := schema.vault(t, state)
		t.Run(state+" to joined is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, toJoined, vaultID, schema.now)
			require.Equal(t, "23514", postgresCode(t, err))
		})
	}

	accepted := schema.vault(t, "accepted")
	t.Run("accepted to joined is refused", func(t *testing.T) {
		_, err := execInRollback(t, schema.signer, toJoined, accepted, schema.now)
		require.Equal(t, "23514", postgresCode(t, err), "signer")
		_, err = execInRollback(t, schema.api, `
			UPDATE vaults
			SET state = 'joined', decision = NULL, decision_source = NULL, decision_artifact_bytes = NULL,
			    decision_artifact_hash = NULL, decided_at = NULL, updated_at = $2
			WHERE vault_id = $1`, accepted, schema.now)
		require.Equal(t, "23514", postgresCode(t, err), "API")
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
		case "node-rejected":
			schema.nodeReject(t, invitationID)
		default:
		}

		return vaultID
	}

	for _, outcome := range []string{"none", "pending", "rejected", "node-rejected"} {
		vaultID := withInvitation(t, outcome)
		t.Run("joining to joined with invitation "+outcome+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer, toJoined, vaultID, schema.now)
			require.Equal(t, "23514", postgresCode(t, err))
		})
	}

	acceptedProposal := withInvitation(t, "accepted")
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

	schema := newVersionSchema(t)
	vaultID := schema.vault(t, "joining")

	for _, state := range []string{"invited", "expired"} {
		t.Run("to "+state+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.signer,
				`UPDATE vaults SET state = $2 WHERE vault_id = $1`, vaultID, state)
			require.Equal(t, "23514", postgresCode(t, err))
		})
	}

	for _, state := range []string{"accepted", "rejected"} {
		t.Run("to "+state+" is refused", func(t *testing.T) {
			_, err := execInRollback(t, schema.api, `
				UPDATE vaults
				SET state = $2, decision = $2, decision_source = 'manager', decision_artifact_bytes = $3,
				    decision_artifact_hash = $4, decided_at = $5, updated_at = $5
				WHERE vault_id = $1`,
				vaultID, state, []byte("manager decision artifact"), randomHash(t), schema.now)
			require.Equal(t, "23514", postgresCode(t, err))
		})
	}

	t.Run("staying joining is admitted", func(t *testing.T) {
		affected, err := execInRollback(t, schema.signer,
			`UPDATE vaults SET updated_at = $2 WHERE vault_id = $1`, vaultID, schema.now)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// A vault is created as an invitation to its first version or as a
// newcomer's joining record; every other state is reached by an update that
// records how. The signer role holds INSERT on state, so the guard is what
// refuses the rest.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestAVaultIsCreatedOnlyAsInvitedOrJoining(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)

	insert := func(t *testing.T, conn *pgx.Conn, state string) (int64, error) {
		t.Helper()

		return execInRollback(t, conn, `
			INSERT INTO vaults (
				vault_id, vault_hash, state, manifest_canonical, received_at, expires_at, created_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, $5, $5)`,
			uuid.Must(uuid.NewV7()), randomHash(t), state, []byte("first version manifest"),
			schema.now, schema.now.Add(time.Hour))
	}

	for _, state := range []string{"joined", "accepted", "rejected", "expired"} {
		t.Run(state+" is refused", func(t *testing.T) {
			// The guard runs before the CHECKs, so the refusal is its own.
			for role, conn := range map[string]*pgx.Conn{"signer": schema.signer, "owner": schema.owner} {
				_, err := insert(t, conn, state)
				require.Equal(t, "23514", postgresCode(t, err), role)
				require.ErrorContains(t, err, "a vault is created only as invited or joining", role)
			}
		})
	}

	for _, state := range []string{"invited", "joining"} {
		t.Run(state+" is admitted", func(t *testing.T) {
			affected, err := insert(t, schema.signer, state)
			require.NoError(t, err)
			require.Equal(t, int64(1), affected)
		})
	}
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestTheInvitationStateIsDerived(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)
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
		name    string
		columns columns
	}{
		{"a manager decision and the node's rejection", node(manager("rejected"))},
		{"a revocation without an acceptance", revoked(manager("rejected"))},
		{"a revocation without any decision", revoked(columns{})},
		{"expired with a manager decision", expired(manager("accepted"))},
		{"expired with the node's rejection", expired(node(columns{}))},
		{"a manager decision without its artifact hash", halfManager},
		{"the node's rejection without its bytes", halfNode},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			_, err := insert(t, tc.columns)
			require.Equal(t, "23514", postgresCode(t, err))
		})
	}
}

func TestOneFinalVersionPerDepth(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)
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
