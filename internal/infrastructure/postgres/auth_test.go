package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// Removing the API-only grants or singleton seed must break runtime startup.
func TestAuthRuntimeGrants(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	api := connectAsRole(t, testDB.adminDSN, testDB.name, apiRole)
	worker := connectAsRole(t, testDB.adminDSN, testDB.name, signerRole)
	for _, table := range []string{"auth_settings", "auth_users", "auth_sessions", "auth_totp"} {
		_, err := api.Exec(t.Context(), "SELECT count(*) FROM "+table)
		require.NoError(t, err)
		_, err = worker.Exec(t.Context(), "SELECT count(*) FROM "+table)
		require.Equal(t, "42501", postgresCode(t, err))
		for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			allowed := privilege == "SELECT" || privilege == "UPDATE" ||
				(privilege == "INSERT" && table != "auth_settings") ||
				(privilege == "DELETE" && (table == "auth_sessions" || table == "auth_totp"))
			require.Equal(t, allowed, hasTablePrivilege(t, testDB.owner, apiRole, table, privilege))
			require.False(t, hasTablePrivilege(t, testDB.owner, signerRole, table, privilege))
		}
		require.False(t, hasTablePrivilege(t, testDB.owner, apiRole, table, "TRUNCATE"))
		for _, statement := range []string{"UPDATE " + table + " SET " + map[string]string{"auth_settings": "id=id", "auth_users": "login=login", "auth_sessions": "flow=flow", "auth_totp": "kind=kind"}[table] + " WHERE false", "DELETE FROM " + table + " WHERE false", "INSERT INTO " + table + " DEFAULT VALUES"} {
			_, denied := worker.Exec(t.Context(), statement)
			require.Equal(t, "42501", postgresCode(t, denied))
		}
	}
	for _, statement := range []string{"INSERT INTO auth_settings DEFAULT VALUES", "DELETE FROM auth_settings WHERE false", "DELETE FROM auth_users WHERE false"} {
		_, denied := api.Exec(t.Context(), statement)
		require.Equal(t, "42501", postgresCode(t, denied))
	}
	uid := uuid.New()
	sid := uuid.New()
	gid := uuid.New()
	now := time.Now().UTC()
	_, allowed := api.Exec(
		t.Context(),
		`INSERT INTO auth_users(user_id,login,role,state,password_phc,credentials_version,created_at,updated_at) VALUES($1,'api-owner','owner','active','phc',1,$2,$2)`,
		uid,
		now,
	)
	require.NoError(t, allowed)
	_, allowed = api.Exec(t.Context(), `UPDATE auth_users SET login='API-owner' WHERE user_id=$1`, uid)
	require.NoError(t, allowed)
	_, allowed = api.Exec(t.Context(), `UPDATE auth_settings SET policy_version=policy_version+1 WHERE id=1`)
	require.NoError(t, allowed)
	_, allowed = api.Exec(
		t.Context(),
		`INSERT INTO auth_sessions VALUES($1,$2,$3,'authenticated',1,$4,$5,$5)`,
		sid,
		make([]byte, 32),
		uid,
		now,
		now.Add(time.Hour),
	)
	require.NoError(t, allowed)
	_, allowed = api.Exec(t.Context(), `UPDATE auth_sessions SET idle_expires_at=expires_at WHERE session_id=$1`, sid)
	require.NoError(t, allowed)
	_, allowed = api.Exec(
		t.Context(),
		`INSERT INTO auth_totp(generation_id,user_id,kind,ciphertext,last_accepted_step) VALUES($1,$2,'active','sealed',-1)`,
		gid,
		uid,
	)
	require.NoError(t, allowed)
	_, allowed = api.Exec(t.Context(), `UPDATE auth_totp SET last_accepted_step=0 WHERE generation_id=$1`, gid)
	require.NoError(t, allowed)
	_, allowed = api.Exec(t.Context(), `DELETE FROM auth_totp WHERE generation_id=$1`, gid)
	require.NoError(t, allowed)
	_, allowed = api.Exec(t.Context(), `DELETE FROM auth_sessions WHERE session_id=$1`, sid)
	require.NoError(t, allowed)
	var state string
	require.NoError(
		t,
		api.QueryRow(t.Context(), "SELECT initialization_state FROM auth_settings WHERE id=1").Scan(&state),
	)
	require.Equal(t, "fresh_pending", state)
	_, err := api.Exec(t.Context(), "SELECT account_id FROM key_material")
	require.Equal(t, "42501", postgresCode(t, err))
}

// These constraints prevent ambiguous owners and credentials surviving deletion.
func TestAuthSchemaLifecycle(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	conn := testDB.owner
	now := time.Now().UTC()
	user := uuid.New()
	other := uuid.New()
	session := uuid.New()
	insertUser := func(id uuid.UUID, login, role, state string) error {
		_, err := conn.Exec(
			t.Context(),
			`INSERT INTO auth_users(user_id,login,role,state,password_phc,temporary_expires_at,credentials_version,created_at,updated_at) VALUES($1,$2,$3,$4,'phc',$5,1,$6,$6)`,
			id,
			login,
			role,
			state,
			now.Add(time.Hour),
			now,
		)

		return err
	}
	require.NoError(t, insertUser(user, "Owner", "owner", "pending"))
	require.Equal(t, "23505", postgresCode(t, insertUser(other, "Other", "owner", "pending")))
	require.Equal(t, "23505", postgresCode(t, insertUser(other, "OWNER", "operator", "pending")))
	require.NoError(t, insertUser(other, "Other", "operator", "pending"))
	_, err := conn.Exec(
		t.Context(),
		`UPDATE auth_users SET state='deleted',password_phc=NULL,temporary_expires_at=NULL WHERE user_id=$1`,
		other,
	)
	require.NoError(t, err)
	require.NoError(t, insertUser(uuid.New(), "OTHER", "operator", "pending"))
	_, err = conn.Exec(t.Context(), `UPDATE auth_users SET temporary_expires_at=NULL WHERE user_id=$1`, user)
	require.Equal(t, "23514", postgresCode(t, err))
	_, err = conn.Exec(t.Context(), `UPDATE auth_users SET password_phc=NULL WHERE user_id=$1`, user)
	require.Equal(t, "23514", postgresCode(t, err))
	_, err = conn.Exec(
		t.Context(),
		`INSERT INTO auth_sessions VALUES($1,$2,$3,'activation_required',1,$4,$5,$5)`,
		session,
		make([]byte, 31),
		user,
		now,
		now.Add(time.Hour),
	)
	require.Equal(t, "23514", postgresCode(t, err))
	_, err = conn.Exec(
		t.Context(),
		`INSERT INTO auth_sessions VALUES($1,$2,$3,'activation_required',1,$4,$5,$5)`,
		session,
		make([]byte, 32),
		user,
		now,
		now.Add(time.Hour),
	)
	require.NoError(t, err)
	draft := func(generation, uid, sid uuid.UUID) error {
		_, queryErr := conn.Exec(
			t.Context(),
			`INSERT INTO auth_totp(generation_id,user_id,session_id,kind,ciphertext,expires_at) VALUES($1,$2,$3,'draft','x',$4)`,
			generation,
			uid,
			sid,
			now.Add(time.Minute),
		)

		return queryErr
	}
	require.Equal(t, "23503", postgresCode(t, draft(uuid.New(), other, session)))
	require.Equal(t, "23503", postgresCode(t, draft(uuid.New(), user, uuid.New())))
	require.NoError(t, draft(uuid.New(), user, session))
	require.Equal(t, "23505", postgresCode(t, draft(uuid.New(), user, session)))
	for i := range 2 {
		_, err = conn.Exec(
			t.Context(),
			`INSERT INTO auth_totp(generation_id,user_id,kind,ciphertext,last_accepted_step) VALUES($1,$2,'active','x',-1)`,
			uuid.New(),
			user,
		)
		if i == 0 {
			require.NoError(t, err)
		} else {
			require.Equal(t, "23505", postgresCode(t, err))
		}
	}
	_, err = conn.Exec(t.Context(), `DELETE FROM auth_sessions WHERE session_id=$1`, session)
	require.NoError(t, err)
	var count int
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT count(*) FROM auth_totp WHERE kind='draft'`).Scan(&count))
	require.Zero(t, count)
	// Dropping just migration 15 preserves every preceding business table.
	pgtest.Migrate(t, "../../../database/postgres/migrations", testDB.databaseDSN, "goto", "14")
	for _, table := range productTables() {
		_, err = conn.Exec(t.Context(), "SELECT count(*) FROM "+table+" LIMIT 0")
		require.NoError(t, err)
	}
}

func TestAuthMigrationMarker(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	conn := testDB.owner
	pgtest.Migrate(t, "../../../database/postgres/migrations", testDB.databaseDSN, "goto", "14")
	id := uuid.New()
	_, err := conn.Exec(
		t.Context(),
		`INSERT INTO signer_identity(singleton,signer_id,party_name,identity_public_key,identity_fingerprint,encryption_public_key,encryption_fingerprint,sealed_identity_key,sealed_encryption_key,created_at,updated_at) VALUES(true,$1,$2,'key',$3,'key',$3,'key','key',$4,$4)`,
		id,
		"urn:vks:signer:"+id.String(),
		hashValue('1'),
		time.Now(),
	)
	require.NoError(t, err)
	pgtest.Migrate(t, "../../../database/postgres/migrations", testDB.databaseDSN, "up")
	var state string
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT initialization_state FROM auth_settings`).Scan(&state))
	require.Equal(t, "legacy_pending", state)
}

func TestAuthLocksAndDeletion(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	uid := ids.NewUserID()
	sid := ids.NewSessionID()
	gid := ids.NewGenerationID()
	user := auth.User{
		ID:                 uid,
		Login:              "Owner",
		Role:               auth.RoleOwner,
		State:              auth.UserStatePending,
		PasswordPHC:        "phc",
		TemporaryExpiresAt: null.From(now.Add(time.Hour)),
		CredentialsVersion: 1,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	session := auth.Session{
		ID:                 sid,
		UserID:             uid,
		State:              auth.SessionStateActivationRequired,
		CredentialsVersion: 1,
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Hour),
		IdleExpiresAt:      now.Add(time.Minute),
	}
	writes := []func(context.Context) error{
		func(txContext context.Context) error {
			_, queryErr := repo.LockSettings(txContext, false)

			return queryErr
		},
		func(txContext context.Context) error {
			_, queryErr := repo.LockUsers(txContext, []auth.UserID{uid})

			return queryErr
		},
		func(txContext context.Context) error {
			_, _, queryErr := repo.LockSession(txContext, sid)

			return queryErr
		},
		func(txContext context.Context) error { return repo.InsertUser(txContext, user) },
		func(txContext context.Context) error { return repo.UpdateUser(txContext, user) },
		func(txContext context.Context) error { return repo.InsertSession(txContext, session) },
		func(txContext context.Context) error { return repo.DeleteSession(txContext, sid) },
		func(txContext context.Context) error { return repo.DeleteUserSessions(txContext, uid) },
		repo.DeleteAllSessions,
		func(txContext context.Context) error { return repo.ReplaceDraft(txContext, auth.TOTP{}) },
		func(txContext context.Context) error { return repo.PutActiveTOTP(txContext, auth.TOTP{}) },
		func(txContext context.Context) error { return repo.DeleteUserTOTP(txContext, uid) },
		repo.DeleteAllTOTP,
		func(txContext context.Context) error { return repo.AdvanceTOTPStep(txContext, gid, 0) },
		func(txContext context.Context) error { return repo.UpdateSettings(txContext, auth.Settings{}) },
		func(txContext context.Context) error { return repo.CleanupExpired(txContext, now, 100) },
		func(txContext context.Context) error {
			return repo.TouchSession(txContext, sid, 1, now, now.Add(time.Minute))
		},
	}
	for _, write := range writes {
		require.Panics(t, func() { _ = write(ctx) }, "a write ran without an open unit")
	}
	require.NoError(t, manager.Do(ctx, func(txContext context.Context) error {
		queryErr := repo.InsertUser(txContext, user)
		if queryErr != nil {
			return queryErr
		}

		return repo.InsertSession(txContext, session)
	}))
	// Late activity cannot shorten idle validity, and cannot extend absolute expiry.
	require.NoError(
		t,
		manager.Do(
			ctx,
			func(txContext context.Context) error {
				return repo.TouchSession(txContext, sid, 1, now, now.Add(2*time.Hour))
			},
		),
	)
	require.NoError(
		t,
		manager.Do(
			ctx,
			func(txContext context.Context) error {
				return repo.TouchSession(txContext, sid, 1, now, now.Add(time.Second))
			},
		),
	)
	before, _, queryErr := repo.GetSessionByVerifier(ctx, session.TokenVerifier)
	require.NoError(t, queryErr)
	require.Equal(t, session.ExpiresAt, before.IdleExpiresAt)
	require.ErrorIs(
		t,
		manager.Do(ctx, func(txContext context.Context) error {
			return repo.TouchSession(txContext, sid, 2, now, now.Add(time.Hour))
		}),
		auth.ErrStateConflict,
	)
	require.ErrorIs(t, manager.Do(ctx, func(txContext context.Context) error {
		return repo.TouchSession(txContext, sid, 1, session.ExpiresAt, session.ExpiresAt)
	}), auth.ErrStateConflict)
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.DeleteSession(txContext, sid) }),
	)
	require.ErrorIs(
		t,
		manager.Do(
			ctx,
			func(txContext context.Context) error {
				return repo.TouchSession(txContext, sid, 1, now, now.Add(time.Minute))
			},
		),
		auth.ErrStateConflict,
	)
	_, found, queryErr := repo.GetSessionByVerifier(ctx, session.TokenVerifier)
	require.NoError(t, queryErr)
	require.False(t, found)
	_, queryErr = testDB.owner.Exec(ctx, "DELETE FROM auth_settings")
	require.NoError(t, queryErr)
	_, queryErr = repo.GetSettings(ctx)
	require.Error(t, queryErr)
}

// Replay consumption must roll back with its containing business operation.
func TestAuthTOTPReplayAndCleanup(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	uid := ids.NewUserID()
	gid := ids.NewGenerationID()
	sid := ids.NewSessionID()
	user := auth.User{
		ID:                 uid,
		Login:              "Operator",
		Role:               auth.RoleOperator,
		State:              auth.UserStateActive,
		PasswordPHC:        "phc",
		CredentialsVersion: 1,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.InsertUser(txContext, user) }),
	)
	conflict := user
	conflict.ID = ids.NewUserID()
	conflict.Login = "OPERATOR"
	require.ErrorIs(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.InsertUser(txContext, conflict) }),
		auth.ErrLoginConflict,
	)
	otherConstraint := manager.Do(
		ctx,
		func(txContext context.Context) error { return repo.InsertUser(txContext, user) },
	)
	require.Error(t, otherConstraint)
	require.NotErrorIs(t, otherConstraint, auth.ErrLoginConflict)

	active := auth.TOTP{
		UserID:           uid,
		GenerationID:     gid,
		Ciphertext:       []byte("sealed"),
		LastAcceptedStep: null.From(int64(-1)),
	}
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.PutActiveTOTP(txContext, active) }),
	)
	require.ErrorIs(t, manager.Do(ctx, func(txContext context.Context) error {
		queryErr := repo.AdvanceTOTPStep(txContext, gid, 10)
		if queryErr != nil {
			return queryErr
		}

		return auth.ErrForbidden
	}), auth.ErrForbidden)
	got, _, queryErr := repo.GetActiveTOTP(ctx, uid)
	require.NoError(t, queryErr)
	require.Equal(t, int64(-1), got.LastAcceptedStep.Val)
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.AdvanceTOTPStep(txContext, gid, 10) }),
	)
	for _, step := range []int64{9, 10} {
		require.ErrorIs(
			t,
			manager.Do(
				ctx,
				func(txContext context.Context) error { return repo.AdvanceTOTPStep(txContext, gid, step) },
			),
			auth.ErrStateConflict,
		)
	}
	session := auth.Session{
		ID:                 sid,
		UserID:             uid,
		State:              auth.SessionStateAuthenticated,
		CredentialsVersion: 1,
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Hour),
		IdleExpiresAt:      now.Add(time.Hour),
	}
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.InsertSession(txContext, session) }),
	)
	draftID := ids.NewGenerationID()
	draft := auth.TOTP{
		GenerationID: draftID,
		UserID:       uid,
		SessionID:    sid,
		Ciphertext:   []byte("draft"),
		ExpiresAt:    null.From(now.Add(time.Minute)),
	}
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.ReplaceDraft(txContext, draft) }),
	)
	replacement := ids.NewGenerationID()
	draft.GenerationID = replacement
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.ReplaceDraft(txContext, draft) }),
	)
	// Promotion preserves this draft generation and its encrypted envelope.
	require.NoError(t, manager.Do(ctx, func(txContext context.Context) error {
		return repo.PutActiveTOTP(
			txContext,
			auth.TOTP{
				GenerationID:     replacement,
				UserID:           uid,
				Ciphertext:       draft.Ciphertext,
				LastAcceptedStep: null.From(int64(11)),
			},
		)
	}))
	promoted, _, promotionErr := repo.GetActiveTOTP(ctx, uid)
	require.NoError(t, promotionErr)
	require.Equal(t, replacement, promoted.GenerationID)
	// Restore a draft for expiry cleanup independently of the active generation.
	replacement = ids.NewGenerationID()
	draft.GenerationID = replacement
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.ReplaceDraft(txContext, draft) }),
	)
	_, found, queryErr := repo.GetDraft(ctx, sid, draftID)
	require.NoError(t, queryErr)
	require.False(t, found)
	otherSid := ids.NewSessionID()
	_, found, queryErr = repo.GetDraft(ctx, otherSid, replacement)
	require.NoError(t, queryErr)
	require.False(t, found)
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error {
			return repo.CleanupExpired(txContext, now.Add(time.Minute), 100)
		}),
	)
	_, found, queryErr = repo.GetDraft(ctx, sid, replacement)
	require.NoError(t, queryErr)
	require.False(t, found)
	still, _, queryErr := repo.GetActiveTOTP(ctx, uid)
	require.NoError(t, queryErr)
	require.Equal(t, promoted.GenerationID, still.GenerationID)
	// A request cannot turn cleanup into an unbounded delete.
	_, queryErr = testDB.owner.Exec(
		ctx,
		`INSERT INTO auth_sessions(session_id,token_verifier,user_id,flow,credentials_version,created_at,expires_at,idle_expires_at) SELECT gen_random_uuid(),sha256(i::text::bytea),$1,'authenticated',1,$2,$3,$3 FROM generate_series(1,105) i`,
		uid.UUID(),
		now.Add(-2*time.Hour),
		now.Add(-time.Hour),
	)
	require.NoError(t, queryErr)
	require.NoError(
		t,
		manager.Do(ctx, func(txContext context.Context) error { return repo.CleanupExpired(txContext, now, 1000) }),
	)
	var count int
	require.NoError(
		t,
		testDB.owner.QueryRow(ctx, "SELECT count(*) FROM auth_sessions WHERE expires_at <= $1", now).Scan(&count),
	)
	require.Equal(t, 5, count)
}

func TestAuthUserPagesIncludeDeletedAndStableTies(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	now := time.Now().UTC().Truncate(time.Microsecond)
	users := make([]auth.User, 3)
	for index := range users {
		id := ids.UserID(testUUID(9000 + index))
		users[index] = auth.User{
			ID:                 id,
			Login:              []string{"Charlie", "Alpha", "Bravo"}[index],
			Role:               auth.RoleOperator,
			State:              auth.UserStateActive,
			PasswordPHC:        "phc",
			CredentialsVersion: 1,
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		if index == 2 {
			users[index].State = auth.UserStateDeleted
			users[index].PasswordPHC = ""
		}
		require.NoError(
			t,
			manager.Do(t.Context(), func(ctx context.Context) error { return repo.InsertUser(ctx, users[index]) }),
		)
	}
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		locked, err := repo.LockUsers(ctx, []auth.UserID{users[2].ID, users[0].ID, users[1].ID})
		require.NoError(t, err)
		require.Equal(t, users, locked)

		return nil
	}))
	rules := paging.Rules[auth.UserOrderBy]{
		MaxLimit:     100,
		DefaultLimit: 20,
		DefaultOrder: auth.UserOrderByCreatedAt,
		AllowedOrder: []auth.UserOrderBy{auth.UserOrderByCreatedAt, auth.UserOrderByLogin},
	}
	for _, order := range []auth.UserOrderBy{auth.UserOrderByCreatedAt, auth.UserOrderByLogin} {
		for _, descending := range []bool{false, true} {
			result := make([]auth.UserID, 0, 3)
			require.NoError(t, manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
				count, err := repo.CountUsers(ctx)
				require.NoError(t, err)
				require.Equal(t, int64(3), count)
				for page := 1; page <= 3; page++ {
					pager, err := rules.New(1, page, string(order), descending)
					require.NoError(t, err)
					rows, err := repo.ListUsers(ctx, pager)
					require.NoError(t, err)
					require.Len(t, rows, 1)
					result = append(result, rows[0].ID)
				}

				return nil
			}))
			expected := []auth.UserID{users[0].ID, users[1].ID, users[2].ID}
			if order == auth.UserOrderByLogin {
				expected = []auth.UserID{users[1].ID, users[2].ID, users[0].ID}
				if descending {
					expected = []auth.UserID{users[0].ID, users[2].ID, users[1].ID}
				}
			}
			require.Equal(t, expected, result)
		}
	}
	found, _, err := repo.GetUserByLogin(t.Context(), "aLpHa")
	require.NoError(t, err)
	require.Equal(t, users[1].ID, found.ID)
	_, present, err := repo.GetUserByLogin(t.Context(), "Bravo")
	require.NoError(t, err)
	require.False(t, present)
	require.ErrorIs(
		t,
		manager.Do(t.Context(), func(ctx context.Context) error { return repo.UpdateUser(ctx, users[2]) }),
		auth.ErrStateConflict,
	)
}
