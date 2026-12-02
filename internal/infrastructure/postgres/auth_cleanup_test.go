package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The writer owns the user before its credential rows, as ordinary auth does.
// Cleanup must finish while that writer remains uncommitted, including when a
// session delete would cascade into a draft held by a factor-first reset.
func TestAuthCleanupDefersCredentialWriters(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"promotion", "renewal", "factor-first-reset"} {
		for _, releaseBlocked := range []bool{false, true} {
			if mode == "factor-first-reset" && releaseBlocked {
				continue
			}
			name := mode
			if releaseBlocked {
				name += "-release-blocked"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				testDB := newTestDatabase(t)
				ctx := t.Context()
				now := time.Now().UTC().Truncate(time.Microsecond)
				uid, sid, gid := uuid.New(), uuid.New(), uuid.New()
				_, err := testDB.owner.Exec(
					ctx,
					`INSERT INTO auth_users(user_id,login,role,state,password_phc,credentials_version,created_at,updated_at) VALUES($1,'operator','operator','active','phc',1,$2,$2)`,
					uid,
					now,
				)
				require.NoError(t, err)
				expiry := now.Add(time.Hour)
				if mode != "promotion" {
					expiry = now.Add(-time.Minute)
				}
				_, err = testDB.owner.Exec(
					ctx,
					`INSERT INTO auth_sessions VALUES($1,$2,$3,'authenticated',1,$4,$5,$6)`,
					sid,
					make([]byte, 32),
					uid,
					now.Add(-time.Hour),
					now.Add(time.Hour),
					expiry,
				)
				require.NoError(t, err)
				_, err = testDB.owner.Exec(
					ctx,
					`INSERT INTO auth_totp(generation_id,user_id,session_id,kind,ciphertext,expires_at) VALUES($1,$2,$3,'draft','sealed',$4)`,
					gid,
					uid,
					sid,
					now.Add(-time.Second),
				)
				require.NoError(t, err)
				tx, err := testDB.owner.Begin(ctx)
				require.NoError(t, err)
				defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // committed below on success
				_, err = tx.Exec(ctx, `SELECT user_id FROM auth_users WHERE user_id=$1 FOR UPDATE`, uid)
				require.NoError(t, err)
				switch mode {
				case "promotion":
					_, err = tx.Exec(
						ctx,
						`UPDATE auth_totp SET kind='active',session_id=NULL,expires_at=NULL,last_accepted_step=42 WHERE generation_id=$1`,
						gid,
					)
				case "renewal":
					_, err = tx.Exec(
						ctx,
						`UPDATE auth_sessions SET idle_expires_at=expires_at WHERE session_id=$1`,
						sid,
					)
				default:
					_, err = tx.Exec(ctx, `DELETE FROM auth_totp WHERE user_id=$1`, uid)
				}
				require.NoError(t, err)
				cleanupDB := newConcurrentDatabase(t, testDB)
				cleanupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				done := make(chan error, 1)
				go func() {
					done <- postgres.NewManager(cleanupDB).Do(cleanupCtx, func(ctx context.Context) error {
						return postgres.NewAuthRepo(cleanupDB).CleanupExpired(ctx, now, 100)
					})
				}()
				var cleanupErr error
				finished := false
				if releaseBlocked {
					observer, connectErr := pgx.Connect(ctx, testDB.databaseDSN)
					require.NoError(t, connectErr)
					defer observer.Close(context.WithoutCancel(ctx)) //nolint:errcheck // test observer
					require.Eventually(t, func() bool {
						select {
						case cleanupErr = <-done:
							finished = true

							return true
						default:
						}
						var blocked bool
						queryErr := observer.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')`).
							Scan(&blocked)

						return queryErr == nil && blocked
					}, time.Second, time.Millisecond, "cleanup must finish or reach the held row")
				} else {
					cleanupErr = <-done
					finished = true
				}
				require.NoError(t, tx.Commit(ctx))
				if !finished {
					cleanupErr = <-done
				}
				require.NoError(t, cleanupErr, "maintenance must defer a contended user's rows")
				var count int
				if mode == "promotion" {
					require.NoError(
						t,
						testDB.owner.QueryRow(ctx, `SELECT count(*) FROM auth_totp WHERE generation_id=$1 AND kind='active' AND ciphertext='sealed' AND last_accepted_step=42`, gid).
							Scan(&count),
					)
				} else {
					require.NoError(
						t,
						testDB.owner.QueryRow(ctx, `SELECT count(*) FROM auth_sessions WHERE session_id=$1`, sid).
							Scan(&count),
					)
				}
				require.Equal(t, 1, count)
				// Deferred rows are eventually collected after their owner releases them.
				require.NoError(t, postgres.NewManager(cleanupDB).Do(ctx, func(ctx context.Context) error {
					return postgres.NewAuthRepo(cleanupDB).CleanupExpired(ctx, now, 100)
				}))
			})
		}
	}
}
