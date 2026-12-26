package postgres

import (
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The unique indexes this package classifies by name. A name is the only thing
// that tells two unique violations of one statement apart, and a caller that
// matched on the SQLSTATE alone would answer the same refusal for both. Each is
// also the name of the index in its migration, and a test provokes each.
const (
	constraintOneUnfinishedAccountPerVault = "accounts_one_provisioning_per_vault_key"
	constraintAuthUsersLogin               = "auth_users_login"
	constraintTransferAttemptID            = "transfer_tries_attempt_id_key"
	constraintSelfTestQuorum               = "transfer_self_tests_quorum_key"
	constraintSelfTestOneLive              = "transfer_self_tests_one_live_per_try"
)

// The foreign keys this package classifies by name.
const (
	constraintTransferAnswerTry = "transfer_answers_try_fkey"
	constraintRestoredShareTry  = "restored_shares_try_fkey"
	constraintSelfTestTry       = "transfer_self_tests_try_fkey"
)

const (
	uniqueViolationCode     = "23505"
	foreignKeyViolationCode = "23503"
)

// inserted reads the result of an INSERT ... ON CONFLICT DO NOTHING ...
// RETURNING. A returned row is an insert. pgx.ErrNoRows is not absence here: it
// is the conflict the statement swallowed, an answer and not a failure, and
// what the key holds is the caller's to read. Any other failure comes back as
// it is, for the caller to frame: the frame names the repository method.
func inserted(err error) (bool, error) {
	if err == nil {
		return true, nil
	}

	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}

	return false, err
}

// uniqueViolation reports whether err is a unique violation of any index of the
// statement: the answer of an insert into a singleton table that already holds
// its row.
func uniqueViolation(err error) bool {
	postgresError, ok := errors.AsType[*pgconn.PgError](err)

	return ok && postgresError.Code == uniqueViolationCode
}

// constraintViolation reports whether err is a unique violation of one named
// index. It is the one place a constraint name is matched.
func constraintViolation(err error, constraint string) bool {
	postgresError, ok := errors.AsType[*pgconn.PgError](err)

	return ok && postgresError.Code == uniqueViolationCode && postgresError.ConstraintName == constraint
}

// foreignKeyViolation reports whether err is a violation of one named foreign
// key: the row the statement refers to does not exist.
func foreignKeyViolation(err error, constraint string) bool {
	postgresError, ok := errors.AsType[*pgconn.PgError](err)

	return ok && postgresError.Code == foreignKeyViolationCode && postgresError.ConstraintName == constraint
}
