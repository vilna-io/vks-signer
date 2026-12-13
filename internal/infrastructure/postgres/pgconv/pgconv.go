// Package pgconv builds the pgx carriers the generated queries take and
// normalizes the timestamps they return to UTC.
//
// A carrier is built here and nowhere else in the persistence layer: a hand
// written pgtype literal at a call site is how a zero value that means "no
// value" turns into a stored NULL, or the other way round, without anyone
// deciding it. A caller that treats a zero identifier as absent says so in its
// own code and builds the carrier with UUIDZeroIsNull.
package pgconv

import (
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Int8 carries a bigint.
func Int8(value int64) pgtype.Int8 {
	return pgtype.Int8{Int64: value, Valid: true}
}

// Int8Nullable carries a bigint that may be NULL.
func Int8Nullable(value null.Null[int64]) pgtype.Int8 {
	if !value.Valid {
		return pgtype.Int8{Int64: 0, Valid: false}
	}

	return Int8(value.Val)
}

// Text carries a text value.
func Text[T ~string](value T) pgtype.Text {
	return pgtype.Text{String: string(value), Valid: true}
}

// TextNullable carries a text value that may be NULL.
func TextNullable[T ~string](value null.Null[T]) pgtype.Text {
	if !value.Valid {
		return pgtype.Text{String: "", Valid: false}
	}

	return Text(value.Val)
}

// uuidValue is an identifier that converts to its uuid.
type uuidValue interface{ UUID() uuid.UUID }

// UUID carries a uuid.
func UUID(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: true}
}

// UUIDNullable carries an identifier that may be NULL.
func UUIDNullable[T uuidValue](value null.Null[T]) pgtype.UUID {
	if !value.Valid {
		return pgtype.UUID{Bytes: [16]byte{}, Valid: false}
	}

	return UUID(value.Val.UUID())
}

// UUIDZeroIsNull carries a uuid whose zero value means "none": the nil UUID is
// NULL. It is for the columns a domain value leaves empty as the zero
// identifier instead of a null.Null.
func UUIDZeroIsNull(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: value != uuid.Nil}
}

// Timestamptz carries an instant.
func Timestamptz(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value, InfinityModifier: pgtype.Finite, Valid: true}
}

// TimestamptzNullable carries an instant that may be NULL.
func TimestamptzNullable(value null.Null[time.Time]) pgtype.Timestamptz {
	if !value.Valid {
		return pgtype.Timestamptz{Time: time.Time{}, InfinityModifier: pgtype.Finite, Valid: false}
	}

	return Timestamptz(value.Val)
}

// UTC reads a non-NULL timestamptz as an instant in UTC. pgx scans into the
// process's local zone, so every decoded instant passes through here.
func UTC(value pgtype.Timestamptz) time.Time {
	return value.Time.UTC()
}

// UTCNullable reads a timestamptz that may be NULL as an instant in UTC.
func UTCNullable(value pgtype.Timestamptz) null.Null[time.Time] {
	if !value.Valid {
		return null.Null[time.Time]{}
	}

	return null.From(UTC(value))
}
