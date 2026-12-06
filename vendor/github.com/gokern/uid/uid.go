package uid

import (
	"bytes"
	"database/sql/driver"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
)

// ErrInvalid is returned, wrapped by werr, for text that is not a UUID in the
// form the parser accepts. Match it with errors.Is. The error never contains the
// rejected input.
var ErrInvalid = errors.New("uid: invalid uuid")

// The 8-4-4-4-12 hyphenated form is 36 characters long, with a hyphen after
// each of the first four groups.
const (
	canonicalLen = 36
	hyphen1      = 8
	hyphen2      = 13
	hyphen3      = 18
	hyphen4      = 23
)

// UUID is a UUID distinguished from every other UUID[U] by its tag T. T is
// never instantiated; it exists only so the compiler rejects mixing ids of
// different kinds. The zero value is the nil UUID.
//
// A UUID is comparable with ==, usable as a map key, and 16 bytes wide.
type UUID[T any] uuid.UUID

// New returns a new time-ordered UUIDv7.
func New[T any]() UUID[T] {
	return UUID[T](uuid.Must(uuid.NewV7()))
}

// NewRandom returns a new random UUIDv4 with 122 random bits and no embedded
// timestamp, for opaque or bearer-like tokens.
func NewRandom[T any]() UUID[T] {
	return UUID[T](uuid.New())
}

// FromName returns the UUIDv5 of name in namespace. The same inputs always
// produce the same UUID.
func FromName[T any](namespace uuid.UUID, name string) UUID[T] {
	return UUID[T](uuid.NewSHA1(namespace, []byte(name)))
}

// From tags an existing UUID.
func From[T any](u uuid.UUID) UUID[T] {
	return UUID[T](u)
}

// Parse decodes s in any spelling [uuid.Parse] accepts: hyphenated, plain
// 32 hex digits, urn:uuid: prefixed and brace wrapped, in either case. A
// failure is [ErrInvalid].
func Parse[T any](s string) (UUID[T], error) {
	u, err := uuid.Parse(s)
	if err != nil {
		return UUID[T]{}, werr.Wrap(ErrInvalid)
	}

	return UUID[T](u), nil
}

// ParseCanonical decodes exactly the form [UUID.String] produces: 36
// characters, hyphens at offsets 8, 13, 18 and 23, lowercase hex digits. Any
// other spelling is [ErrInvalid]. The nil UUID parses; rejecting it is the
// caller's decision.
func ParseCanonical[T any](s string) (UUID[T], error) {
	if !isCanonical(s) {
		return UUID[T]{}, werr.Wrap(ErrInvalid)
	}

	u, err := uuid.Parse(s)
	if err != nil {
		return UUID[T]{}, werr.Wrap(ErrInvalid)
	}

	return UUID[T](u), nil
}

func isCanonical(text string) bool {
	if len(text) != canonicalLen {
		return false
	}

	for i := range len(text) {
		switch char := text[i]; i {
		case hyphen1, hyphen2, hyphen3, hyphen4:
			if char != '-' {
				return false
			}
		default:
			if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
				return false
			}
		}
	}

	return true
}

// UUID returns the untagged value, for libraries that take a [uuid.UUID].
func (u UUID[T]) UUID() uuid.UUID {
	return uuid.UUID(u)
}

// String returns the canonical lowercase hyphenated form.
func (u UUID[T]) String() string {
	return uuid.UUID(u).String()
}

// IsZero reports whether u is the nil UUID.
func (u UUID[T]) IsZero() bool {
	return u == UUID[T]{}
}

// Compare orders by byte value, which for UUIDv7 is creation order. It returns
// -1, 0 or +1.
func (u UUID[T]) Compare(other UUID[T]) int {
	return bytes.Compare(u[:], other[:])
}

// MarshalText returns the canonical string. It is what makes encoding/json
// write a string instead of 16 numbers, also for a UUID used as a map key.
func (u UUID[T]) MarshalText() ([]byte, error) {
	return []byte(uuid.UUID(u).String()), nil
}

// UnmarshalText decodes like [Parse]. On failure it returns [ErrInvalid] and
// leaves u unchanged.
func (u *UUID[T]) UnmarshalText(text []byte) error {
	parsed, err := uuid.ParseBytes(text)
	if err != nil {
		return werr.Wrap(ErrInvalid)
	}

	*u = UUID[T](parsed)

	return nil
}

// Value implements [driver.Valuer], writing the canonical string. The nil
// UUID is written as the all-zero string, not as NULL: an absent id is a
// null.Null-style wrapper's job, not this type's.
func (u UUID[T]) Value() (driver.Value, error) {
	return uuid.UUID(u).String(), nil
}

// Scan implements [sql.Scanner]. It accepts a string or a []byte holding the
// text form (as [Parse]) or exactly 16 raw bytes, and a nil source sets the
// nil UUID. Any other source or an undecodable value is [ErrInvalid].
func (u *UUID[T]) Scan(src any) error {
	switch val := src.(type) {
	case nil:
		*u = UUID[T]{}

		return nil
	case string:
		return u.UnmarshalText([]byte(val))
	case []byte:
		if len(val) == len(u) {
			copy(u[:], val)

			return nil
		}

		return u.UnmarshalText(val)
	default:
		return werr.Wrap(ErrInvalid)
	}
}
