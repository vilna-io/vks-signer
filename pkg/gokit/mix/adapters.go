package mix

import "fmt"

// ToString returns v.String().
func ToString[T fmt.Stringer](v T) string { return v.String() }

// ToAny returns v as any.
func ToAny[T any](v T) any { return v }

// AsString converts a string-aliased value to plain string.
func AsString[T ~string](v T) string { return string(v) }

// AsInt converts an int-aliased value to plain int.
func AsInt[T ~int](v T) int { return int(v) }

// AsInt64 converts an int64-aliased value to plain int64.
func AsInt64[T ~int64](v T) int64 { return int64(v) }
