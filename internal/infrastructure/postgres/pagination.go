package postgres

import "math"

func postgresInt32(value uint64) int32 {
	if value > math.MaxInt32 {
		return math.MaxInt32
	}

	return int32(value)
}

func postgresInt64(value uint64) int64 {
	if value > math.MaxInt64 {
		return math.MaxInt64
	}

	return int64(value)
}
