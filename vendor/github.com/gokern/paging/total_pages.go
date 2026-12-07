package paging

import "math"

// TotalPages calculates the total number of pages for a given total item
// count and limit. It always returns at least 1: a non-positive total and a
// zero limit both give 1. The result saturates at the largest int.
func TotalPages(total int64, limit uint64) int {
	if total <= 0 || limit == 0 {
		return 1
	}

	pages := (uint64(total)-1)/limit + 1
	if pages > math.MaxInt {
		return math.MaxInt
	}

	return int(pages)
}
