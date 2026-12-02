package paging

import "strings"

// SortField represents a typed sortable field (e.g., "name", "-age").
type SortField string

// Validate rejects an explicit direction prefix without a field. An absent
// SortField remains valid because service rules resolve it to their default.
func (s SortField) Validate() error {
	if s != "" && s.Field() == "" {
		return ErrInvalidOrderBy
	}

	return nil
}

// Field returns the field name without the "-" prefix.
func (s SortField) Field() string {
	field, _ := ParseSortField(string(s))

	return field
}

// Desc returns true if the sort direction is descending (i.e., prefixed with "-").
func (s SortField) Desc() bool {
	_, desc := ParseSortField(string(s))

	return desc
}

// ParseSortField splits a sortable string into field name and descending flag.
//
// Examples:
//
//	ParseSortField("-name") -> ("name", true)
//	ParseSortField("id")    -> ("id", false)
func ParseSortField(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	if field, ok := strings.CutPrefix(value, "-"); ok {
		return field, true
	}

	return value, false
}

// TotalPages calculates the total number of pages for a given total item
// count and limit. Always returns at least 1. Non-positive totals are
// treated as zero.
func TotalPages(total int64, limit uint64) uint64 {
	if total <= 0 || limit == 0 {
		return 1
	}

	return (uint64(total)-1)/limit + 1
}
