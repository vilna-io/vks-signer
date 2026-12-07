package errorz

import "unicode/utf8"

// CutMarker ends a value shortened by [Cut].
const CutMarker = " [truncated]"

// Cut bounds value for use as a param. A value of at most limit bytes is
// returned unchanged. A longer one is cut at the last rune boundary at or
// before limit and ends with [CutMarker], so the result is never longer than
// limit+len(CutMarker) bytes and never splits a rune. A negative limit
// counts as zero.
func Cut(value string, limit int) string {
	limit = max(limit, 0)
	if len(value) <= limit {
		return value
	}

	end := limit
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}

	return value[:end] + CutMarker
}
