package middleware

import (
	"net/http"

	"github.com/rs/zerolog"
)

// AccessLevel is the level of an access line: a 5xx is an error, every other
// status Info. Error-level access lines are what an operator's alert may
// match, so the level a deployment has always logged is kept.
func AccessLevel(status int) zerolog.Level {
	if status >= http.StatusInternalServerError {
		return zerolog.ErrorLevel
	}

	return zerolog.InfoLevel
}
