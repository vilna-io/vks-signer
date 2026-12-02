package bootstrap

import (
	"github.com/rs/zerolog"
)

// InitLogger settles the one thing about logging a process owns: the level
// everything below this line is measured against.
//
// It deliberately does not rebuild the global logger. Replacing the writer
// would discard whatever the caller — an operator's redirection, a test's
// capture — already put there, and the identity of the emitting binary is
// already on the build-info banner rather than repeated on every line.
func InitLogger(level zerolog.Level) {
	zerolog.SetGlobalLevel(level)
}
