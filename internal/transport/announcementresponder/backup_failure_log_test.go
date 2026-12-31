//nolint:testpackage // exercises the unexported logBackupFailure of a session.
package announcementresponder

import (
	"bytes"
	"errors"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// A failed frame is logged as what its class is: a round frame as a
// backup frame that stays due, a try abort as a try that ends on its own,
// and a class this build does not declare as such, never as a try abort
// and without the class the hub sent.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAFailedBackupFrameIsLoggedAsItsClass(t *testing.T) {
	var out bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	failure := errors.New("the database is away")

	for class, want := range map[pairing.BackupClass]string{
		pairing.BackupClassRoundStart:      "the frame stays due",
		pairing.BackupClassShareBackups:    "the frame stays due",
		pairing.BackupClassRoundResult:     "the frame stays due",
		pairing.BackupClassTryAbort:        "handling a try abort failed",
		pairing.BackupClass("later_class"): "a class this build does not declare",
	} {
		out.Reset()
		(&session{}).logBackupFailure(pairing.BackupFrame{Class: class}, failure)

		line := out.String()
		require.Contains(t, line, want, "%s was logged as another class", class)

		if !class.IsValid() {
			require.NotContains(t, line, "try abort", "an undeclared class was logged as a try abort")
			require.NotContains(t, line, string(class), "the log line names the class the hub sent")
		}
	}
}
