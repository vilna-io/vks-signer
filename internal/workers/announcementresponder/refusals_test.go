//nolint:testpackage // exercises the unexported transferRefusalAbout and its words.
package announcementresponder

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// Every reason of the transfer vocabulary is answered in words of its own:
// none falls back to the unnamed text and no two share one, so a hub's log
// tells each refusal apart. A reason that is silent today keeps its words
// too, so a later answer for it needs no new text.
func TestEveryTransferReasonHasItsOwnWords(t *testing.T) {
	t.Parallel()

	seen := make(map[string]transfer.Reason)

	for _, reason := range transfer.ReasonValues() {
		frame := transferRefusalAbout(transfer.Refusal{Expired: false, Reason: reason}, pairing.ControlCorrelation{})
		require.NotNil(t, frame.Error, "%s", reason)

		message := frame.Error.Message
		require.NotEqual(t, unnamedTransferRefusal, message, "%s has no words of its own", reason)

		other, shared := seen[message]
		require.False(t, shared, "%s and %s share the words %q", reason, other, message)

		seen[message] = reason
	}
}
