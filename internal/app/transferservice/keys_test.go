package transferservice_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// The keys the audit chain records a transfer fact under name only facts the
// node holds: two tries of the same facts under different attempts and
// manifests give one key, so a hub that opens fresh tries adds no event, and
// every fact the key names changes it.
func TestTheEventKeysNameOnlyFactsTheHubCannotMint(t *testing.T) {
	t.Parallel()

	first := transfer.Try{
		AccountID: ids.AccountID(uuid.Must(uuid.NewV7())), KeyEpoch: 3,
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), ManifestHash: "sha256:" + hexOf("a"),
		TargetHash: "sha256:" + hexOf("b"), OwnSeat: "seat-1",
	}
	second := first
	second.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	second.ManifestHash = "sha256:" + hexOf("c")

	backup := "sha256:" + hexOf("d")

	keys := func(try transfer.Try, seat, backupHash string) [3]string {
		return [3]string{
			transferservice.PartKey(try.AccountID, try.TargetHash, try.KeyEpoch, seat, backupHash),
			transferservice.ShareKey(try.AccountID, try.TargetHash, try.KeyEpoch, seat, backupHash),
			transferservice.LimitKey(try.AccountID, try.TargetHash, try.KeyEpoch),
		}
	}

	base := keys(first, first.OwnSeat, backup)
	require.Equal(t, base, keys(second, second.OwnSeat, backup), "the attempt and the manifest are not facts of a key")

	shape := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	for _, key := range base {
		require.Regexp(t, shape, key, "a key is a payload hash the audit chain stores")
	}

	require.NotEqual(t, base[0], base[1], "a part and a restored share are recorded under keys of their own")

	otherEpoch := first
	otherEpoch.KeyEpoch = 4
	otherVersion := first
	otherVersion.TargetHash = "sha256:" + hexOf("e")
	otherAccount := first
	otherAccount.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))

	for name, changed := range map[string][3]string{
		"another key epoch": keys(otherEpoch, first.OwnSeat, backup),
		"another version":   keys(otherVersion, first.OwnSeat, backup),
		"another account":   keys(otherAccount, first.OwnSeat, backup),
	} {
		for index := range base {
			require.NotEqual(t, base[index], changed[index], "%s gives key %d of its own", name, index)
		}
	}

	for name, changed := range map[string][3]string{
		"another seat":   keys(first, "seat-2", backup),
		"another backup": keys(first, first.OwnSeat, "sha256:"+hexOf("f")),
	} {
		require.NotEqual(t, base[0], changed[0], "%s gives a part key of its own", name)
		require.NotEqual(t, base[1], changed[1], "%s gives a share key of its own", name)
		require.Equal(t, base[2], changed[2], "%s is no fact of the limit key", name)
	}
}

// hexOf is 64 hex characters made of one repeated digit.
func hexOf(digit string) string { return strings.Repeat(digit, 64) }
