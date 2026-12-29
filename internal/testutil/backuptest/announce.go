package backuptest

import (
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// Announce is party's signed announcement of issue of its recovery key in
// the vault, holding the issues in held (which ends in issue), made at instant.
// publicKey is the recovery public key, typically from
// party.Backend.GenerateRecoveryKey. The pair is what a backup frame carries.
func Announce(
	t *testing.T, party Party, vaultID ids.VaultID, issue uint64, held []uint64, publicKey []byte, instant time.Time,
) pairing.SignedArtifact {
	t.Helper()

	signed, err := party.Custodian.SignRecoveryKey(t.Context(), vaultID, issue, held, publicKey, instant.UnixMilli())
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// The parts of a UUIDv7: a 48-bit big-endian millisecond time, then the
// version in the high nibble of byte 6 and the variant in the high bits of
// byte 8, the rest random.
const (
	timeBytes    = 6
	versionByte  = 6
	version7     = 0x70
	versionMask  = 0x0f
	variantByte  = 8
	variantRFC   = 0x80
	variantMask  = 0x3f
	uint64Octets = 8
)

// RoundID mints a UUIDv7 round id whose millisecond time is instant's, so a test
// can place a round before, at or after any instant. uuid.NewV7 reads the
// wall clock and cannot.
func RoundID(t pgtest.Setup, instant time.Time) ids.RoundID {
	t.Helper()

	var id uuid.UUID

	_, err := rand.Read(id[:])
	require.NoError(t, err)

	var millis [uint64Octets]byte

	binary.BigEndian.PutUint64(millis[:], uint64(instant.UnixMilli()))
	copy(id[:timeBytes], millis[uint64Octets-timeBytes:])

	id[versionByte] = version7 | id[versionByte]&versionMask
	id[variantByte] = variantRFC | id[variantByte]&variantMask

	return ids.RoundID(id)
}
