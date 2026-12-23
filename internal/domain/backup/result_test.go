package backup_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
)

func TestResultRoundTrips(t *testing.T) {
	t.Parallel()

	attestations := []backup.SignedAttestation{
		{Canonical: []byte{0x01, 0x02}, IdentitySignature: []byte{0x03}, IdentityPublicKey: []byte{0x04, 0x05}},
		{Canonical: []byte{0x06}, IdentitySignature: []byte{0x07, 0x08}, IdentityPublicKey: []byte{0x09}},
	}

	encoded := backup.EncodeResult(attestations)

	decoded, err := backup.DecodeResult(encoded)
	require.NoError(t, err)
	require.Equal(t, attestations, decoded)

	for index := range encoded {
		encoded[index] ^= 0xff
	}
	require.Equal(t, attestations, decoded, "the decoded result shares no memory with the stored bytes")

	empty, err := backup.DecodeResult(backup.EncodeResult(nil))
	require.NoError(t, err)
	require.Empty(t, empty)
}

func TestAResultThatIsNotThisEncodingIsRefused(t *testing.T) {
	t.Parallel()

	valid := backup.EncodeResult([]backup.SignedAttestation{
		{Canonical: []byte{0x01}, IdentitySignature: []byte{0x02}, IdentityPublicKey: []byte{0x03}},
	})

	twoFields := canonical.New().Repeated(1, func(_ int, sub *canonical.Encoder) {
		sub.Nested(canonical.New().Bytes([]byte{0x01}).Bytes([]byte{0x02}).Finish())
	}).Finish()

	emptyHalf := canonical.New().Repeated(1, func(_ int, sub *canonical.Encoder) {
		sub.Nested(canonical.New().Bytes([]byte{0x01}).Bytes(nil).Bytes([]byte{0x03}).Finish())
	}).Finish()

	for name, raw := range map[string][]byte{
		"nothing":            nil,
		"garbage":            {0xff, 0xff, 0xff, 0xff},
		"trailing bytes":     append(append([]byte(nil), valid...), 0x00),
		"a truncated result": valid[:len(valid)-1],
		"two fields":         twoFields,
		"an empty half":      emptyHalf,
	} {
		_, err := backup.DecodeResult(raw)
		require.ErrorIsf(t, err, backup.ErrInvalidResult, "%s decoded", name)
	}
}
