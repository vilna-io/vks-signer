package artifact_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The container round-trips both halves byte for byte. This is the whole
// reason it exists: the column stores one BYTEA and the relay frame carries
// two fields, so what is written must be splittable back into exactly the two
// values that were signed and produced.
func TestSignedRoundTripsBothHalvesByteForByte(t *testing.T) {
	t.Parallel()

	value := artifact.Signed{
		Canonical:         []byte{0x00, 0xff, 0x80, 0x00, 0x01},
		IdentitySignature: bytes.Repeat([]byte{0x7f}, 64),
	}

	decoded, err := artifact.Decode(value.Encode())
	require.NoError(t, err)
	require.Equal(t, value.Canonical, decoded.Canonical)
	require.Equal(t, value.IdentitySignature, decoded.IdentitySignature)
}

// The container is the pair shape vks-core already writes for a certificate
// file's acceptances and vks-proto already carries on the wire: two canonical
// fields, canonical bytes first, signature second, and nothing else.
//
// It is asserted against an independently built encoding rather than against
// Encode's own output, so a change to the field order or an added envelope
// field is a failure here rather than a silent divergence from the two other
// producers of this shape.
func TestSignedIsTheCanonicalPairAndNothingElse(t *testing.T) {
	t.Parallel()

	value := artifact.Signed{
		Canonical:         []byte("canonical-artifact-bytes"),
		IdentitySignature: []byte("identity-signature"),
	}

	want := canonical.New().
		Bytes(value.Canonical).
		Bytes(value.IdentitySignature).
		Finish()

	require.Equal(t, want, value.Encode())
}

// Decode refuses every shape that is not this container. Each of these would
// otherwise become a frame the Hub reads as a decision nobody made.
func TestDecodeRefusesEveryShapeThatIsNotTheContainer(t *testing.T) {
	t.Parallel()

	pair := artifact.Signed{Canonical: []byte{0x01}, IdentitySignature: []byte{0x02}}.Encode()

	cases := map[string][]byte{
		"empty":          {},
		"one field only": canonical.New().Bytes([]byte{0x01}).Finish(),
		"three fields": canonical.New().
			Bytes([]byte{0x01}).
			Bytes([]byte{0x02}).
			Bytes([]byte{0x03}).
			Finish(),
		"trailing bytes":            append(bytes.Clone(pair), 0x00),
		"truncated":                 pair[:len(pair)-1],
		"an empty canonical half":   canonical.New().Bytes(nil).Bytes([]byte{0x02}).Finish(),
		"an empty signature half":   canonical.New().Bytes([]byte{0x01}).Bytes(nil).Finish(),
		"both halves empty":         canonical.New().Bytes(nil).Bytes(nil).Finish(),
		"a bare canonical artifact": {0x01, 0x02, 0x03, 0x04},
	}

	for name, stored := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := artifact.Decode(stored)
			require.Error(t, err)
			require.ErrorIs(t, err, errorz.StorageFailure)
		})
	}
}

// Decode copies too: the value it hands back must not alias the row buffer it
// was read from.
func TestDecodeDoesNotAliasTheStoredBytes(t *testing.T) {
	t.Parallel()

	stored := artifact.Signed{Canonical: []byte{0x01}, IdentitySignature: []byte{0x02}}.Encode()

	decoded, err := artifact.Decode(stored)
	require.NoError(t, err)

	for index := range stored {
		stored[index] = 0xee
	}

	require.Equal(t, []byte{0x01}, decoded.Canonical)
	require.Equal(t, []byte{0x02}, decoded.IdentitySignature)
}

// The stored hash is over the stored bytes, in the one lowercase form the
// schema's own CHECK constraint and the audit chain both require. Hashing the
// container rather than either half is what makes the column self-checking:
// the hash can be recomputed from the row without knowing the split.
func TestHashIsTheLowercaseSha256OfTheStoredBytes(t *testing.T) {
	t.Parallel()

	stored := artifact.Signed{Canonical: []byte{0x01}, IdentitySignature: []byte{0x02}}.Encode()

	hash := artifact.Hash(stored)

	require.True(t, strings.HasPrefix(hash, "sha256:"))
	require.Len(t, hash, 71)
	require.Equal(t, strings.ToLower(hash), hash)

	// A different container hashes differently — otherwise the length and
	// prefix assertions above would pass for a constant.
	other := artifact.Signed{Canonical: []byte{0x01}, IdentitySignature: []byte{0x03}}.Encode()
	require.NotEqual(t, hash, artifact.Hash(other))
}
