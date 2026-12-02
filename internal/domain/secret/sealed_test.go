package secret_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

func TestSealedStorageEncodingIsStable(t *testing.T) {
	t.Parallel()

	want := secret.Sealed{
		KDFVersion: 7,
		WrappedDEK: []byte{1, 2},
		DEKNonce:   []byte{3, 4},
		Nonce:      []byte{5, 6},
		Ciphertext: []byte{7, 8},
	}

	encoded := canonical.New().
		Uint64(7).
		Bytes([]byte{1, 2}).
		Bytes([]byte{3, 4}).
		Bytes([]byte{5, 6}).
		Bytes([]byte{7, 8}).
		Finish()

	require.Equal(t, encoded, want.Encode())

	got, err := secret.DecodeSealed(encoded)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestDecodeSealedDoesNotAliasItsInput(t *testing.T) {
	t.Parallel()

	want := sealedFixture()
	blob := want.Encode()

	got, err := secret.DecodeSealed(blob)
	require.NoError(t, err)

	clear(blob)

	require.Equal(t, want, got)
}

func TestDecodeSealedRejectsMalformedInputInsteadOfPanicking(t *testing.T) {
	t.Parallel()

	valid := sealedFixture().Encode()

	cases := map[string][]byte{
		"empty":               {},
		"truncated mid-field": valid[:len(valid)/2],
		"one byte":            valid[:1],
		"trailing bytes":      append(slices.Clone(valid), 0x00),
		"field count only":    {0x05},
	}

	for name, blob := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := secret.DecodeSealed(blob)
			require.Error(t, err, "DecodeSealed accepted a blob Encode never wrote")
		})
	}
}

func TestSealedNeverRendersItsCiphertext(t *testing.T) {
	t.Parallel()

	sealed := sealedFixture()
	needle := hex.EncodeToString(sealed.Ciphertext)
	want := fmt.Sprintf("secret.Sealed(kdf=%d wrapped_dek=%dB dek_nonce=%dB nonce=%dB ciphertext=%dB)",
		sealed.KDFVersion, len(sealed.WrappedDEK), len(sealed.DEKNonce),
		len(sealed.Nonce), len(sealed.Ciphertext))

	for _, format := range []string{"%v", "%s", "%#v", "%d", "%x", "%X"} {
		got := fmt.Sprintf(format, sealed)
		require.NotContains(t, got, needle, "%s leaked the ciphertext", format)
		require.Equal(t, want, got, "%s rendered an unexpected value", format)
	}

	_, err := json.Marshal(sealed)
	require.Error(t, err, "json.Marshal(Sealed) succeeded; it must fail loudly instead of emitting base64")
}

func sealedFixture() secret.Sealed {
	return secret.Sealed{
		KDFVersion: 3,
		WrappedDEK: []byte{0x11, 0x12, 0x13},
		DEKNonce:   []byte{0x21, 0x22, 0x23},
		Nonce:      []byte{0x31, 0x32, 0x33},
		Ciphertext: bytes.Repeat([]byte{0xa7}, 16),
	}
}
