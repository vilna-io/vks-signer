package backup_test

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
)

// attestation is a signed attestation of the given canonical length, with a
// signature and a public key of an identity key's lengths.
func attestation(canonicalLen int, fill byte) backup.SignedAttestation {
	return backup.SignedAttestation{
		Canonical:         bytes.Repeat([]byte{fill}, canonicalLen),
		IdentitySignature: bytes.Repeat([]byte{fill + 1}, ed25519.SignatureSize),
		IdentityPublicKey: bytes.Repeat([]byte{fill + 2}, ed25519.PublicKeySize),
	}
}

// encodeRaw writes attestations in the result's layout without its checks.
func encodeRaw(attestations []backup.SignedAttestation) []byte {
	return canonical.New().Repeated(len(attestations), func(i int, sub *canonical.Encoder) {
		sub.Nested(canonical.New().
			Bytes(attestations[i].Canonical).
			Bytes(attestations[i].IdentitySignature).
			Bytes(attestations[i].IdentityPublicKey).
			Finish())
	}).Finish()
}

func TestResultRoundTrips(t *testing.T) {
	t.Parallel()

	attestations := []backup.SignedAttestation{attestation(40, 0x10), attestation(52, 0x20)}

	encoded, err := backup.EncodeResult(attestations)
	require.NoError(t, err)

	decoded, err := backup.DecodeResult(encoded)
	require.NoError(t, err)
	require.Equal(t, attestations, decoded)

	for index := range encoded {
		encoded[index] ^= 0xff
	}
	require.Equal(t, attestations, decoded, "the decoded result shares no memory with the stored bytes")

	none, err := backup.EncodeResult(nil)
	require.NoError(t, err)

	empty, err := backup.DecodeResult(none)
	require.NoError(t, err)
	require.Empty(t, empty)
}

// The largest result the encoder accepts fits the stored bound, so no result
// the node writes is refused by its own storage or by DecodeResult.
func TestTheLargestResultFitsItsBound(t *testing.T) {
	t.Parallel()

	largest := make([]backup.SignedAttestation, 0, accessrule.MaxParticipants)
	for index := range accessrule.MaxParticipants {
		largest = append(largest, attestation(backup.MaxAttestationCanonicalBytes, byte(index)))
	}

	encoded, err := backup.EncodeResult(largest)
	require.NoError(t, err)
	require.LessOrEqual(t, len(encoded), backup.MaxResultCanonicalBytes)

	decoded, err := backup.DecodeResult(encoded)
	require.NoError(t, err)
	require.Equal(t, largest, decoded)
}

// The encoder and the decoder refuse the same lists: what the node cannot
// read back it does not write.
func TestEncodeAndDecodeRefuseTheSameAttestations(t *testing.T) {
	t.Parallel()

	good := attestation(40, 0x10)

	emptyCanonical := good
	emptyCanonical.Canonical = nil

	longCanonical := attestation(backup.MaxAttestationCanonicalBytes+1, 0x10)

	shortSignature := good
	shortSignature.IdentitySignature = shortSignature.IdentitySignature[:ed25519.SignatureSize-1]

	emptySignature := good
	emptySignature.IdentitySignature = nil

	longPublicKey := good
	longPublicKey.IdentityPublicKey = append(bytes.Clone(good.IdentityPublicKey), 0x00)

	tooMany := make([]backup.SignedAttestation, 0, accessrule.MaxParticipants+1)
	for range accessrule.MaxParticipants + 1 {
		tooMany = append(tooMany, good)
	}

	for name, list := range map[string][]backup.SignedAttestation{
		"an empty canonical":        {good, emptyCanonical},
		"an over-long canonical":    {longCanonical},
		"a short signature":         {shortSignature},
		"an empty signature":        {emptySignature},
		"a long public key":         {longPublicKey},
		"more than any vault holds": tooMany,
	} {
		_, err := backup.EncodeResult(list)
		require.ErrorIsf(t, err, backup.ErrInvalidResult, "%s was encoded", name)

		_, err = backup.DecodeResult(encodeRaw(list))
		require.ErrorIsf(t, err, backup.ErrInvalidResult, "%s was decoded", name)
	}
}

func TestAResultThatIsNotThisEncodingIsRefused(t *testing.T) {
	t.Parallel()

	valid, err := backup.EncodeResult([]backup.SignedAttestation{attestation(40, 0x10)})
	require.NoError(t, err)

	twoFields := canonical.New().Repeated(1, func(_ int, sub *canonical.Encoder) {
		sub.Nested(canonical.New().Bytes([]byte{0x01}).Bytes([]byte{0x02}).Finish())
	}).Finish()

	for name, raw := range map[string][]byte{
		"nothing":            nil,
		"garbage":            {0xff, 0xff, 0xff, 0xff},
		"trailing bytes":     append(bytes.Clone(valid), 0x00),
		"a truncated result": valid[:len(valid)-1],
		"two fields":         twoFields,
		"over the bound":     make([]byte, backup.MaxResultCanonicalBytes+1),
	} {
		_, err := backup.DecodeResult(raw)
		require.ErrorIsf(t, err, backup.ErrInvalidResult, "%s decoded", name)
	}
}
