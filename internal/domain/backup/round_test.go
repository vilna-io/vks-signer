package backup_test

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// roundIDAt is a UUIDv7 round id whose millisecond time is at and whose last
// byte is tail.
func roundIDAt(at time.Time, tail byte) ids.RoundID {
	var raw uuid.UUID

	var stamp [8]byte
	binary.BigEndian.PutUint64(stamp[:], uint64(at.UnixMilli()))
	copy(raw[:6], stamp[2:])

	raw[6] = 0x70
	raw[8] = 0x80
	raw[15] = tail

	return ids.RoundID(raw)
}

func TestRoundIdentifierRules(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	greatest := roundIDAt(now, 0x10)

	versionFour := uuid.MustParse("0190a0b1-0000-4000-8000-000000000001")
	foreignVariant := roundIDAt(now, 0x20)
	raw := foreignVariant.UUID()
	raw[8] = 0xc0
	foreignVariant = ids.RoundID(raw)

	type verdict struct {
		refusal backup.Refusal
		ok      bool
	}

	var none ids.RoundID

	admissible := verdict{refusal: "", ok: true}
	invalid := verdict{refusal: backup.RefusalRoundIDInvalid, ok: false}
	ahead := verdict{refusal: backup.RefusalRoundIDAhead, ok: false}
	lower := verdict{refusal: backup.RefusalRoundIDLower, ok: false}

	cases := map[string]struct {
		id       ids.RoundID
		greatest ids.RoundID
		want     verdict
	}{
		"at the lead":             {roundIDAt(now.Add(24*time.Hour), 0x01), none, admissible},
		"one millisecond ahead":   {roundIDAt(now.Add(24*time.Hour+time.Millisecond), 0x01), none, ahead},
		"far in the future":       {roundIDAt(time.UnixMilli(1<<48-1), 0x01), none, ahead},
		"far in the past":         {roundIDAt(time.UnixMilli(0), 0x01), none, admissible},
		"a version 4 id":          {ids.RoundID(versionFour), none, invalid},
		"another variant":         {foreignVariant, none, invalid},
		"the nil id":              {none, none, invalid},
		"the nil id with a round": {none, greatest, invalid},
		"equal to the greatest":   {greatest, greatest, lower},
		"below the greatest":      {roundIDAt(now, 0x0f), greatest, lower},
		"older than the greatest": {roundIDAt(now.Add(-time.Hour), 0xff), greatest, lower},
		"greater by one byte":     {roundIDAt(now, 0x11), greatest, admissible},
	}

	for name, tc := range cases {
		refusal, ok := backup.CheckRoundID(tc.id, tc.greatest, now)
		require.Equalf(t, tc.want, verdict{refusal: refusal, ok: ok}, "%s", name)
	}

	// A clock before 1970 admits nothing ahead of it rather than wrapping.
	refusal, ok := backup.CheckRoundID(roundIDAt(now, 0x01), none, time.UnixMilli(-200_000_000))
	require.False(t, ok)
	require.Equal(t, backup.RefusalRoundIDAhead, refusal)
}

func TestRoundsOrderByBytes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)

	low, high := roundIDAt(now, 0x01), roundIDAt(now, 0x02)
	require.Negative(t, low.Compare(high))
	require.Positive(t, high.Compare(low))
	require.Zero(t, low.Compare(roundIDAt(now, 0x01)))

	earlier, later := roundIDAt(now, 0xff), roundIDAt(now.Add(time.Millisecond), 0x00)
	require.Negative(t, earlier.Compare(later), "byte order is time order for UUIDv7 ids")
}

func TestTargetKeySeparatesItsParts(t *testing.T) {
	t.Parallel()

	vaultHash := "sha256:" + repeat("a")
	keySetHash := "sha256:" + repeat("b")
	certificateHash := "sha256:" + repeat("c")

	target := backup.Target{VaultHash: vaultHash, KeySetHash: keySetHash, CertificateHash: certificateHash}
	require.Equal(t, vaultHash+" "+keySetHash+" "+certificateHash, target.Key())

	keys := map[string]struct{}{target.Key(): {}}

	for _, other := range []backup.Target{
		{VaultHash: certificateHash, KeySetHash: keySetHash, CertificateHash: vaultHash},
		{VaultHash: vaultHash, KeySetHash: certificateHash, CertificateHash: keySetHash},
		{VaultHash: vaultHash + keySetHash, KeySetHash: "", CertificateHash: certificateHash},
		{VaultHash: "", KeySetHash: vaultHash + keySetHash, CertificateHash: certificateHash},
	} {
		_, repeated := keys[other.Key()]
		require.Falsef(t, repeated, "%+v shares a key with another target", other)
		keys[other.Key()] = struct{}{}
	}
}

func TestARoundsTargetNamesItsKeySetByHash(t *testing.T) {
	t.Parallel()

	keySet := artifacts.RecoveryKeySet{
		VaultID:   uuid.MustParse("0190a0b1-0000-7000-8000-0000000000a1"),
		VaultHash: "sha256:" + repeat("a"),
		Entries: []artifacts.RecoveryKeySetEntry{{
			Seat:      "urn:vks:seat:0190a0b1-0000-7000-8000-0000000000c1",
			SignerID:  uuid.MustParse("0190a0b1-0000-7000-8000-0000000000b1"),
			Issue:     1,
			PublicKey: []byte{0x01},
		}},
	}

	round := backup.Round{
		VaultHash:       keySet.VaultHash,
		KeySet:          keySet,
		CertificateHash: "sha256:" + repeat("c"),
	}

	require.Equal(t, backup.Target{
		VaultHash: keySet.VaultHash, KeySetHash: keySet.Hash(), CertificateHash: round.CertificateHash,
	}, round.Target())
}

func repeat(digit string) string {
	return strings.Repeat(digit, 64)
}
