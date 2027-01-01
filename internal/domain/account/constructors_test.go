package account_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

func digest() string { return "sha256:" + strings.Repeat("ab", 32) }

func attemptParams() account.AttemptParams {
	return account.AttemptParams{
		AttemptID:    ids.AttemptID(uuid.Must(uuid.NewV7())),
		AccountID:    ids.AccountID(uuid.Must(uuid.NewV7())),
		KeyEpoch:     3,
		Kind:         account.AttemptKindActivation,
		RequestBytes: []byte("request"),
		RequestHash:  digest(),
		ExpiresAt:    time.UnixMilli(9_000).UTC(),
	}
}

// A pending attempt has no outcome, no error and no instant of its own.
func TestNewAttemptIsPendingAndCarriesOnlyItsInput(t *testing.T) {
	t.Parallel()

	params := attemptParams()
	now := time.UnixMilli(1_000).UTC()

	got, err := account.NewAttempt(params, now)
	require.NoError(t, err)

	require.Equal(t, account.AttemptStatePending, got.State)
	require.Equal(t, params.AttemptID, got.AttemptID)
	require.Equal(t, params.AccountID, got.AccountID)
	require.Equal(t, int64(3), got.KeyEpoch)
	require.Equal(t, params.RequestBytes, got.RequestBytes)
	require.Equal(t, params.RequestHash, got.RequestHash)
	require.Equal(t, params.ExpiresAt, got.ExpiresAt)
	require.Equal(t, now, got.CreatedAt)
	require.Equal(t, now, got.UpdatedAt)
	require.Empty(t, got.ResponseBytes)
	require.False(t, got.ResponseHash.Valid)
	require.False(t, got.ErrorCode.Valid)
	require.False(t, got.ErrorDetail.Valid)
	require.False(t, got.StartedAt.Valid)
	require.False(t, got.EndedAt.Valid)
}

// Each refusal is a value the ceremony_attempts table would reject anyway.
func TestNewAttemptRefusesWhatTheTableRefuses(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*account.AttemptParams){
		"an undeclared kind":    func(p *account.AttemptParams) { p.Kind = "teleport" },
		"a negative key epoch":  func(p *account.AttemptParams) { p.KeyEpoch = -1 },
		"empty request bytes":   func(p *account.AttemptParams) { p.RequestBytes = nil },
		"an unprefixed digest":  func(p *account.AttemptParams) { p.RequestHash = strings.Repeat("ab", 32) },
		"a short digest":        func(p *account.AttemptParams) { p.RequestHash = "sha256:ab" },
		"a foreign digest kind": func(p *account.AttemptParams) { p.RequestHash = "sha512:" + strings.Repeat("ab", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			params := attemptParams()
			change(&params)

			got, err := account.NewAttempt(params, time.UnixMilli(1_000).UTC())

			require.ErrorIs(t, err, account.ErrInvalidAttempt)
			require.Nil(t, got)
		})
	}
}

func TestNewEpochOpensInPreparingWithoutAFailure(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	now := time.UnixMilli(1_000).UTC()

	got, err := account.NewEpoch(accountID, 0, now)
	require.NoError(t, err)

	require.Equal(t, account.EpochStatePreparing, got.State)
	require.Equal(t, accountID, got.AccountID)
	require.Zero(t, got.KeyEpoch)
	require.False(t, got.FailureCode.Valid)
	require.False(t, got.FailureDetail.Valid)
	require.Equal(t, now, got.CreatedAt)
	require.Equal(t, now, got.UpdatedAt)

	_, err = account.NewEpoch(accountID, -1, now)
	require.ErrorIs(t, err, account.ErrInvalidEpoch)
}

func materialParams() account.MaterialParams {
	return account.MaterialParams{
		AccountID:      ids.AccountID(uuid.Must(uuid.NewV7())),
		KeyEpoch:       2,
		PublicKey:      []byte{1, 2, 3},
		Suite:          "suite",
		OwnPublicShare: []byte{0x02, 0x01},
		SealedBytes:    []byte("sealed"),
		SealedHash:     digest(),
	}
}

// A share is pending until a certificate activates it, whatever built it.
func TestNewMaterialIsPendingNeverActive(t *testing.T) {
	t.Parallel()

	params := materialParams()
	now := time.UnixMilli(1_000).UTC()

	got, err := account.NewMaterial(params, now)
	require.NoError(t, err)

	require.Equal(t, account.MaterialStatePending, got.State)
	require.True(t, bytes.Equal(params.SealedBytes, got.SealedBytes), "the sealed bytes are not the ones given")
	require.Equal(t, params.SealedHash, got.SealedHash)
	require.Equal(t, params.PublicKey, got.PublicKey)
	require.Equal(t, now, got.CreatedAt)

	later := time.UnixMilli(2_000).UTC()
	got.Persisted(later)
	require.Equal(t, later, got.CreatedAt)
	require.Equal(t, later, got.UpdatedAt)
}

func TestNewMaterialRefusesWhatTheTableRefuses(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*account.MaterialParams){
		"a negative key epoch": func(p *account.MaterialParams) { p.KeyEpoch = -1 },
		"no public key":        func(p *account.MaterialParams) { p.PublicKey = nil },
		"no suite":             func(p *account.MaterialParams) { p.Suite = "" },
		"no own public share":  func(p *account.MaterialParams) { p.OwnPublicShare = nil },
		"no sealed bytes":      func(p *account.MaterialParams) { p.SealedBytes = nil },
		"a malformed digest":   func(p *account.MaterialParams) { p.SealedHash = "sha256:ab" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			params := materialParams()
			change(&params)

			got, err := account.NewMaterial(params, time.UnixMilli(1_000).UTC())

			require.ErrorIs(t, err, account.ErrInvalidMaterial)
			require.Nil(t, got)
		})
	}
}
