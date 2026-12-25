package audit_test

import (
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// TestEventTypesAreUniqueAndLowercase pins the two properties the vocabulary
// rests on: no word shadows another (a duplicate would silently widen what a
// reader accepts as a known type), and every word is lowercase like every enum
// in the new canon -- while artifacts.EventType's UPPERCASE words ride only
// inside the signed artifact's canonical bytes.
func TestEventTypesAreUniqueAndLowercase(t *testing.T) {
	t.Parallel()

	declared := audit.EventTypeValues()
	require.NotEmpty(t, declared)

	seen := make(map[audit.EventType]struct{}, len(declared))
	for _, eventType := range declared {
		_, duplicate := seen[eventType]
		require.False(t, duplicate, "duplicate event type %q", eventType)
		seen[eventType] = struct{}{}

		require.Equal(t, eventType, audit.EventType(strings.ToLower(string(eventType))),
			"event type %q is not lowercase", eventType)
	}
}

func TestCloneIsolatesEveryMutableField(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	previous := "sha256:aa"
	signerID := ids.NewSignerID()
	eventID := ids.NewEventID()

	base := &audit.Event{
		EventID:           eventID,
		SignerID:          signerID,
		VaultID:           null.From(vaultID),
		AccountID:         null.From(accountID),
		Sequence:          4,
		PreviousEventHash: null.From(previous),
		EventType:         audit.EventTypeVaultAccepted,
		EventPayloadHash:  "sha256:bb",
		CanonicalBytes:    []byte{0x01},
		CanonicalHash:     "sha256:cc",
		IdentitySignature: []byte{0x02},
		CreatedAt:         time.UnixMilli(1).UTC(),
		UpdatedAt:         time.UnixMilli(1).UTC(),
	}

	clone := base.Clone()
	clone.PreviousEventHash.Val = "sha256:zz"
	clone.VaultID.Val = ids.VaultID(uuid.Must(uuid.NewV7()))
	clone.AccountID.Val = ids.AccountID(uuid.Must(uuid.NewV7()))
	clone.CanonicalBytes[0] = 0xff
	clone.IdentitySignature[0] = 0xff

	require.Equal(t, "sha256:aa", base.PreviousEventHash.Val)
	require.Equal(t, vaultID, base.VaultID.Val)
	require.Equal(t, accountID, base.AccountID.Val)
	require.Equal(t, []byte{0x01}, base.CanonicalBytes)
	require.Equal(t, []byte{0x02}, base.IdentitySignature)

	require.Nil(t, (*audit.Event)(nil).Clone())
}

// The first link opens the chain at sequence zero with no predecessor; every
// later one is the head's sequence plus one and carries the head's hash.
func TestNewEventLinksOverTheHead(t *testing.T) {
	t.Parallel()

	signerID := ids.NewSignerID()
	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
	now := time.UnixMilli(1_000).UTC()

	first, err := audit.NewEvent(nil, audit.EventParams{
		EventID:     ids.NewEventID(),
		SignerID:    signerID,
		Subject:     audit.NoSubject(),
		EventType:   audit.EventTypeSignerInitialized,
		PayloadHash: "",
		Actor:       nil,
	}, now)
	require.NoError(t, err)

	require.Zero(t, first.Sequence)
	require.False(t, first.PreviousEventHash.Valid)
	require.Equal(t, audit.ActorKindSystem, first.ActorKind)
	require.Nil(t, first.Actor)
	require.False(t, first.VaultID.Valid)
	require.False(t, first.AccountID.Valid)
	require.NotEmpty(t, first.CanonicalBytes)
	require.Equal(t, now, first.CreatedAt)
	require.Equal(t, now, first.UpdatedAt)
	require.Nil(t, first.IdentitySignature, "the identity custodian signs after the link is built")

	second, err := audit.NewEvent(first, audit.EventParams{
		EventID:     ids.NewEventID(),
		SignerID:    signerID,
		Subject:     audit.VaultSubject(vaultID),
		EventType:   audit.EventTypeVaultInvited,
		PayloadHash: "sha256:" + strings.Repeat("ab", 32),
		Actor:       nil,
	}, now.Add(time.Second))
	require.NoError(t, err)

	require.Equal(t, int64(1), second.Sequence)
	require.Equal(t, first.CanonicalHash, second.PreviousEventHash.Val)
	require.Equal(t, vaultID, second.VaultID.Val)
	require.False(t, second.AccountID.Valid)
	require.NotEqual(t, first.CanonicalHash, second.CanonicalHash)
}

// An attributed event is a human's, an unattributed one the system's: the
// constructor is the one place the two are paired.
func TestNewEventDerivesTheActorKind(t *testing.T) {
	t.Parallel()

	actor := &audit.Actor{UserID: ids.NewUserID(), LoginSnapshot: "owner"}

	got, err := audit.NewEvent(nil, audit.EventParams{
		EventID:     ids.NewEventID(),
		SignerID:    ids.NewSignerID(),
		Subject:     audit.NoSubject(),
		EventType:   audit.EventTypeHubPaired,
		PayloadHash: "",
		Actor:       actor,
	}, time.UnixMilli(1).UTC())
	require.NoError(t, err)

	require.Equal(t, audit.ActorKindHuman, got.ActorKind)
	require.Equal(t, actor, got.Actor)
}

func TestNewEventRefusesATypeOutsideTheVocabulary(t *testing.T) {
	t.Parallel()

	got, err := audit.NewEvent(nil, audit.EventParams{
		EventID:     ids.NewEventID(),
		SignerID:    ids.NewSignerID(),
		Subject:     audit.NoSubject(),
		EventType:   "something_else",
		PayloadHash: "",
		Actor:       nil,
	}, time.UnixMilli(1).UTC())

	require.ErrorIs(t, err, audit.ErrInvalidEvent)
	require.Nil(t, got)
}

// A key attestation of a transfer try is recorded once per fact, however many
// tries of the same facts the hub opens.
func TestTheKeyAttestedEventIsRecordedOnce(t *testing.T) {
	t.Parallel()

	require.True(t, audit.EventTypeTransferKeyAttested.RecordedOnce())
}
