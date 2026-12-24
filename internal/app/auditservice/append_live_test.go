package auditservice_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// Two decisions committed at the same instant each get their own link.
//
// The chain head is read with ORDER BY sequence DESC LIMIT 1, and two appends
// reading it concurrently compute the same next sequence: without the lock one
// of them dies on the (signer_id, sequence) uniqueness, and a second manager
// decision surfaces as a storage failure. Pairing, invitation and transaction
// decisions all append through this same path, which is why it is proved
// against a real database rather than argued about.
func TestConcurrentAppendsEachGetTheirOwnLink(t *testing.T) {
	t.Parallel()

	live := newLiveAudit(t)

	const appends = 6

	start := make(chan struct{})
	results := make(chan error, appends)

	for range appends {
		go func() {
			<-start

			results <- live.manager.Do(t.Context(), func(ctx context.Context) error {
				_, err := live.service.Append(ctx, audit.Subject{}, audit.EventTypeHubPaired, "", time.Now().UTC())

				return err
			})
		}()
	}

	close(start)

	for range appends {
		require.NoError(t, <-results, "a concurrent append became a storage failure")
	}

	require.Equal(t, int64(appends), live.count(t, "SELECT count(*) FROM audit_events"))
	require.Equal(t, int64(appends-1), live.max(t, "SELECT max(sequence) FROM audit_events"),
		"the chain must be a run of consecutive sequences")
	require.Equal(t, int64(appends), live.count(t,
		"SELECT count(DISTINCT previous_event_hash) + 1 FROM audit_events WHERE previous_event_hash IS NOT NULL"),
		"every link must name a distinct predecessor")
}

// An append inside a transaction that then fails leaves no link behind: the
// chain records decisions that committed, and nothing else.
func TestAnAppendRolledBackLeavesNoLink(t *testing.T) {
	t.Parallel()

	live := newLiveAudit(t)

	sentinel := errors.New("the decision this event recorded did not commit")

	err := live.manager.Do(t.Context(), func(ctx context.Context) error {
		_, appendErr := live.service.Append(
			ctx, audit.Subject{}, audit.EventTypeHubPaired, "", time.Now().UTC())
		require.NoError(t, appendErr)

		return sentinel
	})
	require.ErrorIs(t, err, sentinel)

	require.Zero(t, live.count(t, "SELECT count(*) FROM audit_events"))
}

// An event of a once-per-fact type is found by its type and payload hash,
// and when the pair occurs more than once the earliest link answers. A pair
// of another payload is not found, and a type outside the once-per-fact set
// is refused rather than answered as absent.
func TestAnAuditEventIsFoundByItsTypeAndPayload(t *testing.T) {
	t.Parallel()

	live := newLiveAudit(t)
	repo := postgres.NewAuditEventRepo(live.handle)
	payload := livePayload("limit")

	var first *audit.Event

	for _, eventType := range []audit.EventType{
		audit.EventTypeAccountRefusedMaxAccounts, audit.EventTypeAccountRefusedMaxAccounts, audit.EventTypeHubPaired,
	} {
		require.NoError(t, live.manager.Do(t.Context(), func(ctx context.Context) error {
			event, err := live.service.Append(ctx, audit.Subject{}, eventType, payload, time.Now().UTC())
			if first == nil {
				first = event
			}

			return err
		}))
	}

	found, ok, err := repo.FindByTypeAndPayload(t.Context(), audit.EventTypeAccountRefusedMaxAccounts, payload)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, first.EventID, found.EventID, "a later link of the pair answered")

	_, ok, err = repo.FindByTypeAndPayload(t.Context(), audit.EventTypeAccountRefusedMaxAccounts, livePayload("other"))
	require.NoError(t, err)
	require.False(t, ok)

	_, ok, err = repo.FindByTypeAndPayload(t.Context(), audit.EventTypeHubPaired, payload)
	require.ErrorIs(t, err, postgres.ErrEventTypeNotRecordedOnce,
		"a type outside the once-per-fact set was answered as absent")
	require.False(t, ok)
}

// Concurrent appends of one type and payload hash add one link between them,
// and every call answers with that link; another payload hash adds its own.
// A type outside the once-per-fact set is refused and appends nothing.
func TestAppendIfAbsentAppendsOncePerTypeAndPayload(t *testing.T) {
	t.Parallel()

	live := newLiveAudit(t)
	payload := livePayload("once")

	const appends = 4

	start := make(chan struct{})
	results := make(chan *audit.Event, appends)
	failures := make(chan error, appends)

	for range appends {
		go func() {
			<-start

			var event *audit.Event

			failures <- live.manager.Do(t.Context(), func(ctx context.Context) error {
				var err error
				event, err = live.service.AppendIfAbsent(
					ctx, audit.Subject{}, audit.EventTypeAccountRefusedMaxAccounts, payload, time.Now().UTC())

				return err
			})
			results <- event
		}()
	}

	close(start)

	answered := make([]ids.EventID, 0, appends)

	for range appends {
		require.NoError(t, <-failures)

		event := <-results
		require.NotNil(t, event)

		answered = append(answered, event.EventID)
	}

	require.Equal(t, int64(1), live.count(t, "SELECT count(*) FROM audit_events"), "the pair was appended twice")

	for _, eventID := range answered {
		require.Equal(t, answered[0], eventID, "a call answered with another link")
	}

	require.NoError(t, live.manager.Do(t.Context(), func(ctx context.Context) error {
		_, err := live.service.AppendIfAbsent(
			ctx, audit.Subject{}, audit.EventTypeAccountRefusedMaxAccounts, livePayload("another"), time.Now().UTC())

		return err
	}))
	require.Equal(t, int64(2), live.count(t, "SELECT count(*) FROM audit_events"))

	err := live.manager.Do(t.Context(), func(ctx context.Context) error {
		_, appendErr := live.service.AppendIfAbsent(
			ctx, audit.Subject{}, audit.EventTypeHubPaired, payload, time.Now().UTC())

		return appendErr
	})
	require.Error(t, err, "a type outside the once-per-fact set was appended")
	require.Equal(t, int64(2), live.count(t, "SELECT count(*) FROM audit_events"))
}

// livePayload is a payload hash of its own for each label.
func livePayload(label string) string {
	digest := sha256.Sum256([]byte(label))

	return "sha256:" + hex.EncodeToString(digest[:])
}

// ── the live fixture ──────────────────────────────────────────────────────

type liveAudit struct {
	service  *auditservice.Chain
	manager  *postgres.Manager
	handle   postgres.Handle
	database *pgtest.Database
}

func newLiveAudit(t *testing.T) *liveAudit {
	t.Helper()

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	handle := postgres.NewHandle(database.Pool(t))

	identity := seedLiveIdentity(t, handle)
	manager := postgres.NewManager(handle)

	return &liveAudit{
		service:  auditservice.NewChain(postgres.NewAuditEventRepo(handle), identity),
		manager:  manager,
		handle:   handle,
		database: database,
	}
}

func (l *liveAudit) count(t *testing.T, query string) int64 {
	t.Helper()

	var total int64

	require.NoError(t, l.database.Owner.QueryRow(t.Context(), query).Scan(&total))

	return total
}

func (l *liveAudit) max(t *testing.T, query string) int64 {
	t.Helper()

	return l.count(t, query)
}

// liveAuditIdentity signs with a key whose public half is the identity row the
// chain's foreign key points at.
type liveAuditIdentity struct {
	metadata domainsigner.Identity
	private  coreidentity.PrivateKey
}

func (i *liveAuditIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return i.metadata, nil
}

func (i *liveAuditIdentity) SignAuditEvent(
	_ context.Context, value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	return coreidentity.Sign(i.private, canonical.DomainAuditEvent, value)
}

func seedLiveIdentity(t *testing.T, handle postgres.Handle) *liveAuditIdentity {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.Must(uuid.NewV7()))
	sealed := secret.Sealed{
		KDFVersion: 1,
		WrappedDEK: []byte{0x01},
		DEKNonce:   []byte{0x02},
		Nonce:      []byte{0x03},
		Ciphertext: []byte{0x04},
	}

	inserted, err := postgres.NewIdentityRepo(handle).Insert(t.Context(), &domainsigner.Bundle{
		SignerID:            signerID,
		PartyName:           ids.PartyName(signerID),
		IdentityPublicKey:   coreidentity.PublicKey(public),
		EncryptionPublicKey: encryption.PublicKey().Bytes(),
		SealedIdentityKey:   sealed,
		SealedEncryptionKey: sealed,
		CreatedAtUnixMs:     time.Now().UnixMilli(),
	})
	require.NoError(t, err)
	require.True(t, inserted)

	return &liveAuditIdentity{
		metadata: domainsigner.Identity{
			SignerID:            signerID,
			PartyName:           ids.PartyName(signerID),
			IdentityPublicKey:   coreidentity.PublicKey(public),
			IdentityFingerprint: coreidentity.PublicKey(public).Fingerprint(),
		},
		private: coreidentity.PrivateKey(private),
	}
}
