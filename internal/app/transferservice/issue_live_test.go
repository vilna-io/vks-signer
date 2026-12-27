package transferservice_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// An issuer answers a request for its part of a restore of a seat from its
// own stored facts: its current final version, the copy of the seat it
// verified and stored, and its own recovery key. Every node of these tests is
// a real one, with a database of its own; every copy comes out of a real
// backup round and every part is decrypted, sealed and opened with the real
// library and custodians. Nothing a test makes is printed: parts are compared
// by length and opened, never shown.

// issuing is the default world of an issuer: A, B and L held the vault's
// first version and took part in a round of its account, so each holds a
// verified copy of every seat; the next version gives L's seat to N and is
// final for A, B and N. seat is L's seat, N's in the next version.
type issuing struct {
	world      *transfertest.World
	a, b, l, n *transfertest.Party
	seat       string
}

func newIssuing(t *testing.T, layout transfertest.Layout) issuing {
	t.Helper()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, layout)
	a, b, l := world.Parties[0], world.Parties[1], world.Parties[2]
	seat := world.SeatOf(t, l)
	n := world.Replace(t, l)

	return issuing{world: world, a: a, b: b, l: l, n: n, seat: seat}
}

// requestFor is a request for party's part of the restore of seat to the
// world's current version at key epoch 1, naming the copy of seat party
// holds, its deadline ten minutes ahead.
func requestFor(
	t *testing.T,
	world *transfertest.World,
	party *transfertest.Party,
	seat string,
) pairing.RestoreRequest {
	t.Helper()

	return requestWith(world.Manifest(1), seat, copyHash(t, world, party, seat))
}

// requestWith is a request under a fresh attempt for the restore of seat
// under manifest from the copy with backupHash.
func requestWith(manifest artifacts.AccountManifest, seat, backupHash string) pairing.RestoreRequest {
	return pairing.RestoreRequest{
		AccountID: ids.AccountID(manifest.AccountID), AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		Manifest: manifest.Canonical(), Seat: seat, BackupHash: backupHash,
		DeadlineUnixMs: time.Now().Add(10 * time.Minute).UnixMilli(), IncludeBackup: false, Certificate: nil,
	}
}

// copyHash is the hash of the newest copy of seat of the world's account
// party holds.
func copyHash(t *testing.T, world *transfertest.World, party *transfertest.Party, seat string) string {
	t.Helper()

	var hash string
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(), `
		SELECT backup_hash FROM backup_copies WHERE account_id = $1 AND seat = $2
		ORDER BY round_id DESC LIMIT 1`, world.Account.ID.UUID(), seat).Scan(&hash))

	return hash
}

// storedCopy is party's stored copy with backupHash as a frame carries it.
func storedCopy(t *testing.T, party *transfertest.Party, backupHash string) transfer.Signed {
	t.Helper()

	var stored transfer.Signed
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT canonical, identity_signature FROM backup_copies WHERE backup_hash = $1", backupHash).
		Scan(&stored.Canonical, &stored.IdentitySignature))

	return stored
}

func issue(
	t *testing.T, transfers *transferservice.Transfers, req pairing.RestoreRequest, directory transferservice.Directory,
) transfer.Outcome {
	t.Helper()

	outcome, err := transfers.Issue(t.Context(), req, directory)
	require.NoError(t, err)

	return outcome
}

// decodedPart is the signed restore part outcome answers, verified under
// issuer's identity key.
func decodedPart(t *testing.T, outcome transfer.Outcome, issuer *transfertest.Party) *artifacts.ShareRestorePart {
	t.Helper()

	require.NotNil(t, outcome.Part, "the issuer answered no signed part")
	require.Nil(t, outcome.Refusal)

	part, err := artifacts.DecodeShareRestorePart(outcome.Part.Canonical)
	require.NoError(t, err)

	part.IdentitySignature = bytes.Clone(outcome.Part.IdentitySignature)
	require.NoError(t, part.Verify(issuer.Identity.IdentityPublicKey), "the part is not signed by its issuer")
	require.Equal(t, issuer.ID.UUID(), part.IssuerSignerID)

	return part
}

// requirePartFor checks that outcome is issuer's part sealed to holder and
// that holder's own custodian opens it.
func requirePartFor(
	t *testing.T, outcome transfer.Outcome, issuer, holder *transfertest.Party,
) *artifacts.ShareRestorePart {
	t.Helper()

	part := decodedPart(t, outcome, issuer)
	require.Empty(t, part.Refusal)
	require.Equal(t, holder.ID.UUID(), part.RecipientSignerID)
	require.NotNil(t, part.Part)

	opened, err := holder.Custodian.Restore().OpenRestoreParts(t.Context(),
		[]artifacts.RestoreLeafPart{{Seat: "", Part: part}},
		map[uuid.UUID]identity.PublicKey{issuer.ID.UUID(): issuer.Identity.IdentityPublicKey})
	require.NoError(t, err, "the new holder's custodian does not open the part")

	defer func() {
		for _, buf := range opened {
			buf.Zero()
		}
	}()

	require.Len(t, opened, 1)
	require.Positive(t, opened[0].Len())

	return part
}

// requireSignedRefusal checks that outcome is issuer's signed refusal with
// code, sealed to nobody.
func requireSignedRefusal(
	t *testing.T, outcome transfer.Outcome, issuer *transfertest.Party, code artifacts.RestoreRefusal,
) {
	t.Helper()

	part := decodedPart(t, outcome, issuer)
	require.Equal(t, code, part.Refusal)
	require.Equal(t, uuid.Nil, part.RecipientSignerID)
	require.Nil(t, part.Part)
	require.Nil(t, outcome.Backup)
}

// requireErrorFrame checks that outcome is the error frame for reason.
func requireErrorFrame(t *testing.T, outcome transfer.Outcome, reason transfer.Reason) {
	t.Helper()

	require.NotNil(t, outcome.Refusal, "the request was not refused")
	require.Equal(t, reason, outcome.Refusal.Reason)
	require.Equal(t, reason == transfer.ReasonExpired, outcome.Refusal.Expired)
	require.Nil(t, outcome.Part)
	require.Nil(t, outcome.Backup)
}

// count runs a count query on party's database as its owner.
func count(t *testing.T, party *transfertest.Party, query string, args ...any) int {
	t.Helper()

	var n int
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(), query, args...).Scan(&n))

	return n
}

func answerRows(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM transfer_answers")
}

func tryRows(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM transfer_tries")
}

func historyRows(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM account_history")
}

// partEvents counts the restore_part_issued events on party's chain: all of
// them, and those filed under the account in the vault.
type partEventCount struct {
	all          int
	underAccount int
}

func partEvents(t *testing.T, world *transfertest.World, party *transfertest.Party) partEventCount {
	t.Helper()

	return partEventCount{
		all: count(t, party, "SELECT count(*) FROM audit_events WHERE event_type = $1",
			string(audit.EventTypeRestorePartIssued)),
		underAccount: count(t, party,
			"SELECT count(*) FROM audit_events WHERE event_type = $1 AND vault_id = $2 AND account_id = $3",
			string(audit.EventTypeRestorePartIssued), world.VaultID().UUID(), world.Account.ID.UUID()),
	}
}

// storedAnswer reads party's stored answer for seat of the try at keyEpoch.
func storedAnswer(
	t *testing.T, party *transfertest.Party, accountID ids.AccountID, keyEpoch uint64, seat string,
) *transfer.Answer {
	t.Helper()

	answer, found, err := postgres.NewTransferRepo(party.Owner).Answer(t.Context(), accountID, keyEpoch, seat)
	require.NoError(t, err)
	require.True(t, found, "no answer is stored for the seat")

	return answer
}

// ── wrappers of the ports, kept to test files ───────────────────────────

// watchedLibrary counts the parts the library decrypts and keeps every part
// it handed out.
type watchedLibrary struct {
	transferservice.Library

	mu    sync.Mutex
	parts []*secret.Buf
	calls int
}

func (l *watchedLibrary) DecryptRestorePart(
	ctx context.Context, req mpc.DecryptPartRequest, recoveryKey *secret.Buf,
) (*secret.Buf, error) {
	part, err := l.Library.DecryptRestorePart(ctx, req, recoveryKey)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.calls++

	if part != nil {
		l.parts = append(l.parts, part)
	}

	return part, err
}

func (l *watchedLibrary) decrypted() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.calls
}

// watchedCustody counts the recovery keys the custodian opens and keeps
// every key it handed out. Its hooks, when set, run on the call they name:
// opened after a key is opened, seal in place of sealing, sealed after a
// part is sealed.
type watchedCustody struct {
	transferservice.Custody

	mu       sync.Mutex
	keys     []*secret.Buf
	opens    int
	refusals int
	opened   func()
	seal     func() (artifact.Signed, error)
	sealed   func()
}

func (c *watchedCustody) OpenRecoveryKey(
	ctx context.Context, binding domainsigner.RecoveryKeyBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	key, err := c.Custody.OpenRecoveryKey(ctx, binding, sealed)

	c.mu.Lock()
	c.opens++

	if key != nil {
		c.keys = append(c.keys, key)
	}
	c.mu.Unlock()

	if c.opened != nil {
		c.opened()
	}

	return key, err
}

func (c *watchedCustody) SealRestorePart(
	ctx context.Context, part artifacts.ShareRestorePart, seal transfer.RestoreSeal, partial *secret.Buf,
) (artifact.Signed, error) {
	if c.seal != nil {
		return c.seal()
	}

	signed, err := c.Custody.SealRestorePart(ctx, part, seal, partial)
	if err == nil && c.sealed != nil {
		c.sealed()
	}

	return signed, err
}

func (c *watchedCustody) SignRestoreRefusal(
	ctx context.Context, part artifacts.ShareRestorePart,
) (artifact.Signed, error) {
	c.mu.Lock()
	c.refusals++
	c.mu.Unlock()

	return c.Custody.SignRestoreRefusal(ctx, part)
}

func (c *watchedCustody) refusalsSigned() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.refusals
}

func (c *watchedCustody) keysOpened() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.opens
}

// watched is the party's transfers with its library and custodian watched.
type watched struct {
	transfers *transferservice.Transfers
	library   *watchedLibrary
	custody   *watchedCustody
}

func watch(t *testing.T, world *transfertest.World, party *transfertest.Party, change func(*watchedCustody)) watched {
	t.Helper()

	params := world.TransfersParams(t, party)
	library := &watchedLibrary{Library: params.Library}
	custody := &watchedCustody{Custody: params.Custody}

	if change != nil {
		change(custody)
	}

	params.Library, params.Custody = library, custody

	return watched{transfers: transfertest.Compose(t, params), library: library, custody: custody}
}

// secrets are every buffer the watched ports handed out.
func (w watched) secrets() []*secret.Buf {
	w.library.mu.Lock()
	defer w.library.mu.Unlock()

	w.custody.mu.Lock()
	defer w.custody.mu.Unlock()

	return append(append([]*secret.Buf(nil), w.custody.keys...), w.library.parts...)
}

func requireAllZero(t *testing.T, buffers []*secret.Buf) {
	t.Helper()

	for _, buf := range buffers {
		require.Positive(t, buf.Len(), "an emptied buffer would pass this trivially")
		require.True(t, bytes.Equal(buf.Bytes(), make([]byte, buf.Len())), "a secret outlived the issue")
	}
}

// ── the issuer's answers ─────────────────────────────────────────────────

// A's part of the restore of L's seat is sealed to N, the holder of the seat
// in A's own current version, whatever the request names, and N's custodian
// opens it. The stored row is the answer, and one restore_part_issued event
// is filed under the account A holds.
func TestAnIssuerAnswersWithAPartSealedToTheNewHolder(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	req := requestFor(t, made.world, made.a, made.seat)

	outcome := issue(t, made.world.Transfers(t, made.a), req, made.world.Directory())

	part := requirePartFor(t, outcome, made.a, made.n)
	require.Equal(t, made.seat, part.Seat)
	require.Equal(t, req.BackupHash, part.BackupHash)
	require.Equal(t, req.AttemptID.UUID(), part.AttemptID)
	require.Equal(t, made.world.VaultID().UUID(), part.VaultID)
	require.Nil(t, outcome.Backup, "the copy rides along only when asked")

	stored := storedAnswer(t, made.a, req.AccountID, 1, made.seat)
	require.Equal(t, *outcome.Part, stored.Part)
	require.Empty(t, stored.Refusal)
	require.Equal(t, req.BackupHash, stored.BackupHash)

	require.Equal(t, partEventCount{all: 1, underAccount: 1}, partEvents(t, made.world, made.a))
}

// A repeated request is answered from storage: no second decryption and no
// second event. Asked for the copy, the stored copy rides along.
func TestARepeatedRequestIsAnsweredFromStorage(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	req := requestFor(t, made.world, made.a, made.seat)
	watching := watch(t, made.world, made.a, nil)

	first := issue(t, watching.transfers, req, made.world.Directory())
	require.NotNil(t, first.Part)
	require.Equal(t, 1, watching.library.decrypted())

	again := issue(t, watching.transfers, req, made.world.Directory())
	require.Equal(t, first.Part, again.Part)
	require.Equal(t, 1, watching.library.decrypted(), "a repeat decrypts again")

	req.IncludeBackup = true
	withCopy := issue(t, watching.transfers, req, made.world.Directory())
	require.Equal(t, first.Part, withCopy.Part)
	require.NotNil(t, withCopy.Backup)
	require.Equal(t, storedCopy(t, made.a, req.BackupHash), *withCopy.Backup)
	require.Equal(t, 1, watching.library.decrypted())

	require.Equal(t, 1, partEvents(t, made.world, made.a).all)
}

// A second try of the same account, version, seat and copy, under a fresh
// attempt, decrypts again and stores its own part; the audit chain still
// holds one restore_part_issued, and so it does after a try of the same
// facts at another key epoch.
func TestAReissueForANewTryAppendsNoSecondEvent(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	watching := watch(t, made.world, made.a, nil)

	first := requestFor(t, made.world, made.a, made.seat)
	issued := issue(t, watching.transfers, first, made.world.Directory())
	requirePartFor(t, issued, made.a, made.n)

	second := first
	second.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	reissued := issue(t, watching.transfers, second, made.world.Directory())

	part := requirePartFor(t, reissued, made.a, made.n)
	require.Equal(t, second.AttemptID.UUID(), part.AttemptID)
	require.Equal(t, 2, watching.library.decrypted())
	require.Equal(t, second.AttemptID, storedAnswer(t, made.a, second.AccountID, 1, made.seat).AttemptID)
	require.Equal(t, 1, answerRows(t, made.a), "the replaced try's answer went with it")

	require.Equal(t, 1, partEvents(t, made.world, made.a).all)

	later := requestWith(made.world.Manifest(2), made.seat, first.BackupHash)
	requirePartFor(t, issue(t, watching.transfers, later, made.world.Directory()), made.a, made.n)
	require.Equal(t, 1, partEvents(t, made.world, made.a).all, "another key epoch recorded the same part again")
}

// Every buffer the issuer opened is zeroed however the issue ends: the
// opened recovery key and the decrypted part, after a success, a seal that
// fails, a recipient the directory lies about, a version that moved, a try
// that went, a cancelled context and a panic inside the seal.
func TestTheIssuerZeroesWhatItOpenedOnEveryExit(t *testing.T) {
	t.Parallel()

	errSealRefused := errors.New("the custodian refused to seal")

	cases := []struct {
		name     string
		change   func(t *testing.T, made issuing, cancel context.CancelFunc) func(*watchedCustody)
		dir      func(made issuing) transferservice.Directory
		panics   bool
		opensKey bool
		// exit checks that the issue ended where the case means it to.
		exit func(t *testing.T, outcome transfer.Outcome, err error)
	}{
		{name: "success", opensKey: true, exit: func(t *testing.T, outcome transfer.Outcome, err error) {
			t.Helper()
			require.NoError(t, err)
			require.NotNil(t, outcome.Part)
		}},
		{
			name:     "a seal that fails",
			opensKey: true,
			exit: func(t *testing.T, _ transfer.Outcome, err error) {
				t.Helper()
				require.ErrorIs(t, err, errSealRefused)
			},
			change: func(*testing.T, issuing, context.CancelFunc) func(*watchedCustody) {
				return func(c *watchedCustody) {
					c.seal = func() (artifact.Signed, error) { return artifact.Signed{}, errSealRefused }
				}
			},
		},
		{name: "a recipient the directory lies about", exit: func(t *testing.T, _ transfer.Outcome, err error) {
			t.Helper()
			require.ErrorIs(t, err, errorz.BackendFailure)
		}, dir: func(made issuing) transferservice.Directory {
			directory := made.world.Directory()
			directory.Answer(pairing.SignerBundle{
				SignerID: made.n.ID, IdentityPublicKey: made.n.Identity.IdentityPublicKey,
				EncryptionPublicKey: made.b.Identity.EncryptionPublicKey,
			})

			return directory
		}},
		{
			name:     "a version that moved",
			opensKey: true,
			exit: func(t *testing.T, outcome transfer.Outcome, err error) {
				t.Helper()
				require.NoError(t, err)
				requireErrorFrame(t, outcome, transfer.ReasonVersionMoved)
			},
			change: func(t *testing.T, made issuing, _ context.CancelFunc) func(*watchedCustody) {
				t.Helper()

				return func(c *watchedCustody) { c.sealed = func() { made.world.Replace(t, made.b) } }
			},
		},
		{
			name:     "a try that went",
			opensKey: true,
			exit: func(t *testing.T, outcome transfer.Outcome, err error) {
				t.Helper()
				require.NoError(t, err)
				requireErrorFrame(t, outcome, transfer.ReasonTryGone)
			},
			change: func(t *testing.T, made issuing, _ context.CancelFunc) func(*watchedCustody) {
				t.Helper()

				return func(c *watchedCustody) {
					c.sealed = func() {
						_, err := made.a.Database.Owner.Exec(t.Context(), "DELETE FROM transfer_tries")
						require.NoError(t, err)
					}
				}
			},
		},
		{
			name:     "a cancelled context",
			opensKey: true,
			exit: func(t *testing.T, _ transfer.Outcome, err error) {
				t.Helper()
				require.ErrorIs(t, err, context.Canceled)
			},
			change: func(_ *testing.T, _ issuing, cancel context.CancelFunc) func(*watchedCustody) {
				return func(c *watchedCustody) { c.opened = cancel }
			},
		},
		{name: "a panic inside the seal", opensKey: true, panics: true,
			exit: func(t *testing.T, _ transfer.Outcome, _ error) {
				t.Helper()
				t.Error("the issue returned instead of panicking in the seal")
			},
			change: func(*testing.T, issuing, context.CancelFunc) func(*watchedCustody) {
				return func(c *watchedCustody) {
					c.seal = func() (artifact.Signed, error) { panic("the custodian panicked") }
				}
			}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			made := newIssuing(t, transfertest.LayoutTwo)
			ctx, cancel := context.WithCancel(t.Context())

			defer cancel()

			var change func(*watchedCustody)
			if tc.change != nil {
				change = tc.change(t, made, cancel)
			}

			watching := watch(t, made.world, made.a, change)

			var directory transferservice.Directory = made.world.Directory()
			if tc.dir != nil {
				directory = tc.dir(made)
			}

			req := requestFor(t, made.world, made.a, made.seat)

			func() {
				defer func() {
					recovered := recover()
					require.Equal(t, tc.panics, recovered != nil, "panicked: %v", recovered)
				}()

				outcome, err := watching.transfers.Issue(ctx, req, directory)
				tc.exit(t, outcome, err)
			}()

			secrets := watching.secrets()
			if tc.opensKey {
				require.NotEmpty(t, secrets, "the case opened no key")
			} else {
				require.Zero(t, watching.custody.keysOpened())
			}

			requireAllZero(t, secrets)
		})
	}
}

// A directory that answers N with a key whose fingerprint is not the one A's
// own version records gives no part: the issue fails, nothing is stored and
// no recovery key is opened.
func TestTheRecipientIsTheHolderInTheNodesOwnVersion(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	watching := watch(t, made.world, made.a, nil)
	directory := made.world.Directory()
	directory.Answer(pairing.SignerBundle{
		SignerID: made.n.ID, IdentityPublicKey: made.n.Identity.IdentityPublicKey,
		EncryptionPublicKey: made.b.Identity.EncryptionPublicKey,
	})

	outcome, err := watching.transfers.Issue(t.Context(), requestFor(t, made.world, made.a, made.seat), directory)
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Equal(t, transfer.Outcome{}, outcome)
	require.Equal(t, 1, directory.Asked())
	require.Zero(t, watching.custody.keysOpened())
	require.Zero(t, answerRows(t, made.a))

	require.Zero(t, partEvents(t, made.world, made.a).all)
}

// A request whose deadline is not after now, or lies beyond its manifest's
// window, is refused before anything is admitted or opened.
func TestAnExpiredRequestOpensNothing(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	watching := watch(t, made.world, made.a, nil)

	elapsed := requestFor(t, made.world, made.a, made.seat)
	elapsed.DeadlineUnixMs = time.Now().UnixMilli()
	requireErrorFrame(t, issue(t, watching.transfers, elapsed, made.world.Directory()), transfer.ReasonExpired)

	beyond := requestFor(t, made.world, made.a, made.seat)
	beyond.DeadlineUnixMs = made.world.Manifest(1).ExpiresAtUnixMs + time.Hour.Milliseconds()
	requireErrorFrame(t, issue(t, watching.transfers, beyond, made.world.Directory()), transfer.ReasonManifestInvalid)

	require.Zero(t, watching.custody.keysOpened())
	require.Zero(t, tryRows(t, made.a))
	require.Zero(t, answerRows(t, made.a))
}

// N, asked for its own seat, answers the error frame.
func TestARequestForTheNodesOwnSeatIsRefused(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	watching := watch(t, made.world, made.n, nil)

	req := requestWith(made.world.Manifest(1), made.seat, copyHash(t, made.world, made.a, made.seat))
	req.Certificate = transfertest.CertificateFrame(made.world.Account.Certificate)

	requireErrorFrame(t, issue(t, watching.transfers, req, made.world.Directory()), transfer.ReasonOwnSeatRequested)
	require.Zero(t, watching.custody.keysOpened())
	require.Zero(t, answerRows(t, made.n))
}

// A version that becomes final for A between the seal and the unit that
// would store the part makes the unit refuse: version_moved, no answer and
// no event.
func TestAPartDecryptedBeforeTheVersionMovedIsNotStored(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	watching := watch(t, made.world, made.a, func(c *watchedCustody) {
		c.sealed = func() { made.world.Replace(t, made.b) }
	})

	outcome := issue(t, watching.transfers, requestFor(t, made.world, made.a, made.seat), made.world.Directory())

	requireErrorFrame(t, outcome, transfer.ReasonVersionMoved)
	require.Equal(t, 1, watching.library.decrypted())
	require.Zero(t, answerRows(t, made.a))

	require.Zero(t, partEvents(t, made.world, made.a).all)
}

// A vault marked as restored from a backup between the seal and the unit
// that would store the part makes the unit refuse as the admission does:
// restored_vault, no answer and no event.
func TestAPartDecryptedBeforeTheVaultWasMarkedIsNotStored(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	watching := watch(t, made.world, made.a, func(c *watchedCustody) {
		c.sealed = func() {
			_, err := made.a.Database.Owner.Exec(context.WithoutCancel(t.Context()),
				"UPDATE vaults SET restored_from_backup = true WHERE vault_id = $1", made.world.VaultID().UUID())
			require.NoError(t, err)
		}
	})

	outcome := issue(t, watching.transfers, requestFor(t, made.world, made.a, made.seat), made.world.Directory())

	requireErrorFrame(t, outcome, transfer.ReasonRestoredVault)
	require.Equal(t, 1, watching.library.decrypted())
	require.Zero(t, answerRows(t, made.a))

	require.Zero(t, partEvents(t, made.world, made.a).all)
}

// A try deleted between the seal and the unit -- aborted, swept or replaced
// -- makes the unit refuse: try_gone, and nothing is stored.
func TestAPartForAnAbortedTryIsNotStored(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	watching := watch(t, made.world, made.a, func(c *watchedCustody) {
		c.sealed = func() {
			_, err := made.a.Database.Owner.Exec(t.Context(), "DELETE FROM transfer_tries")
			require.NoError(t, err)
		}
	})

	outcome := issue(t, watching.transfers, requestFor(t, made.world, made.a, made.seat), made.world.Directory())

	requireErrorFrame(t, outcome, transfer.ReasonTryGone)
	require.Zero(t, answerRows(t, made.a))

	require.Zero(t, partEvents(t, made.world, made.a).all)
}

// One copy per seat and try: a request of the same try that names another
// backup hash for the seat is refused, and the stored answer stays.
func TestASecondHashForTheSameSeatAndTryIsRefused(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	transfers := made.world.Transfers(t, made.a)
	req := requestFor(t, made.world, made.a, made.seat)

	first := issue(t, transfers, req, made.world.Directory())
	require.NotNil(t, first.Part)

	other := req
	other.BackupHash = copyHash(t, made.world, made.a, made.world.SeatOf(t, made.b))

	requireErrorFrame(t, issue(t, transfers, other, made.world.Directory()), transfer.ReasonCopyChanged)
	require.Equal(t, *first.Part, storedAnswer(t, made.a, req.AccountID, 1, made.seat).Part)
}

// lateJoining is a world in which J joined on L1's seat after the account
// was made and took part in a round under that version, which gave it a copy
// of L2's seat; the next version gives L2's seat to N. J holds no state of
// the account.
type lateJoining struct {
	world *transfertest.World
	a     *transfertest.Party
	j     *transfertest.Party
	n     *transfertest.Party
	seat  string
}

func newLateJoining(t *testing.T) lateJoining {
	t.Helper()

	world := transfertest.NewWorld(t, backuptest.AnyTwo, transfertest.LayoutTwo)
	a, firstLost, secondLost := world.Parties[0], world.Parties[1], world.Parties[2]

	j := world.Replace(t, firstLost)
	world.Round(t)

	seat := world.SeatOf(t, secondLost)
	n := world.Replace(t, secondLost)

	return lateJoining{world: world, a: a, j: j, n: n, seat: seat}
}

// keepHistory has party keep the account's first certificate as history, as
// the control plane's certificate makes it.
func keepHistory(t *testing.T, world *transfertest.World, party *transfertest.Party) {
	t.Helper()

	recorded, err := world.Histories(t, party).Record(t.Context(), world.Account.ID,
		*transfertest.CertificateFrame(world.Account.Certificate))
	require.NoError(t, err)
	require.Equal(t, transfer.RecordedStored, recorded)
}

// J, which joined after the account was made and holds its first
// certificate as history, issues its part for N from the copy a round under
// its own first version gave it.
func TestALateJoinerIssuesAPart(t *testing.T) {
	t.Parallel()

	made := newLateJoining(t)
	keepHistory(t, made.world, made.j)

	req := requestFor(t, made.world, made.j, made.seat)
	outcome := issue(t, made.world.Transfers(t, made.j), req, made.world.Directory())

	requirePartFor(t, outcome, made.j, made.n)

	require.Equal(t, partEventCount{all: 1, underAccount: 0}, partEvents(t, made.world, made.j),
		"J holds no row of the account: the event is filed under the vault")
}

// A request carries the certificate a node without state of the account
// starts from: J without history keeps it and issues the part. A certificate
// that does not verify is the error frame and leaves neither history nor
// try; with no certificate, or one J cannot judge yet, J answers nothing and
// stores nothing.
func TestARequestCarriesTheCertificateANodeWithoutStateNeeds(t *testing.T) {
	t.Parallel()

	t.Run("the request's certificate is kept and the part issued", func(t *testing.T) {
		t.Parallel()

		made := newLateJoining(t)
		req := requestFor(t, made.world, made.j, made.seat)
		req.Certificate = transfertest.CertificateFrame(made.world.Account.Certificate)

		requirePartFor(t, issue(t, made.world.Transfers(t, made.j), req, made.world.Directory()), made.j, made.n)
		require.Equal(t, 1, historyRows(t, made.j))
	})

	t.Run("a certificate that does not verify", func(t *testing.T) {
		t.Parallel()

		made := newLateJoining(t)
		req := requestFor(t, made.world, made.j, made.seat)
		req.Certificate = transfertest.CertificateFrame(made.world.Account.Certificate)
		req.Certificate.Acceptances = req.Certificate.Acceptances[:1]

		requireErrorFrame(t, issue(t, made.world.Transfers(t, made.j), req, made.world.Directory()),
			transfer.ReasonBaseInvalid)
		require.Zero(t, historyRows(t, made.j))
		require.Zero(t, tryRows(t, made.j))
		require.Zero(t, answerRows(t, made.j))
	})

	t.Run("no certificate", func(t *testing.T) {
		t.Parallel()

		made := newLateJoining(t)
		req := requestFor(t, made.world, made.j, made.seat)

		outcome := issue(t, made.world.Transfers(t, made.j), req, made.world.Directory())
		require.Equal(t, transfer.Outcome{Silent: transfer.ReasonBaseNotYet}, outcome)
		require.Zero(t, historyRows(t, made.j))
		require.Zero(t, tryRows(t, made.j))
	})

	t.Run("a certificate the node cannot judge yet", func(t *testing.T) {
		t.Parallel()

		made := newLateJoining(t)

		// Another account, certified under a version that follows J's
		// current one and that J has not taken.
		keep := []backuptest.Party{made.a.Party, made.j.Party}
		stranger := backuptest.NewParties(t, 1)[0]
		next := backuptest.Successor(t, made.world.Current, keep, stranger, made.n.ID)
		holders := []backuptest.Party{made.a.Party, made.j.Party, stranger}
		sortParties(holders)
		later := backuptest.CertifiedAccount(t, holders, next.Manifest, transfertest.Chains())

		manifest := later.Manifest
		manifest.KeyEpoch = 1
		manifest.CreatedAtUnixMs = time.Now().Add(-time.Minute).UnixMilli()
		manifest.ExpiresAtUnixMs = time.Now().Add(time.Hour).UnixMilli()

		req := requestWith(manifest, made.seat, copyHash(t, made.world, made.j, made.seat))
		req.Certificate = transfertest.CertificateFrame(later.Certificate)

		outcome := issue(t, made.world.Transfers(t, made.j), req, made.world.Directory())
		require.Equal(t, transfer.Outcome{Silent: transfer.ReasonBaseNotYet}, outcome)
		require.Zero(t, historyRows(t, made.j))
		require.Zero(t, tryRows(t, made.j))
	})
}

// J's admission of the try counts the account against J's limit; at the
// limit, the request is refused over_limit and no part is issued.
func TestALateJoinerCountsTheAccountAgainstItsLimit(t *testing.T) {
	t.Parallel()

	t.Run("the try is counted", func(t *testing.T) {
		t.Parallel()

		made := newLateJoining(t)
		keepHistory(t, made.world, made.j)

		before := countNonterminal(t, made.j)
		requirePartFor(t, issue(t, made.world.Transfers(t, made.j), requestFor(t, made.world, made.j, made.seat),
			made.world.Directory()), made.j, made.n)
		require.Equal(t, before+1, countNonterminal(t, made.j))
	})

	t.Run("at the limit", func(t *testing.T) {
		t.Parallel()

		made := newLateJoining(t)
		keepHistory(t, made.world, made.j)
		holdOtherAccount(t, made.world, made.j)
		made.world.Settle(t, made.j, 1)

		watching := watch(t, made.world, made.j, nil)
		outcome := issue(t, watching.transfers, requestFor(t, made.world, made.j, made.seat), made.world.Directory())

		requireErrorFrame(t, outcome, transfer.ReasonOverLimit)
		require.Zero(t, watching.custody.keysOpened())
		require.Zero(t, tryRows(t, made.j))
		require.Zero(t, answerRows(t, made.j))
	})
}

func countNonterminal(t *testing.T, party *transfertest.Party) int64 {
	t.Helper()

	counted, err := postgres.NewAccountRepo(party.Owner).CountNonterminal(t.Context())
	require.NoError(t, err)

	return counted
}

// holdOtherAccount stores another account of the world's vault on party, in
// provisioning, as a key generation that started there leaves it: it counts
// against the limit.
func holdOtherAccount(t *testing.T, world *transfertest.World, party *transfertest.Party) {
	t.Helper()

	manifest := world.Account.Manifest
	manifest.AccountID = uuid.Must(uuid.NewV7())
	manifest.VaultHash = world.Current.Hash()

	value, err := account.NewAccount(world.VaultID(), manifest, time.Now().UTC())
	require.NoError(t, err)

	epoch := &account.Epoch{
		AccountID: value.AccountID, KeyEpoch: 0, State: account.EpochStatePreparing,
		CreatedAt: value.CreatedAt, UpdatedAt: value.CreatedAt,
	}

	require.NoError(t, postgres.NewManager(party.Owner).Do(t.Context(), func(ctx context.Context) error {
		created, _, createErr := postgres.NewAccountRepo(party.Owner).Create(ctx, value, epoch)
		require.True(t, created)

		return createErr
	}))
}

// An account an earlier build made -- a first-layout vault, whose seats are
// its signers' names, and a first-layout certificate -- is restored like any
// other: A issues its part for N.
func TestAnIssuerOfAnEarlierBuildsAccountIssuesAPart(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutOne)
	req := requestFor(t, made.world, made.a, made.seat)

	part := requirePartFor(t, issue(t, made.world.Transfers(t, made.a), req, made.world.Directory()), made.a, made.n)
	require.Equal(t, made.seat, part.Seat)
}

// silentDirectory is a hub's directory that never answers: every lookup
// waits until its context ends.
type silentDirectory struct{}

func (silentDirectory) ResolveSigners(ctx context.Context, _ []ids.SignerID) ([]pairing.SignerBundle, error) {
	<-ctx.Done()

	return nil, errors.New("the lookup was given up")
}

// A directory that never answers holds the issuer no longer than the node's
// own bound, however far ahead the request's deadline lies: the lookup is
// the node's own failure, nothing is sent or stored, and the request is
// answered when the hub sends it again with a directory that answers.
func TestADirectoryThatNeverAnswersHoldsTheIssuerOnlyItsBound(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)

	// The service's clock runs the bound short of the wall clock, so the
	// bound falls a moment from now while the request's deadline lies ten
	// minutes ahead.
	params := made.world.TransfersParams(t, made.a)
	params.Now = func() time.Time {
		return time.Now().UTC().Add(-transferservice.RecipientLookupBound + 300*time.Millisecond)
	}
	transfers := transfertest.Compose(t, params)
	req := requestFor(t, made.world, made.a, made.seat)

	started := time.Now()
	outcome, err := transfers.Issue(t.Context(), req, silentDirectory{})
	require.Error(t, err)
	require.Less(t, time.Since(started), 10*time.Second, "the lookup outlived the node's bound")
	require.Equal(t, transfer.Outcome{}, outcome, "a lookup that never ended was answered")
	require.Zero(t, answerRows(t, made.a))
	require.Zero(t, partEvents(t, made.world, made.a).all)

	requirePartFor(t, issue(t, made.world.Transfers(t, made.a), req, made.world.Directory()), made.a, made.n)
}
