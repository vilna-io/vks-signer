package announcementresponder_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The backup plane hands the backup frames of one session to the backup
// rounds and announces the node's recovery keys on that session. Everything
// here runs against doubles the test reads.

// fakeKeys is the node's recovery keys as the plane sees them: what the next
// pass issues, what the node holds, and how often each was asked.
type fakeKeys struct {
	mu      sync.Mutex
	due     []backup.OwnKey
	held    []backup.OwnKey
	limits  []int
	newests int
}

func (k *fakeKeys) IssueDue(_ context.Context, limit int) ([]backup.OwnKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.limits = append(k.limits, limit)
	issued := k.due
	k.held = append(k.held, issued...)
	k.due = nil

	return issued, nil
}

func (k *fakeKeys) Newest(context.Context) ([]backup.OwnKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.newests++

	return append([]backup.OwnKey(nil), k.held...), nil
}

func (k *fakeKeys) issueCalls() int {
	k.mu.Lock()
	defer k.mu.Unlock()

	return len(k.limits)
}

func (k *fakeKeys) newestCalls() int {
	k.mu.Lock()
	defer k.mu.Unlock()

	return k.newests
}

// fakeRounds is the backup rounds as the plane sees them: the classes that
// reached each stage and the outcome each stage answers.
type fakeRounds struct {
	mu      sync.Mutex
	reached []string
	answer  backup.Outcome
	err     error
}

func (r *fakeRounds) Start(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	return r.record("Start")
}

func (r *fakeRounds) Verify(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	return r.record("Verify")
}

func (r *fakeRounds) Confirm(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	return r.record("Confirm")
}

func (r *fakeRounds) record(stage string) (backup.Outcome, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.reached = append(r.reached, stage)

	return r.answer, r.err
}

func (r *fakeRounds) stages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]string(nil), r.reached...)
}

// backupLink records what the session's writer took, and can be made to
// take nothing, as a session that is ending does.
type backupLink struct {
	mu     sync.Mutex
	frames []pairing.SignerFrame
	refuse bool
}

func (l *backupLink) link() workersannouncementresponder.Link {
	return workersannouncementresponder.Link{
		Send:      func(frame pairing.SignerFrame) bool { return l.take(frame) },
		Await:     func(_ context.Context, frame pairing.SignerFrame) bool { return l.take(frame) },
		Directory: nil,
	}
}

func (l *backupLink) take(frame pairing.SignerFrame) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.refuse {
		return false
	}

	l.frames = append(l.frames, frame)

	return true
}

func (l *backupLink) setRefusing(refuse bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.refuse = refuse
}

func (l *backupLink) sent() []pairing.SignerFrame {
	l.mu.Lock()
	defer l.mu.Unlock()

	return append([]pairing.SignerFrame(nil), l.frames...)
}

func ownKey(tag byte) backup.OwnKey {
	return backup.OwnKey{
		VaultID: ids.VaultID(uuid.New()),
		Issue:   1,
		Announcement: backup.Signed{
			Canonical:         []byte{tag, 0x01},
			IdentitySignature: bytes.Repeat([]byte{tag}, 64),
		},
	}
}

func backupPlane(announced bool, keys *fakeKeys, rounds *fakeRounds) *workersannouncementresponder.BackupPlane {
	return restorePlane(announced, false, keys, rounds, new(fakeTransfers))
}

// restorePlane is backupPlane under a build that announces share restore
// as restore says, aborting tries through transfers.
func restorePlane(
	announced, restore bool, keys *fakeKeys, rounds *fakeRounds, transfers *fakeTransfers,
) *workersannouncementresponder.BackupPlane {
	return workersannouncementresponder.NewBackupPlane(workersannouncementresponder.BackupPlaneParams{
		Announced: announced,
		Restore:   workersannouncementresponder.RestoreAnnouncement(restore),
		Rounds:    rounds,
		Keys:      keys,
		Transfers: transfers,
	})
}

// tryAbort is the hub's abort of an attempt as the session offers it to
// the backup strand.
func tryAbort() pairing.BackupFrame {
	accountID := ids.AccountID(uuid.New())

	return pairing.BackupFrame{
		Class: pairing.BackupClassTryAbort, AccountID: accountID,
		Abort: &pairing.CeremonyAbort{
			AttemptID: ids.AttemptID(uuid.New()), AccountID: accountID, AccountManifestHash: "sha256:" + hostileHex,
		},
	}
}

// hostileHex stands for a hash the hub chose.
const hostileHex = "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed"

// announcedVaults is the vault of every recovery key announcement sent, by
// the announcement bytes.
func announcedVaults(t *testing.T, frames []pairing.SignerFrame, keys ...backup.OwnKey) []ids.VaultID {
	t.Helper()

	var vaults []ids.VaultID

	for _, frame := range frames {
		require.Equal(t, pairing.SignerFrameRecoveryKeyAnnouncement, frame.Kind)
		require.NotNil(t, frame.Artifact)

		for _, key := range keys {
			if bytes.Equal(frame.Artifact.Canonical, key.Announcement.Canonical) {
				require.Equal(t, key.Announcement.IdentitySignature, frame.Artifact.IdentitySignature)

				vaults = append(vaults, key.VaultID)
			}
		}
	}

	return vaults
}

func TestAnnouncementsAreSentOncePerSession(t *testing.T) {
	t.Parallel()

	first, second := ownKey(0xa1), ownKey(0xa2)
	keys := &fakeKeys{held: []backup.OwnKey{first, second}}
	plane := backupPlane(true, keys, &fakeRounds{})

	link := &backupLink{}
	session := plane.Attach(link.link())

	require.NoError(t, session.KeyPass(t.Context()))
	require.ElementsMatch(t, []ids.VaultID{first.VaultID, second.VaultID},
		announcedVaults(t, link.sent(), first, second), "the attach did not announce each vault once")

	require.NoError(t, session.KeyPass(t.Context()))
	require.Len(t, link.sent(), 2, "a second pass of the session announced a key again")

	again := &backupLink{}
	next := plane.Attach(again.link())

	require.NoError(t, next.KeyPass(t.Context()))
	require.ElementsMatch(t, []ids.VaultID{first.VaultID, second.VaultID},
		announcedVaults(t, again.sent(), first, second), "a new session was not told the keys again")

	require.Equal(t, 3, keys.issueCalls())
	require.Equal(t, []int{backup.KeyPassBatch, backup.KeyPassBatch, backup.KeyPassBatch}, keys.limits)
}

func TestAnIssuedKeyIsAnnouncedAtOnce(t *testing.T) {
	t.Parallel()

	held := ownKey(0xb1)
	keys := &fakeKeys{held: []backup.OwnKey{held}}
	plane := backupPlane(true, keys, &fakeRounds{})

	link := &backupLink{}
	session := plane.Attach(link.link())
	require.NoError(t, session.KeyPass(t.Context()))
	require.Len(t, link.sent(), 1)

	issued := ownKey(0xb2)

	keys.mu.Lock()
	keys.due = []backup.OwnKey{issued}
	keys.mu.Unlock()

	require.NoError(t, session.KeyPass(t.Context()))
	require.Equal(t, []ids.VaultID{held.VaultID, issued.VaultID}, announcedVaults(t, link.sent(), held, issued),
		"the issued key was not announced in the pass that issued it, or was announced twice")
}

func TestAKeyTheLinkDidNotTakeIsSentAgain(t *testing.T) {
	t.Parallel()

	key := ownKey(0xc1)
	plane := backupPlane(true, &fakeKeys{held: []backup.OwnKey{key}}, &fakeRounds{})

	link := &backupLink{}
	link.setRefusing(true)

	session := plane.Attach(link.link())
	require.NoError(t, session.KeyPass(t.Context()))
	require.Empty(t, link.sent())

	link.setRefusing(false)

	require.NoError(t, session.KeyPass(t.Context()))
	require.Equal(t, []ids.VaultID{key.VaultID}, announcedVaults(t, link.sent(), key),
		"a key the link did not take was taken as sent")
}

//nolint:paralleltest // swaps the global zerolog writer.
func TestTheBackupPlaneSendsNothingUntilTheCapabilityIsAnnounced(t *testing.T) {
	var logs bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(&logs)

	t.Cleanup(func() { log.Logger = previous })

	keys := &fakeKeys{held: []backup.OwnKey{ownKey(0xd1)}, due: []backup.OwnKey{ownKey(0xd2)}}
	rounds := &fakeRounds{answer: backup.Outcome{Answer: &backup.Signed{Canonical: []byte{1}}}}
	plane := backupPlane(false, keys, rounds)

	link := &backupLink{}
	session := plane.Attach(link.link())

	require.NoError(t, session.KeyPass(t.Context()))

	for _, class := range pairing.BackupClassValues() {
		answer, outcome, err := session.Handle(t.Context(), pairing.BackupFrame{Class: class})
		require.NoError(t, err)
		require.Nil(t, answer, "a %s frame was answered before the capability was announced", class)
		require.Equal(t, backup.Outcome{}, outcome)
	}

	require.Zero(t, keys.issueCalls(), "a key was issued before the capability was announced")
	require.Zero(t, keys.newestCalls(), "the held keys were read before the capability was announced")
	require.Empty(t, rounds.stages(), "a backup frame reached the rounds before the capability was announced")
	require.Empty(t, link.sent())
	require.Empty(t, logs.String(), "dropping a backup frame before the capability was announced was logged")
}

// Each class reaches its own stage, and an answer travels as the frame its
// class answers with, the stored bytes as they are.
func TestEachBackupClassReachesItsStage(t *testing.T) {
	t.Parallel()

	answer := &backup.Signed{Canonical: []byte("canonical"), IdentitySignature: bytes.Repeat([]byte{0x5e}, 64)}

	for _, want := range []struct {
		class pairing.BackupClass
		stage string
		kind  pairing.SignerFrameKind
	}{
		{class: pairing.BackupClassRoundStart, stage: "Start", kind: pairing.SignerFrameShareBackup},
		{class: pairing.BackupClassShareBackups, stage: "Verify", kind: pairing.SignerFrameBackupAttestation},
	} {
		class := want.class
		rounds := &fakeRounds{answer: backup.Outcome{Answer: answer}}
		session := backupPlane(true, &fakeKeys{}, rounds).Attach((&backupLink{}).link())

		frame, outcome, err := session.Handle(t.Context(), pairing.BackupFrame{Class: class})
		require.NoError(t, err)
		require.Equal(t, []string{want.stage}, rounds.stages())
		require.Equal(t, answer, outcome.Answer)
		require.NotNil(t, frame)
		require.Equal(t, want.kind, frame.Kind)
		require.Equal(t, answer.Canonical, frame.Artifact.Canonical)
		require.Equal(t, answer.IdentitySignature, frame.Artifact.IdentitySignature)
	}

	rounds := &fakeRounds{}
	session := backupPlane(true, &fakeKeys{}, rounds).Attach((&backupLink{}).link())

	frame, _, err := session.Handle(t.Context(), pairing.BackupFrame{Class: pairing.BackupClassRoundResult})
	require.NoError(t, err)
	require.Nil(t, frame, "a confirmed result was answered")
	require.Equal(t, []string{"Confirm"}, rounds.stages())

	refused := &fakeRounds{answer: backup.Outcome{Refused: true, Reason: backup.RefusalNoStart}}
	session = backupPlane(true, &fakeKeys{}, refused).Attach((&backupLink{}).link())

	frame, outcome, err := session.Handle(t.Context(), pairing.BackupFrame{Class: pairing.BackupClassShareBackups})
	require.NoError(t, err)
	require.Nil(t, frame, "a refused frame was answered")
	require.True(t, outcome.Refused)
	require.Equal(t, backup.RefusalNoStart, outcome.Reason)
}

// A try abort reaches the transfers as the hub sent it, and is never
// answered: an abort is a statement, and the node has nothing to say back.
// A failure of the node's own comes back as the stage's error.
func TestATryAbortReachesTheTransfersAndIsNotAnswered(t *testing.T) {
	t.Parallel()

	transfers := new(fakeTransfers)
	rounds := &fakeRounds{}
	session := restorePlane(true, true, &fakeKeys{}, rounds, transfers).Attach((&backupLink{}).link())
	frame := tryAbort()

	answer, outcome, err := session.Handle(t.Context(), frame)
	require.NoError(t, err)
	require.Nil(t, answer, "a try abort was answered")
	require.Equal(t, backup.Outcome{}, outcome)
	require.Equal(t, []pairing.CeremonyAbort{*frame.Abort}, transfers.abortCalls())
	require.Empty(t, rounds.stages(), "a try abort reached a backup round")

	failing := &fakeTransfers{abortErr: errors.New("the database is away")}
	session = restorePlane(true, true, &fakeKeys{}, &fakeRounds{}, failing).Attach((&backupLink{}).link())

	answer, _, err = session.Handle(t.Context(), tryAbort())
	require.ErrorIs(t, err, failing.abortErr)
	require.Nil(t, answer)
}

// Until the build announces share restore no try abort reaches the
// transfers, and none is answered.
func TestATryAbortIsDroppedUntilShareRestoreIsAnnounced(t *testing.T) {
	t.Parallel()

	transfers := new(fakeTransfers)
	session := restorePlane(true, false, &fakeKeys{}, &fakeRounds{}, transfers).Attach((&backupLink{}).link())

	answer, outcome, err := session.Handle(t.Context(), tryAbort())
	require.NoError(t, err)
	require.Nil(t, answer)
	require.Equal(t, backup.Outcome{}, outcome)
	require.Empty(t, transfers.abortCalls(), "a try abort reached the transfers before share restore was announced")
}
