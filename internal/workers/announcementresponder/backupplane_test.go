package announcementresponder_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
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
// reached each stage and the outcome each stage answers, and the inventory
// requests that reached the rounds with what they answer.
type fakeRounds struct {
	mu      sync.Mutex
	reached []string
	answer  backup.Outcome
	err     error

	asked  []inventoryAsk
	list   *pairing.InventoryList
	reason transfer.Reason
}

// inventoryAsk is the vault and account an inventory request reached the
// rounds with.
type inventoryAsk struct {
	vaultID   ids.VaultID
	accountID ids.AccountID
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

func (r *fakeRounds) Inventory(
	_ context.Context, vaultID ids.VaultID, accountID ids.AccountID,
) (*pairing.InventoryList, transfer.Reason, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.asked = append(r.asked, inventoryAsk{vaultID: vaultID, accountID: accountID})

	return r.list, r.reason, r.err
}

func (r *fakeRounds) inventories() []inventoryAsk {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]inventoryAsk(nil), r.asked...)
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
		answer, verdict, err := session.Handle(t.Context(), pairing.BackupFrame{Class: class})
		require.NoError(t, err)
		require.Nil(t, answer, "a %s frame was answered before the capability was announced", class)
		require.Equal(t, pairing.FrameVerdict{}, verdict)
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

		frame, verdict, err := session.Handle(t.Context(), pairing.BackupFrame{Class: class})
		require.NoError(t, err)
		require.Equal(t, []string{want.stage}, rounds.stages())
		require.Equal(t, pairing.FrameVerdict{}, verdict)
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

	frame, verdict, err := session.Handle(t.Context(), pairing.BackupFrame{Class: pairing.BackupClassShareBackups})
	require.NoError(t, err)
	require.Nil(t, frame, "a refused frame was answered")
	require.Equal(t, pairing.FrameVerdict{Refused: true, Reason: backup.RefusalNoStart.String()}, verdict)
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

	answer, verdict, err := session.Handle(t.Context(), frame)
	require.NoError(t, err)
	require.Nil(t, answer, "a try abort was answered")
	require.Equal(t, pairing.FrameVerdict{}, verdict)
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

	answer, verdict, err := session.Handle(t.Context(), tryAbort())
	require.NoError(t, err)
	require.Nil(t, answer)
	require.Equal(t, pairing.FrameVerdict{}, verdict)
	require.Empty(t, transfers.abortCalls(), "a try abort reached the transfers before share restore was announced")
}

// fakeRestores is the transfers' restores as the plane sees them: every
// request and bundle that reached them, the directory each request came
// with, and the outcome they answer.
type fakeRestores struct {
	mu          sync.Mutex
	requests    []pairing.RestoreRequest
	bundles     []pairing.RestoreBundle
	directories []workersannouncementresponder.Directory
	outcome     transfer.Outcome
	err         error
}

func (f *fakeRestores) Issue(
	_ context.Context, req pairing.RestoreRequest, directory workersannouncementresponder.Directory,
) (transfer.Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, req)
	f.directories = append(f.directories, directory)

	return f.outcome, f.err
}

func (f *fakeRestores) Restore(_ context.Context, bundle pairing.RestoreBundle) (transfer.Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.bundles = append(f.bundles, bundle)

	return f.outcome, f.err
}

func (f *fakeRestores) reached() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.requests) + len(f.bundles)
}

// restoresPlane is a plane under a build that announces share backups, and
// share restore as restore says, handing restore frames to restores on the
// clock now.
func restoresPlane(
	restore bool, restores *fakeRestores, now func() time.Time,
) *workersannouncementresponder.BackupPlane {
	return workersannouncementresponder.NewBackupPlane(workersannouncementresponder.BackupPlaneParams{
		Announced: true, Restore: workersannouncementresponder.RestoreAnnouncement(restore),
		Rounds: &fakeRounds{}, Keys: &fakeKeys{}, Transfers: new(fakeTransfers), Restores: restores, Now: now,
	})
}

// stubDirectory is a session's directory the plane hands on, never asks.
type stubDirectory struct{}

func (stubDirectory) ResolveSigners(context.Context, []ids.SignerID) ([]pairing.SignerBundle, error) {
	return nil, errors.New("the plane itself asked the directory")
}

func restoreRequest() pairing.BackupFrame {
	accountID := ids.AccountID(uuid.New())

	return pairing.BackupFrame{
		Class: pairing.BackupClassRestoreRequest, AccountID: accountID,
		Request: &pairing.RestoreRequest{
			AccountID: accountID, AttemptID: ids.AttemptID(uuid.New()), Manifest: []byte("manifest"),
			Seat: "urn:vks:seat:" + uuid.NewString(), BackupHash: "sha256:" + hostileHex, DeadlineUnixMs: 1,
		},
	}
}

func restoreBundle() pairing.BackupFrame {
	accountID := ids.AccountID(uuid.New())

	return pairing.BackupFrame{
		Class: pairing.BackupClassRestoreBundle, AccountID: accountID,
		Bundle: &pairing.RestoreBundle{AccountID: accountID, AttemptID: ids.AttemptID(uuid.New())},
	}
}

// attemptOf is the account and attempt a restore frame names.
func attemptOf(frame pairing.BackupFrame) (ids.AccountID, ids.AttemptID) {
	if frame.Request != nil {
		return frame.Request.AccountID, frame.Request.AttemptID
	}

	return frame.Bundle.AccountID, frame.Bundle.AttemptID
}

// Until the build announces share restore, no restore frame reaches the
// transfers, none is answered and nothing is logged: a hub that sends them to
// a node that did not announce them is told nothing.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestWithoutTheRestoreCapabilityRestoreFramesAreDropped(t *testing.T) {
	var logs bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(&logs)

	t.Cleanup(func() { log.Logger = previous })

	restores := &fakeRestores{outcome: transfer.Outcome{Part: &transfer.Signed{Canonical: []byte("part")}}}
	session := restoresPlane(false, restores, nil).Attach((&backupLink{}).link())

	for _, frame := range []pairing.BackupFrame{restoreRequest(), restoreBundle()} {
		answer, verdict, err := session.Handle(t.Context(), frame)
		require.NoError(t, err)
		require.Nil(t, answer, "a %s was answered before share restore was announced", frame.Class)
		require.Equal(t, pairing.FrameVerdict{}, verdict)
	}

	require.Zero(t, restores.reached(), "a restore frame reached the transfers before share restore was announced")
	require.Empty(t, logs.String())
}

// A restore frame is answered as its outcome says, refused or not: a part
// travels as a part, the copy beside it only when the outcome carries one;
// an attestation as an attestation; a refusal as the error frame naming the
// frame's account and attempt, in the node's own words, with the verdict
// naming its reason; an outcome with nothing set is no frame. A request
// reaches the issuer with the session's directory.
func TestARestoreOutcomeIsAnsweredAsItSays(t *testing.T) {
	t.Parallel()

	part := &transfer.Signed{Canonical: []byte("part"), IdentitySignature: bytes.Repeat([]byte{0x01}, 64)}
	copied := &transfer.Signed{Canonical: []byte("copy"), IdentitySignature: bytes.Repeat([]byte{0x02}, 64)}
	attestation := &transfer.Signed{Canonical: []byte("attestation"), IdentitySignature: bytes.Repeat([]byte{3}, 64)}

	for _, frame := range []pairing.BackupFrame{restoreRequest(), restoreBundle()} {
		accountID, attemptID := attemptOf(frame)

		for name, tc := range map[string]struct {
			outcome transfer.Outcome
			check   func(t *testing.T, answer *pairing.SignerFrame, verdict pairing.FrameVerdict)
		}{
			"a part alone": {
				outcome: transfer.Outcome{Part: part},
				check: func(t *testing.T, answer *pairing.SignerFrame, verdict pairing.FrameVerdict) {
					t.Helper()
					require.Equal(t, &pairing.SignerFrame{
						Kind:     pairing.SignerFrameShareRestorePart,
						Artifact: &pairing.SignedArtifact{Canonical: part.Canonical, IdentitySignature: part.IdentitySignature},
					}, answer)
					require.Equal(t, pairing.FrameVerdict{}, verdict)
				},
			},
			"a part with its copy": {
				outcome: transfer.Outcome{Part: part, Backup: copied},
				check: func(t *testing.T, answer *pairing.SignerFrame, _ pairing.FrameVerdict) {
					t.Helper()
					require.Equal(t, pairing.SignerFrameShareRestorePart, answer.Kind)
					require.Equal(t, &pairing.SignedArtifact{
						Canonical: copied.Canonical, IdentitySignature: copied.IdentitySignature,
					}, answer.Attached)
				},
			},
			"an attestation": {
				outcome: transfer.Outcome{Attestation: attestation},
				check: func(t *testing.T, answer *pairing.SignerFrame, verdict pairing.FrameVerdict) {
					t.Helper()
					require.Equal(t, &pairing.SignerFrame{
						Kind: pairing.SignerFrameShareRestoreAttestation,
						Artifact: &pairing.SignedArtifact{
							Canonical: attestation.Canonical, IdentitySignature: attestation.IdentitySignature,
						},
					}, answer)
					require.Equal(t, pairing.FrameVerdict{}, verdict)
				},
			},
			"an expired attempt": {
				outcome: transfer.Outcome{Refusal: &transfer.Refusal{Expired: true, Reason: transfer.ReasonExpired}},
				check: func(t *testing.T, answer *pairing.SignerFrame, verdict pairing.FrameVerdict) {
					t.Helper()
					require.Equal(t, pairing.SignerFrameError, answer.Kind)
					require.Equal(t, pairing.ErrorAttemptExpired, answer.Error.Code)
					require.Equal(t, accountID, answer.Error.AccountID)
					require.Equal(t, attemptID, answer.Error.AttemptID)
					require.Equal(t, "this transfer's window has elapsed", answer.Error.Message)
					require.Equal(t, pairing.FrameVerdict{Refused: true, Reason: "expired"}, verdict)
				},
			},
			"a refusal": {
				outcome: transfer.Outcome{Refusal: &transfer.Refusal{Reason: transfer.ReasonVersionMoved}},
				check: func(t *testing.T, answer *pairing.SignerFrame, verdict pairing.FrameVerdict) {
					t.Helper()
					require.Equal(t, pairing.ErrorStaleAttempt, answer.Error.Code)
					require.Equal(t, attemptID, answer.Error.AttemptID)
					require.Equal(t, "the vault version moved while this transfer was admitted", answer.Error.Message)
					require.Equal(t, pairing.FrameVerdict{Refused: true, Reason: "version_moved"}, verdict)
				},
			},
			"nothing to say": {
				outcome: transfer.Outcome{Silent: transfer.ReasonBaseNotYet},
				check: func(t *testing.T, answer *pairing.SignerFrame, verdict pairing.FrameVerdict) {
					t.Helper()
					require.Nil(t, answer)
					require.Equal(t, pairing.FrameVerdict{}, verdict)
				},
			},
		} {
			restores := &fakeRestores{outcome: tc.outcome}
			session := restoresPlane(true, restores, nil).Attach(workersannouncementresponder.Link{
				Directory: stubDirectory{},
			})

			answer, verdict, err := session.Handle(t.Context(), frame)
			require.NoError(t, err, "%s %s", frame.Class, name)
			tc.check(t, answer, verdict)

			if frame.Request != nil {
				require.Equal(t, []pairing.RestoreRequest{*frame.Request}, restores.requests)
				require.Equal(t, []workersannouncementresponder.Directory{stubDirectory{}}, restores.directories)
			} else {
				require.Equal(t, []pairing.RestoreBundle{*frame.Bundle}, restores.bundles)
			}
		}
	}
}

// The node's own failure answers nothing, so the frame is handled again when
// the hub sends it again, a part or an attestation beside it included; a
// failure beside a refusal leaves the refusal standing, and its error frame
// is still answered.
func TestARestoreFailureAnswersNothingButARefusalBesideIt(t *testing.T) {
	t.Parallel()

	failure := errors.New("the database is away")

	restores := &fakeRestores{outcome: transfer.Outcome{}, err: failure}
	session := restoresPlane(true, restores, nil).Attach((&backupLink{}).link())

	answer, verdict, err := session.Handle(t.Context(), restoreBundle())
	require.ErrorIs(t, err, failure)
	require.Nil(t, answer)
	require.Equal(t, pairing.FrameVerdict{}, verdict)

	for name, beside := range map[string]transfer.Outcome{
		"a part":         {Part: &transfer.Signed{Canonical: []byte("part")}},
		"an attestation": {Attestation: &transfer.Signed{Canonical: []byte("attestation")}},
	} {
		failing := &fakeRestores{outcome: beside, err: failure}
		session = restoresPlane(true, failing, nil).Attach((&backupLink{}).link())

		answer, verdict, err = session.Handle(t.Context(), restoreRequest())
		require.ErrorIs(t, err, failure)
		require.Nil(t, answer, "%s beside the node's own failure was sent", name)
		require.Equal(t, pairing.FrameVerdict{}, verdict)
	}

	refused := &fakeRestores{
		outcome: transfer.Outcome{Refusal: &transfer.Refusal{Reason: transfer.ReasonOverLimit}}, err: failure,
	}
	session = restoresPlane(true, refused, nil).Attach((&backupLink{}).link())

	answer, verdict, err = session.Handle(t.Context(), restoreRequest())
	require.ErrorIs(t, err, failure)
	require.NotNil(t, answer, "the refusal beside the failure was not answered")
	require.Equal(t, pairing.SignerFrameError, answer.Kind)
	require.Equal(t, pairing.FrameVerdict{Refused: true, Reason: "over_limit"}, verdict)
}

// The node hands at most the budget of restore requests to the issuer, and
// apart from them at most the budget of bundles to the restorer, within an
// interval, whatever the hub sends and on whichever session: the rest are
// dropped unanswered, with a verdict naming why, until the interval of an
// earlier one has passed. A frame counts whatever it is answered with, a
// repeat answered from storage included, and a session attached later
// inherits what was spent.
func TestTheNodesRestoreFramesAreBudgeted(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		frame  func() pairing.BackupFrame
		other  func() pairing.BackupFrame
		reason string
	}{
		{frame: restoreRequest, other: restoreBundle, reason: "request_too_soon"},
		{frame: restoreBundle, other: restoreRequest, reason: "bundle_too_soon"},
	} {
		clock := newStepClock()

		// The same stored answer every time, as a repeat is answered.
		restores := &fakeRestores{outcome: transfer.Outcome{Part: &transfer.Signed{Canonical: []byte("stored")}}}
		plane := restoresPlane(true, restores, clock.now)
		session := plane.Attach((&backupLink{}).link())

		const budget = 128

		for range budget {
			answer, _, err := session.Handle(t.Context(), tc.frame())
			require.NoError(t, err)
			require.NotNil(t, answer)
			clock.advance(time.Millisecond)
		}

		answer, verdict, err := session.Handle(t.Context(), tc.frame())
		require.NoError(t, err)
		require.Nil(t, answer, "a frame past the budget was answered")
		require.Equal(t, pairing.FrameVerdict{Refused: true, Reason: tc.reason}, verdict)
		require.Equal(t, budget, restores.reached(), "a frame past the budget reached the transfers")

		answer, _, err = session.Handle(t.Context(), tc.other())
		require.NoError(t, err)
		require.NotNil(t, answer, "the other kind was counted against this budget")

		later := plane.Attach((&backupLink{}).link())
		answer, verdict, err = later.Handle(t.Context(), tc.frame())
		require.NoError(t, err)
		require.Nil(t, answer, "a later session started with a fresh budget")
		require.Equal(t, tc.reason, verdict.Reason)

		// A clock stepped back does not keep the window full.
		clock.advance(-time.Hour)

		answer, _, err = later.Handle(t.Context(), tc.frame())
		require.NoError(t, err)
		require.NotNil(t, answer, "a clock stepped back kept the window full")
	}
}

// The window passes: once an interval has gone by since the frames were
// taken, the budget is there again.
func TestTheRestoreBudgetComesBackOnceItsIntervalPassed(t *testing.T) {
	t.Parallel()

	clock := newStepClock()
	restores := &fakeRestores{outcome: transfer.Outcome{Part: &transfer.Signed{Canonical: []byte("part")}}}
	session := restoresPlane(true, restores, clock.now).Attach((&backupLink{}).link())

	for range 128 {
		_, _, err := session.Handle(t.Context(), restoreRequest())
		require.NoError(t, err)
	}

	answer, _, err := session.Handle(t.Context(), restoreRequest())
	require.NoError(t, err)
	require.Nil(t, answer)

	clock.advance(30 * time.Second)

	answer, _, err = session.Handle(t.Context(), restoreRequest())
	require.NoError(t, err)
	require.NotNil(t, answer, "the budget did not come back once the interval passed")
}

// Sessions take from the process's budget at once and together never pass
// it.
func TestConcurrentSessionsShareTheRestoreBudget(t *testing.T) {
	t.Parallel()

	clock := newStepClock()
	restores := &fakeRestores{outcome: transfer.Outcome{Part: &transfer.Signed{Canonical: []byte("part")}}}
	plane := restoresPlane(true, restores, clock.now)

	var wait sync.WaitGroup

	for range 4 {
		session := plane.Attach((&backupLink{}).link())

		wait.Go(func() {
			for range 64 {
				_, _, err := session.Handle(t.Context(), restoreRequest())
				require.NoError(t, err)
			}
		})
	}

	wait.Wait()
	require.Equal(t, 128, restores.reached())
}

// stepClock is a clock a test moves by hand, forward or back.
type stepClock struct {
	mu      sync.Mutex
	instant time.Time
}

func newStepClock() *stepClock {
	return &stepClock{mu: sync.Mutex{}, instant: time.Unix(1_800_000_000, 0)}
}

func (c *stepClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.instant
}

func (c *stepClock) advance(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.instant = c.instant.Add(by)
}

// inventoryRequest is the hub's request for the copies of a fresh account
// of a fresh vault.
func inventoryRequest() pairing.BackupFrame {
	return pairing.BackupFrame{
		Class:     pairing.BackupClassInventoryRequest,
		VaultID:   ids.VaultID(uuid.New()),
		AccountID: ids.AccountID(uuid.New()),
	}
}

// inventoryPlane is a plane under a build that announces share backups and
// not share restore, listing copies through rounds on the clock now.
func inventoryPlane(rounds *fakeRounds, now func() time.Time) *workersannouncementresponder.BackupPlane {
	return workersannouncementresponder.NewBackupPlane(workersannouncementresponder.BackupPlaneParams{
		Announced: true, Restore: false, Rounds: rounds, Keys: &fakeKeys{}, Transfers: new(fakeTransfers),
		Restores: &fakeRestores{}, Now: now,
	})
}

// An inventory request reaches the rounds with the vault and account it
// names, whether or not the build announces share restore, and is answered
// as its outcome says: a list as the backup inventory, sent as the rounds
// read it; no list for an account the node lists nothing of, with the
// reason as the verdict; and nothing beside the node's own failure, which
// is not a refusal.
func TestAnInventoryIsAnsweredAsItsOutcomeSays(t *testing.T) {
	t.Parallel()

	frame := inventoryRequest()
	list := &pairing.InventoryList{
		VaultID:   frame.VaultID,
		AccountID: frame.AccountID,
		Backups: []pairing.InventoryEntry{
			{Seat: "urn:vks:seat:" + uuid.NewString(), BackupHash: "sha256:" + hostileHex},
		},
	}

	rounds := &fakeRounds{list: list}
	answer, verdict, err := inventoryPlane(rounds, time.Now).Attach((&backupLink{}).link()).Handle(t.Context(), frame)
	require.NoError(t, err)
	require.Equal(t, pairing.FrameVerdict{}, verdict)
	require.NotNil(t, answer)
	require.Equal(t, pairing.SignerFrameBackupInventory, answer.Kind)
	require.Same(t, list, answer.Inventory)
	require.Equal(t, []inventoryAsk{{vaultID: frame.VaultID, accountID: frame.AccountID}}, rounds.inventories())

	for _, reason := range []transfer.Reason{transfer.ReasonNotMember, transfer.ReasonInventoryTooLarge} {
		silent := &fakeRounds{reason: reason}
		answer, verdict, err = inventoryPlane(
			silent,
			time.Now,
		).Attach((&backupLink{}).link()).
			Handle(t.Context(), frame)
		require.NoError(t, err)
		require.Nil(t, answer, "an inventory left unlisted for %s was answered", reason)
		require.Equal(t, pairing.FrameVerdict{Refused: true, Reason: reason.String()}, verdict)
	}

	failing := &fakeRounds{err: errors.New("the node's own failure")}
	answer, verdict, err = inventoryPlane(failing, time.Now).Attach((&backupLink{}).link()).Handle(t.Context(), frame)
	require.Error(t, err)
	require.Nil(t, answer, "an inventory was answered beside the node's own failure")
	require.Equal(t, pairing.FrameVerdict{}, verdict)
}

// The node hands the rounds at most 128 inventory requests within
// backup.InventoryInterval, whatever session they arrive on: the rest are
// dropped unanswered as inventory_too_soon and never read anything, and a
// later session starts from what the earlier ones spent. Restore frames are
// counted apart, and the budget comes back once the interval has passed.
func TestTheInventoryBudgetBoundsASession(t *testing.T) {
	t.Parallel()

	clock := newStepClock()
	rounds := &fakeRounds{list: &pairing.InventoryList{}}
	restores := &fakeRestores{outcome: transfer.Outcome{Part: &transfer.Signed{Canonical: []byte("stored")}}}
	plane := workersannouncementresponder.NewBackupPlane(workersannouncementresponder.BackupPlaneParams{
		Announced: true, Restore: true, Rounds: rounds, Keys: &fakeKeys{}, Transfers: new(fakeTransfers),
		Restores: restores, Now: clock.now,
	})
	session := plane.Attach((&backupLink{}).link())

	const budget = 128

	for range budget {
		answer, _, err := session.Handle(t.Context(), inventoryRequest())
		require.NoError(t, err)
		require.NotNil(t, answer)
		clock.advance(time.Millisecond)
	}

	answer, verdict, err := session.Handle(t.Context(), inventoryRequest())
	require.NoError(t, err)
	require.Nil(t, answer, "a request past the budget was answered")
	require.Equal(t, pairing.FrameVerdict{Refused: true, Reason: transfer.ReasonInventoryTooSoon.String()}, verdict)
	require.Len(t, rounds.inventories(), budget, "a request past the budget reached the rounds")

	answer, _, err = session.Handle(t.Context(), restoreRequest())
	require.NoError(t, err)
	require.NotNil(t, answer, "a restore request was counted against the inventory budget")

	later := plane.Attach((&backupLink{}).link())
	answer, verdict, err = later.Handle(t.Context(), inventoryRequest())
	require.NoError(t, err)
	require.Nil(t, answer, "a later session started with a fresh budget")
	require.Equal(t, transfer.ReasonInventoryTooSoon.String(), verdict.Reason)

	clock.advance(backup.InventoryInterval)

	answer, _, err = later.Handle(t.Context(), inventoryRequest())
	require.NoError(t, err)
	require.NotNil(t, answer, "the budget did not come back once the interval passed")
}

// A request naming no vault or no account is the plane's own failure, as
// no decoder hands one on, and costs the budget nothing.
func TestAnInventoryRequestWithoutItsIDsSpendsNoBudget(t *testing.T) {
	t.Parallel()

	rounds := &fakeRounds{list: &pairing.InventoryList{}}
	session := inventoryPlane(rounds, newStepClock().now).Attach((&backupLink{}).link())

	for range 200 {
		for _, frame := range []pairing.BackupFrame{
			{Class: pairing.BackupClassInventoryRequest, AccountID: ids.AccountID(uuid.New())},
			{Class: pairing.BackupClassInventoryRequest, VaultID: ids.VaultID(uuid.New())},
		} {
			answer, verdict, err := session.Handle(t.Context(), frame)
			require.Error(t, err)
			require.Nil(t, answer)
			require.Equal(t, pairing.FrameVerdict{}, verdict)
		}
	}

	require.Empty(t, rounds.inventories(), "a request without its ids reached the rounds")

	answer, _, err := session.Handle(t.Context(), inventoryRequest())
	require.NoError(t, err)
	require.NotNil(t, answer, "requests without their ids spent the budget")
}
