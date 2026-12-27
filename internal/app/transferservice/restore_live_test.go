package transferservice_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A seat's new holder restores the seat's share from a bundle the hub
// assembles: the base certificate, a copy of the seat, the issuers' parts and
// the round's recovery key announcements. Every node of these tests is a real
// one, with a database of its own; the copy comes out of a real backup round
// and every part is decrypted by its issuer's own service, sealed and opened
// with the real library and custodians. Nothing a test makes is printed:
// shares and parts are compared by length and by equality, never shown.

// restoring is the default world of a new holder: A, B and L held the
// vault's first version and took part in a round of its account; the next
// version gives L's seat to N, which keeps the account's certificate as
// history. backupHash names the copy of the seat A holds.
type restoring struct {
	issuing

	backupHash string
}

func newRestoring(t *testing.T, layout transfertest.Layout) *restoring {
	t.Helper()

	made := newIssuing(t, layout)
	keepHistory(t, made.world, made.n)

	return &restoring{issuing: made, backupHash: copyHash(t, made.world, made.a, made.seat)}
}

// opened is a try N admitted as the seat's new holder: its manifest, its
// attempt and the deadline its requests and its bundle carry.
type opened struct {
	manifest  artifacts.AccountManifest
	attemptID ids.AttemptID
	deadline  int64
}

// open has N admit a try of the account at keyEpoch through the manifest
// door.
func (r *restoring) open(t *testing.T, keyEpoch uint64) opened {
	t.Helper()

	manifest := r.world.Manifest(keyEpoch)
	admission := manifestDoor(manifest, r.world.Account.Certificate.KeyEpoch)
	requireAnswersNothing(t, admitManifest(t, r.world.Transfers(t, r.n), admission), "")

	return opened{
		manifest: manifest, attemptID: admission.AttemptID, deadline: time.Now().Add(10 * time.Minute).UnixMilli(),
	}
}

// request is the hub's request for an issuer's part of the try's restore,
// naming the copy A holds.
func (r *restoring) request(try opened) pairing.RestoreRequest {
	return pairing.RestoreRequest{
		AccountID: r.world.Account.ID, AttemptID: try.attemptID, Manifest: try.manifest.Canonical(), Seat: r.seat,
		BackupHash: r.backupHash, DeadlineUnixMs: try.deadline, IncludeBackup: false, Certificate: nil,
	}
}

// part is issuer's part of the try's restore, as its own service answers it.
func (r *restoring) part(t *testing.T, issuer *transfertest.Party, try opened) pairing.SignedArtifact {
	t.Helper()

	outcome := issue(t, r.world.Transfers(t, issuer), r.request(try), r.world.Directory())
	require.NotNil(t, outcome.Part, "party %s answered no part", issuer.ID)
	require.Nil(t, outcome.Refusal)

	return pairing.SignedArtifact{Canonical: outcome.Part.Canonical, IdentitySignature: outcome.Part.IdentitySignature}
}

// announcements are the recovery key announcements of the round the copy
// was made in: A's, B's and L's, each as its node stored it.
func (r *restoring) announcements(t *testing.T) []pairing.SignedArtifact {
	t.Helper()

	keys := make([]pairing.SignedArtifact, 0, 3)

	for _, party := range []*transfertest.Party{r.a, r.b, r.l} {
		key, found, err := postgres.NewRecoveryKeyRepo(party.Owner).Newest(t.Context(), r.world.VaultID())
		require.NoError(t, err)
		require.True(t, found)

		keys = append(keys, pairing.SignedArtifact{
			Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
		})
	}

	return keys
}

// bundle is the bundle an honest hub assembles for the try from parts.
func (r *restoring) bundle(t *testing.T, try opened, parts ...pairing.SignedArtifact) pairing.RestoreBundle {
	t.Helper()

	copied := storedCopy(t, r.a, r.backupHash)

	return pairing.RestoreBundle{
		AccountID: r.world.Account.ID, AttemptID: try.attemptID, Manifest: try.manifest.Canonical(),
		Certificate: *transfertest.CertificateFrame(r.world.Account.Certificate),
		Backup:      pairing.SignedArtifact{Canonical: copied.Canonical, IdentitySignature: copied.IdentitySignature},
		Parts:       parts, RecoveryKeys: r.announcements(t), DeadlineUnixMs: try.deadline,
	}
}

// honest is the try's bundle with A's and B's parts.
func (r *restoring) honest(t *testing.T, try opened) pairing.RestoreBundle {
	t.Helper()

	return r.bundle(t, try, r.part(t, r.a, try), r.part(t, r.b, try))
}

// sealedBy is a part issuer seals and signs itself, outside its service:
// the try's values as change leaves them, sealed as seal says, over partial.
func (r *restoring) sealedBy(
	t *testing.T, issuer *transfertest.Party, try opened, change func(*artifacts.ShareRestorePart),
	seal transfer.RestoreSeal, partial []byte,
) pairing.SignedArtifact {
	t.Helper()

	part := r.partValues(try, "")
	if change != nil {
		change(&part)
	}

	buffer := secret.WrapBuf(partial)
	defer buffer.Zero()

	signed, err := issuer.Custodian.Restore().SealRestorePart(t.Context(), part, seal, buffer)
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// sealToN is how an honest issuer seals a part: to N under the current
// version, until the try's deadline.
func (r *restoring) sealToN(try opened) transfer.RestoreSeal {
	return transfer.RestoreSeal{
		Version: r.world.Current, Recipient: r.n.Identity.EncryptionPublicKey,
		Suite: r.world.Account.Manifest.Protocol.Suite, ExpiresAtUnixMs: try.deadline,
	}
}

// refusedBy is issuer's signed refusal of the try's restore with code.
func (r *restoring) refusedBy(
	t *testing.T, issuer *transfertest.Party, try opened, code artifacts.RestoreRefusal,
) pairing.SignedArtifact {
	t.Helper()

	signed, err := issuer.Custodian.Restore().SignRestoreRefusal(t.Context(), r.partValues(try, code))
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// partValues are the values a part of the try's restore names.
func (r *restoring) partValues(try opened, code artifacts.RestoreRefusal) artifacts.ShareRestorePart {
	return artifacts.ShareRestorePart{
		Version: 0, VaultID: r.world.VaultID().UUID(), AccountID: r.world.Account.ID.UUID(),
		AccountManifestHash: try.manifest.Hash(), KeyEpoch: try.manifest.KeyEpoch, Seat: r.seat,
		AttemptID: try.attemptID.UUID(), BackupHash: r.backupHash, IssuerSignerID: uuid.Nil,
		RecipientSignerID: uuid.Nil, Refusal: code, Part: nil, IdentitySignature: nil,
		CreatedAtUnixMs: time.Now().UnixMilli(),
	}
}

// resignedCopy is L's copy of its seat made again for the round the copy A
// holds was made in, with change applied before L signs it.
func (r *restoring) resignedCopy(
	t *testing.T, signer *transfertest.Party, seat string, change func(*artifacts.ShareBackup),
) pairing.SignedArtifact {
	t.Helper()

	stored := storedCopy(t, r.a, r.backupHash)
	decoded, err := artifacts.DecodeShareBackup(stored.Canonical)
	require.NoError(t, err)

	holders := []backuptest.Party{r.a.Party, r.b.Party, r.l.Party}

	return backuptest.ShareCopy(t, signer.Party, backuptest.CopyMaking{
		Version: r.world.First, VaultHash: r.world.First.Hash(),
		KeySet:  backuptest.KeySet(t, r.world.First, holders, r.announcements(t)),
		Account: r.world.Account, RoundID: ids.RoundID(decoded.RoundID), Seat: seat, Share: nil, LabelSeat: "",
		Change: change, CreatedAt: time.Now().UTC(),
	})
}

// resigned is signed, a part that keeps naming its issuer and every value it
// names, under the signature sign makes over it in place of the issuer's.
func resigned(
	t *testing.T, signed pairing.SignedArtifact, sign func(*artifacts.ShareRestorePart) []byte,
) pairing.SignedArtifact {
	t.Helper()

	part, err := artifacts.DecodeShareRestorePart(signed.Canonical)
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: bytes.Clone(signed.Canonical), IdentitySignature: sign(part)}
}

// seatOf is party's seat in the first version.
func (r *restoring) seatOf(t *testing.T, party *transfertest.Party) string {
	t.Helper()

	seat, seated := r.world.First.SeatOf(party.ID.UUID())
	require.True(t, seated)

	return seat
}

func restoreWith(
	t *testing.T, transfers *transferservice.Transfers, bundle pairing.RestoreBundle,
) transfer.Outcome {
	t.Helper()

	outcome, err := transfers.Restore(t.Context(), bundle)
	require.NoError(t, err)

	return outcome
}

// attestationOf is the attestation outcome answers, verified under N's
// identity key.
func (r *restoring) attestationOf(t *testing.T, outcome transfer.Outcome) *artifacts.ShareRestoreAttestation {
	t.Helper()

	require.NotNil(t, outcome.Attestation, "the new holder answered no attestation")
	require.Nil(t, outcome.Refusal)
	require.Nil(t, outcome.Part)

	attestation, err := artifacts.DecodeShareRestoreAttestation(outcome.Attestation.Canonical)
	require.NoError(t, err)

	attestation.IdentitySignature = bytes.Clone(outcome.Attestation.IdentitySignature)
	require.NoError(t, attestation.Verify(r.n.Identity.IdentityPublicKey), "the attestation is not N's")
	require.Equal(t, r.n.ID.UUID(), attestation.SignerID)

	return attestation
}

// requireNamesTheTry checks that attestation names the try as N stored it.
func (r *restoring) requireNamesTheTry(t *testing.T, attestation *artifacts.ShareRestoreAttestation, try opened) {
	t.Helper()

	require.Equal(t, r.world.VaultID().UUID(), attestation.VaultID)
	require.Equal(t, r.world.Account.ID.UUID(), attestation.AccountID)
	require.Equal(t, try.attemptID.UUID(), attestation.AttemptID)
	require.Equal(t, r.seat, attestation.Seat)
	require.Equal(t, try.manifest.KeyEpoch, attestation.KeyEpoch)
	require.Equal(t, try.manifest.Hash(), attestation.AccountManifestHash)
}

// recordShare is the own public share the base certificate records for the
// seat.
func (r *restoring) recordShare(t *testing.T) []byte {
	t.Helper()

	for _, attestation := range r.world.Account.Certificate.KeyAttestations {
		if attestation.Seat == r.seat {
			return attestation.OwnPublicShare
		}
	}

	require.Fail(t, "the base records no share for the seat")

	return nil
}

func restoredShareOf(t *testing.T, party *transfertest.Party, accountID ids.AccountID) (*transfer.RestoredShare, bool) {
	t.Helper()

	share, found, err := postgres.NewTransferRepo(party.Owner).Restored(t.Context(), accountID)
	require.NoError(t, err)

	return share, found
}

func storedTry(t *testing.T, party *transfertest.Party, accountID ids.AccountID, keyEpoch uint64) *transfer.Try {
	t.Helper()

	try, found, err := postgres.NewTransferRepo(party.Owner).AccountTry(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found && try.KeyEpoch == keyEpoch, "no try is stored at key epoch %d", keyEpoch)

	return try
}

func shareEvents(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM audit_events WHERE event_type = $1",
		string(audit.EventTypeShareRestored))
}

// requireNothingStored checks that N stores no attestation of any try, no
// restored share and no share_restored event.
func (r *restoring) requireNothingStored(t *testing.T) {
	t.Helper()

	require.Zero(t, count(t, r.n, "SELECT count(*) FROM transfer_tries WHERE attestation_canonical IS NOT NULL"))
	require.Zero(t, count(t, r.n, "SELECT count(*) FROM restored_shares"))
	require.Zero(t, shareEvents(t, r.n))
}

// ── wrappers of the ports, kept to test files ───────────────────────────

// restoreLibrary keeps every restored share the library handed out and a
// copy of its bytes, and counts the restores. restore, when set, runs in
// place of the library's restore.
type restoreLibrary struct {
	transferservice.Library

	mu        sync.Mutex
	materials []*secret.Buf
	copies    [][]byte
	restores  int
	restore   func(ctx context.Context, req mpc.RestoreShareRequest, partials []*secret.Buf) (mpc.Material, error)
}

func (l *restoreLibrary) RestoreShare(
	ctx context.Context, req mpc.RestoreShareRequest, partials []*secret.Buf,
) (mpc.Material, error) {
	restore := l.Library.RestoreShare
	if l.restore != nil {
		restore = l.restore
	}

	material, err := restore(ctx, req, partials)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.restores++

	if material != nil {
		l.materials = append(l.materials, material)
		l.copies = append(l.copies, bytes.Clone(material.Bytes()))
	}

	return material, err
}

func (l *restoreLibrary) restored() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.restores
}

// restoreCustody keeps every part the custodian opened and a copy of its
// bytes. Its hooks, when set, run on the call they name: opened after the
// parts are opened, seal in place of sealing, signKey in place of signing a
// key attestation.
type restoreCustody struct {
	transferservice.Custody

	mu      sync.Mutex
	parts   []*secret.Buf
	copies  [][]byte
	calls   int
	opened  func()
	seal    func(ctx context.Context, binding domainsigner.MaterialBinding, plaintext *secret.Buf) (secret.Sealed, error)
	signKey func(ctx context.Context, value artifacts.KeyAttestation) (artifact.Signed, error)
}

func (c *restoreCustody) OpenRestoreParts(
	ctx context.Context, parts []artifacts.RestoreLeafPart, issuers map[uuid.UUID]identity.PublicKey,
) ([]*secret.Buf, error) {
	opened, err := c.Custody.OpenRestoreParts(ctx, parts, issuers)

	c.mu.Lock()
	c.calls++

	for _, part := range opened {
		c.parts = append(c.parts, part)
		c.copies = append(c.copies, bytes.Clone(part.Bytes()))
	}
	c.mu.Unlock()

	if c.opened != nil {
		c.opened()
	}

	return opened, err
}

func (c *restoreCustody) SealMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	if c.seal != nil {
		return c.seal(ctx, binding, plaintext)
	}

	return c.Custody.SealMaterial(ctx, binding, plaintext)
}

func (c *restoreCustody) SignKeyAttestation(
	ctx context.Context, value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	if c.signKey != nil {
		return c.signKey(ctx, value)
	}

	return c.Custody.SignKeyAttestation(ctx, value)
}

// asked is how many times the custodian was asked to open parts.
func (c *restoreCustody) asked() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.calls
}

// watchedRestore is N's transfers with its library and custodian watched.
type watchedRestore struct {
	transfers *transferservice.Transfers
	library   *restoreLibrary
	custody   *restoreCustody
}

func (r *restoring) watchN(t *testing.T, change func(*restoreLibrary, *restoreCustody)) watchedRestore {
	t.Helper()

	params := r.world.TransfersParams(t, r.n)
	library := &restoreLibrary{Library: params.Library}
	custody := &restoreCustody{Custody: params.Custody}

	if change != nil {
		change(library, custody)
	}

	params.Library, params.Custody = library, custody

	return watchedRestore{transfers: transfertest.Compose(t, params), library: library, custody: custody}
}

// secrets are every buffer the watched ports handed out.
func (w watchedRestore) secrets() []*secret.Buf {
	w.library.mu.Lock()
	defer w.library.mu.Unlock()

	w.custody.mu.Lock()
	defer w.custody.mu.Unlock()

	return append(append([]*secret.Buf(nil), w.custody.parts...), w.library.materials...)
}

// copies are the bytes of every buffer the watched ports handed out, as
// they were handed out.
func (w watchedRestore) copies() [][]byte {
	w.library.mu.Lock()
	defer w.library.mu.Unlock()

	w.custody.mu.Lock()
	defer w.custody.mu.Unlock()

	return append(append([][]byte(nil), w.custody.copies...), w.library.copies...)
}

// ── the new holder's answers ─────────────────────────────────────────────

// The attestation names the restore as N recorded it: a bundle under
// another attempt matches no try, and parts that name another key epoch
// are refused in an attestation whose attempt, seat, key epoch and manifest
// hash are the try's.
func TestTheAttestationNamesTheRestoreAsTheNodeRecordedIt(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	transfers := r.world.Transfers(t, r.n)

	other := r.honest(t, try)
	other.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))

	unmatched := restoreWith(t, transfers, other)
	require.Equal(t, transfer.ReasonNotMatched, unmatched.Silent)
	require.Nil(t, unmatched.Attestation)
	r.requireNothingStored(t)

	// The issuers' parts name the try's attempt but another key epoch and
	// its manifest.
	later := r.world.Manifest(2)
	partial := make([]byte, 96)
	_, err := rand.Read(partial)
	require.NoError(t, err)

	laterPart := func(issuer *transfertest.Party) pairing.SignedArtifact {
		return r.sealedBy(t, issuer, try, func(part *artifacts.ShareRestorePart) {
			part.KeyEpoch, part.AccountManifestHash = later.KeyEpoch, later.Hash()
		}, r.sealToN(try), bytes.Clone(partial))
	}
	bundle := r.bundle(t, try, laterPart(r.a), laterPart(r.b))

	watched := r.watchN(t, nil)
	attestation := r.attestationOf(t, restoreWith(t, watched.transfers, bundle))
	require.Equal(t, artifacts.RestoreAttestationPartsInconsistent, attestation.Refusal)
	r.requireNamesTheTry(t, attestation, try)
	require.Equal(t, r.backupHash, attestation.BackupHash)
	require.Zero(t, watched.custody.asked(), "parts of another epoch were handed to the custodian")
}

// A bundle that matches no try N admitted as the seat's new holder gets no
// answer and leaves nothing: an unknown attempt, a try in which the node
// keeps its seat, and a manifest the try was not admitted with.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one world, whose state each one checks.
func TestAnUnmatchedBundleIsUnanswered(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	bundle := r.honest(t, try)

	kept := r.world.Manifest(1)
	keptAdmission := manifestDoor(kept, r.world.Account.Certificate.KeyEpoch)
	require.NotNil(t, admitManifest(t, r.world.Transfers(t, r.a), keptAdmission).KeyAttestation)

	for name, change := range map[string]func(*pairing.RestoreBundle){
		"an unknown attempt": func(b *pairing.RestoreBundle) { b.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7())) },
		"another manifest": func(b *pairing.RestoreBundle) {
			manifest := try.manifest
			manifest.ExpiresAtUnixMs++
			b.Manifest = manifest.Canonical()
		},
		"another account": func(b *pairing.RestoreBundle) {
			b.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := bundle
			change(&changed)

			outcome := restoreWith(t, r.world.Transfers(t, r.n), changed)
			require.Equal(t, transfer.ReasonNotMatched, outcome.Silent)
			require.Nil(t, outcome.Attestation)
			require.Nil(t, outcome.Refusal)
			r.requireNothingStored(t)
		})
	}

	t.Run("a try the node keeps its seat in", func(t *testing.T) {
		keptBundle := bundle
		keptBundle.AttemptID, keptBundle.Manifest = keptAdmission.AttemptID, kept.Canonical()

		outcome := restoreWith(t, r.world.Transfers(t, r.a), keptBundle)
		require.Equal(t, transfer.ReasonNotMatched, outcome.Silent)
		require.Nil(t, outcome.Attestation)
		require.Zero(t, count(t, r.a, "SELECT count(*) FROM transfer_tries WHERE attestation_canonical IS NOT NULL"))
		require.Zero(t, count(t, r.a, "SELECT count(*) FROM restored_shares"))
	})
}

// bundleRefusal is one bundle N refuses with code: change makes it from the
// honest bundle of the try, and library, when set, stands in for N's
// library restore.
type bundleRefusal struct {
	name string
	code artifacts.RestoreAttestationRefusal
	// opens is whether the refusal comes after the parts were handed to the
	// custodian: every other one is made before any part is opened.
	opens   bool
	change  func(t *testing.T, r *restoring, try opened, b *pairing.RestoreBundle)
	library func(ctx context.Context, req mpc.RestoreShareRequest, partials []*secret.Buf) (mpc.Material, error)
}

// bundleRefusals are every refusal of a bundle, of the certificate, the copy
// and the parts, in that order.
func bundleRefusals(t *testing.T, r *restoring) []bundleRefusal {
	t.Helper()

	holders := []backuptest.Party{r.a.Party, r.b.Party, r.l.Party}
	other := backuptest.CertifiedAccount(t, holders, r.world.First, transfertest.Chains())
	otherCopy := backuptest.ShareCopy(t, r.l.Party, backuptest.CopyMaking{
		Version: r.world.First, VaultHash: r.world.First.Hash(),
		KeySet:  backuptest.KeySet(t, r.world.First, holders, r.announcements(t)),
		Account: other, RoundID: backuptest.RoundID(t, time.Now()), Seat: "", Share: nil, LabelSeat: "",
		Change: nil, CreatedAt: time.Now().UTC(),
	})
	otherBlob, err := artifacts.DecodeShareBackup(otherCopy.Canonical)
	require.NoError(t, err)

	aSeatCopy := storedCopy(t, r.a, copyHash(t, r.world, r.a, r.seatOf(t, r.a)))
	aSeat, err := artifacts.DecodeShareBackup(aSeatCopy.Canonical)
	require.NoError(t, err)

	partial := make([]byte, 96)
	_, err = rand.Read(partial)
	require.NoError(t, err)

	return []bundleRefusal{
		{name: "a certificate of another account", code: artifacts.RestoreAttestationCertificateInvalid,
			change: func(_ *testing.T, _ *restoring, _ opened, b *pairing.RestoreBundle) {
				b.Certificate = *transfertest.CertificateFrame(other.Certificate)
			}},
		{name: "a certificate that is not the try's base", code: artifacts.RestoreAttestationCertificateInvalid,
			change: func(t *testing.T, r *restoring, try opened, _ *pairing.RestoreBundle) {
				t.Helper()

				// The bundle's certificate verifies; the try N stored starts
				// from another one.
				_, err := r.n.Database.Owner.Exec(t.Context(),
					"UPDATE transfer_tries SET base_certificate_hash = $1 WHERE attempt_id = $2",
					other.Certificate.Hash(), try.attemptID.UUID())
				require.NoError(t, err)
			}},
		{name: "a base that does not verify", code: artifacts.RestoreAttestationCertificateInvalid,
			change: func(_ *testing.T, _ *restoring, _ opened, b *pairing.RestoreBundle) {
				b.Certificate.Acceptances = b.Certificate.Acceptances[1:]
			}},
		{name: "a copy of another seat", code: artifacts.RestoreAttestationBackupInvalid,
			change: func(_ *testing.T, _ *restoring, _ opened, b *pairing.RestoreBundle) {
				b.Backup = pairing.SignedArtifact{
					Canonical: aSeatCopy.Canonical, IdentitySignature: aSeatCopy.IdentitySignature,
				}
			}},
		{name: "a copy of a version off the node's chain", code: artifacts.RestoreAttestationBackupInvalid,
			change: func(t *testing.T, r *restoring, _ opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.Backup = r.resignedCopy(t, r.l, "", func(value *artifacts.ShareBackup) {
					value.VaultHash = fmt.Sprintf("sha256:%064x", 7)
				})
			}},
		{name: "a copy signed by a non-holder", code: artifacts.RestoreAttestationBackupInvalid,
			change: func(t *testing.T, r *restoring, _ opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.Backup = r.resignedCopy(t, r.a, r.seat, nil)
			}},
		{name: "recovery keys missing one seat", code: artifacts.RestoreAttestationBackupInvalid,
			change: func(_ *testing.T, _ *restoring, _ opened, b *pairing.RestoreBundle) {
				b.RecoveryKeys = b.RecoveryKeys[:2]
			}},
		{name: "recovery keys of another round", code: artifacts.RestoreAttestationBackupInvalid,
			change: func(t *testing.T, r *restoring, _ opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.RecoveryKeys[2] = backuptest.Announce(t, r.l.Party, r.world.VaultID(), 2, []uint64{1, 2},
					backuptest.RecoveryPublicKey(t, r.l.Party), time.Now())
			}},
		{name: "an announcement signed by another key", code: artifacts.RestoreAttestationBackupInvalid,
			change: func(_ *testing.T, _ *restoring, _ opened, b *pairing.RestoreBundle) {
				b.RecoveryKeys[2].IdentitySignature = b.RecoveryKeys[0].IdentitySignature
			}},
		{name: "a ciphertext of another share", code: artifacts.RestoreAttestationBackupInvalid,
			change: func(t *testing.T, r *restoring, _ opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.Backup = r.resignedCopy(t, r.l, "", func(value *artifacts.ShareBackup) {
					value.Ciphertext = aSeat.Ciphertext
				})
			}},
		{name: "a public blob of another account", code: artifacts.RestoreAttestationBackupInvalid,
			change: func(t *testing.T, r *restoring, _ opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.Backup = r.resignedCopy(t, r.l, "", func(value *artifacts.ShareBackup) {
					value.PublicShare = otherBlob.PublicShare
				})
			}},
		{name: "a part that is a refusal", code: artifacts.RestoreAttestationPartsInconsistent,
			change: func(t *testing.T, r *restoring, try opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.Parts[1] = r.refusedBy(t, r.b, try, artifacts.RestoreRefusalCopyUnknown)
			}},
		{name: "a part for another recipient", code: artifacts.RestoreAttestationPartsInconsistent,
			change: func(t *testing.T, r *restoring, try opened, b *pairing.RestoreBundle) {
				t.Helper()

				seal := r.sealToN(try)
				seal.Version, seal.Recipient = r.world.First, r.l.Identity.EncryptionPublicKey
				b.Parts[1] = r.sealedBy(t, r.b, try, nil, seal, bytes.Clone(partial))
			}},
		{name: "a part naming another copy", code: artifacts.RestoreAttestationPartsInconsistent,
			change: func(t *testing.T, r *restoring, try opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.Parts[1] = r.sealedBy(t, r.b, try, func(part *artifacts.ShareRestorePart) {
					part.BackupHash = aSeat.Hash()
				}, r.sealToN(try), bytes.Clone(partial))
			}},
		{name: "honest parts of another try of the copy", code: artifacts.RestoreAttestationPartsInconsistent,
			change: func(t *testing.T, r *restoring, try opened, b *pairing.RestoreBundle) {
				t.Helper()

				// The issuers answer the same manifest and copy under another
				// attempt: the parts decrypt the copy, and only the check of
				// the parts against N's try refuses them.
				other := opened{
					manifest: try.manifest, attemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), deadline: try.deadline,
				}
				b.Parts = []pairing.SignedArtifact{r.part(t, r.a, other), r.part(t, r.b, other)}
			}},
		{name: "one issuer's part twice", code: artifacts.RestoreAttestationPartsInconsistent,
			change: func(_ *testing.T, _ *restoring, _ opened, b *pairing.RestoreBundle) {
				b.Parts = []pairing.SignedArtifact{b.Parts[0], b.Parts[0]}
			}},
		{name: "B's part signed by another holder", code: artifacts.RestoreAttestationPartsInconsistent,
			change: func(t *testing.T, r *restoring, _ opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.Parts[1] = resigned(t, b.Parts[1], func(part *artifacts.ShareRestorePart) []byte {
					signature, err := keyprotector.SignRestorePartAsForTest(t.Context(), r.a.Custodian, *part)
					require.NoError(t, err)

					return signature
				})
			}},
		{name: "B's part signed by a key in no lineage", code: artifacts.RestoreAttestationPartsInconsistent,
			change: func(t *testing.T, _ *restoring, _ opened, b *pairing.RestoreBundle) {
				t.Helper()

				_, private, err := identity.Generate(rand.Reader)
				require.NoError(t, err)

				b.Parts[1] = resigned(t, b.Parts[1], func(part *artifacts.ShareRestorePart) []byte {
					signature, signErr := identity.Sign(private, canonical.DomainShareRestorePart, part.Canonical())
					require.NoError(t, signErr)

					return signature
				})
			}},
		{name: "a corrupted part", code: artifacts.RestoreAttestationPartsInconsistent, opens: true,
			change: func(t *testing.T, r *restoring, try opened, b *pairing.RestoreBundle) {
				t.Helper()
				b.Parts[1] = r.sealedBy(t, r.b, try, nil, r.sealToN(try), bytes.Clone(partial))
			}},
		{name: "parts of one issuer only", code: artifacts.RestoreAttestationPartsInconsistent, opens: true,
			change: func(_ *testing.T, _ *restoring, _ opened, b *pairing.RestoreBundle) {
				b.Parts = b.Parts[:1]
			}},
		{name: "a restored share of another key", code: artifacts.RestoreAttestationCertificateInvalid, opens: true,
			change: nil,
			library: func(context.Context, mpc.RestoreShareRequest, []*secret.Buf) (mpc.Material, error) {
				return nil, werr.Wrap(mpc.ErrRestoredShareMismatch)
			}},
	}
}

// Every bundle N can judge and refuses is refused in a signed attestation
// with its code, stored as the try's attestation, with no restored share and
// no share_restored event; whatever was opened on the way is zeroed.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one world; each replaces the try of the last.
func TestABundleRefusalIsSignedAndStored(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)

	for _, tc := range bundleRefusals(t, r) {
		t.Run(tc.name, func(t *testing.T) {
			try := r.open(t, 1)
			bundle := r.honest(t, try)

			if tc.change != nil {
				tc.change(t, r, try, &bundle)
			}

			watched := r.watchN(t, func(library *restoreLibrary, _ *restoreCustody) { library.restore = tc.library })

			outcome := restoreWith(t, watched.transfers, bundle)
			attestation := r.attestationOf(t, outcome)
			require.Equal(t, tc.code, attestation.Refusal)
			require.Empty(t, attestation.OwnPublicShare)
			r.requireNamesTheTry(t, attestation, try)

			stored := storedTry(t, r.n, r.world.Account.ID, 1)
			require.Equal(t, outcome.Attestation, stored.Attestation, "the answer is not the stored attestation")

			_, found := restoredShareOf(t, r.n, r.world.Account.ID)
			require.False(t, found, "a refused restore stored a share")
			require.Zero(t, shareEvents(t, r.n))

			require.Equal(t, tc.opens, watched.custody.asked() > 0,
				"whether a part was handed to the custodian before the refusal")
			requireAllZero(t, watched.secrets())
		})
	}
}

// A bundle N answered is answered again from storage: no second restore by
// the library and no second event.
func TestARepeatedBundleIsAnsweredFromStorage(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	bundle := r.honest(t, try)
	watched := r.watchN(t, nil)

	first := restoreWith(t, watched.transfers, bundle)
	require.Empty(t, r.attestationOf(t, first).Refusal)

	again := restoreWith(t, watched.transfers, bundle)
	require.Equal(t, first.Attestation, again.Attestation)
	require.Equal(t, 1, watched.library.restored(), "a repeated bundle was restored again")
	require.Equal(t, 1, shareEvents(t, r.n))
}

// A late part or bundle is the error frame and leaves nothing: the issuers
// are not to blame for the hub's delay, so N signs no refusal.
func TestAnExpiredPartIsNotASignedRefusal(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	bundle := r.honest(t, try)

	// The parts expire at the try's deadline; the bundle's own deadline is
	// later, and N's clock is past the first but before the second.
	bundle.DeadlineUnixMs = time.Now().Add(50 * time.Minute).UnixMilli()

	params := r.world.TransfersParams(t, r.n)
	params.Now = func() time.Time { return time.Now().Add(20 * time.Minute).UTC() }

	outcome := restoreWith(t, transfertest.Compose(t, params), bundle)
	requireErrorFrame(t, outcome, transfer.ReasonExpired)
	require.Nil(t, outcome.Attestation)
	r.requireNothingStored(t)

	params.Now = func() time.Time { return time.Now().Add(55 * time.Minute).UTC() }

	outcome = restoreWith(t, transfertest.Compose(t, params), bundle)
	requireErrorFrame(t, outcome, transfer.ReasonExpired)
	r.requireNothingStored(t)
}

// A try whose parts did not restore the share is refused; the hub opens a
// new try under another attempt, the issuers answer it afresh, and N
// restores from the parts of that try.
func TestAWrongPartThenAnotherSetRestores(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	partial := make([]byte, 96)
	_, err := rand.Read(partial)
	require.NoError(t, err)

	first := r.open(t, 1)
	wrong := r.bundle(t, first, r.part(t, r.a, first), r.sealedBy(t, r.b, first, nil, r.sealToN(first), partial))
	refused := r.attestationOf(t, restoreWith(t, r.world.Transfers(t, r.n), wrong))
	require.Equal(t, artifacts.RestoreAttestationPartsInconsistent, refused.Refusal)

	second := r.open(t, 1)
	restored := r.attestationOf(t, restoreWith(t, r.world.Transfers(t, r.n), r.honest(t, second)))
	require.Empty(t, restored.Refusal)
	r.requireNamesTheTry(t, restored, second)

	share, found := restoredShareOf(t, r.n, r.world.Account.ID)
	require.True(t, found)
	require.Equal(t, null.From(second.attemptID), share.AttemptID)
}

// A later try of the account replaces the earlier one with its share and
// attestations: after the later try's restore one share row remains, the
// later try's; the earlier try is gone, and its bundle, sent again, stores
// nothing and leaves the later try's share as it is. The later try restores
// the same share from the same copy at another key epoch: the chain holds
// one share_restored and one transfer_key_attested.
func TestASecondSuccessfulRestoreReplacesTheShare(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	accountID := r.world.Account.ID
	transfers := r.world.Transfers(t, r.n)

	first := r.open(t, 1)
	firstBundle := r.honest(t, first)
	require.Empty(t, r.attestationOf(t, restoreWith(t, transfers, firstBundle)).Refusal)

	second := r.open(t, 2)
	require.Equal(t, 1, count(t, r.n, "SELECT count(*) FROM transfer_tries"), "the earlier try outlived the later")
	require.Zero(t, count(t, r.n, "SELECT count(*) FROM restored_shares"),
		"the earlier try's share outlived its try")

	require.Empty(t, r.attestationOf(t, restoreWith(t, transfers, r.honest(t, second))).Refusal)

	requireLaterShare := func() {
		t.Helper()

		share, found := restoredShareOf(t, r.n, accountID)
		require.True(t, found)
		require.Equal(t, uint64(2), share.KeyEpoch)
		require.Equal(t, null.From(second.attemptID), share.AttemptID)
		require.Equal(t, 1, count(t, r.n, "SELECT count(*) FROM restored_shares"))
		require.NotNil(t, storedTry(t, r.n, accountID, 2).Attestation)
	}

	requireLaterShare()
	require.Equal(t, 1, shareEvents(t, r.n), "another key epoch recorded the same share again")
	require.Equal(t, 1, keyAttestedEvents(t, r.n), "another key epoch recorded the same key attestation again")

	again := restoreWith(t, transfers, firstBundle)
	require.Nil(t, again.Attestation, "the bundle of a replaced try was answered with an attestation")
	requireLaterShare()
}

// ── the new holder's key attestation ─────────────────────────────────────

// storedKeyAttestation is the key attestation stored in N's try at
// keyEpoch, verified under N's identity key.
func (r *restoring) storedKeyAttestation(t *testing.T, keyEpoch uint64) *artifacts.KeyAttestation {
	t.Helper()

	stored := storedTry(t, r.n, r.world.Account.ID, keyEpoch)
	require.NotNil(t, stored.KeyAttestation, "the try holds no key attestation")

	return keyAttestationOf(t, r.world, r.n, transfer.Outcome{KeyAttestation: stored.KeyAttestation})
}

// vaultKeyEvents is how many transfer_key_attested events N filed under the
// vault, with no account row.
func vaultKeyEvents(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM audit_events WHERE event_type = $1 AND account_id IS NULL",
		string(audit.EventTypeTransferKeyAttested))
}

// nextManifest is N's answer to the try's manifest sent again under its
// attempt.
func (r *restoring) nextManifest(t *testing.T, transfers *transferservice.Transfers, try opened) transfer.Outcome {
	t.Helper()

	admission := manifestDoor(try.manifest, r.world.Account.Certificate.KeyEpoch)
	admission.AttemptID = try.attemptID

	return admitManifest(t, transfers, admission)
}

// A new holder that restores its seat stores, in the try beside its restore
// attestation, a key attestation of origin restored, signed under its
// identity key for the try's seat and the own public share the restore
// attested, and one event filed under the vault. The bundle is still
// answered with the restore attestation alone.
func TestANewHolderStoresARestoredKeyAttestationWithItsShare(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)

	outcome := restoreWith(t, r.world.Transfers(t, r.n), r.honest(t, try))
	require.Nil(t, outcome.KeyAttestation, "the bundle was answered with the key attestation")

	attestation := r.attestationOf(t, outcome)
	require.Empty(t, attestation.Refusal)

	key := r.storedKeyAttestation(t, 1)
	require.Equal(t, artifacts.KeyOriginRestored, key.Origin)
	require.Equal(t, attestation.OwnPublicShare, key.OwnPublicShare)
	require.Equal(t, r.seat, key.Seat)
	require.Equal(t, r.n.ID.UUID(), key.SignerID)
	require.Equal(t, try.attemptID.UUID(), key.AttemptID)
	require.Equal(t, try.manifest.KeyEpoch, key.KeyEpoch)
	require.Equal(t, try.manifest.Hash(), key.AccountManifestHash)
	require.Equal(t, r.world.Account.Certificate.PublicKey, key.PublicKey)
	require.Equal(t, r.world.Account.Certificate.Hash(), key.BaseCertificateHash)

	require.Equal(t, 1, keyAttestedEvents(t, r.n))
	require.Equal(t, 1, vaultKeyEvents(t, r.n), "N holds no row of the account: the event is filed under the vault")
}

// The try's next manifest is answered with the key attestation stored with
// the share, byte for byte, and so is every repeat; nothing is signed again.
func TestTheNextManifestAnswersTheRestoredKeyAttestation(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	require.Empty(t, r.attestationOf(t, restoreWith(t, r.world.Transfers(t, r.n), r.honest(t, try))).Refusal)

	stored := storedTry(t, r.n, r.world.Account.ID, 1).KeyAttestation
	require.NotNil(t, stored)

	transfers, custody := keyWatched(t, r.world, r.n)

	first := r.nextManifest(t, transfers, try)
	require.Equal(t, artifacts.KeyOriginRestored, keyAttestationOf(t, r.world, r.n, first).Origin)
	require.Equal(t, stored, first.KeyAttestation, "the answer is not the stored key attestation")

	again := r.nextManifest(t, transfers, try)
	require.Equal(t, stored, again.KeyAttestation, "a repeat is not answered byte for byte")

	require.Equal(t, custodyCalls{}, custody.counts(), "the manifest made the node open or sign")
	require.Equal(t, 1, keyAttestedEvents(t, r.n))
}

// A bundle refused in a signed attestation stores no key attestation and no
// event, and the try's next manifest is answered with nothing.
func TestARefusedRestoreSignsNoKeyAttestation(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	partial := make([]byte, 96)
	_, err := rand.Read(partial)
	require.NoError(t, err)

	try := r.open(t, 1)
	corrupted := r.bundle(t, try, r.part(t, r.a, try), r.sealedBy(t, r.b, try, nil, r.sealToN(try), partial))

	transfers, custody := keyWatched(t, r.world, r.n)
	refused := r.attestationOf(t, restoreWith(t, transfers, corrupted))
	require.Equal(t, artifacts.RestoreAttestationPartsInconsistent, refused.Refusal)

	require.Zero(t, custody.counts().signed, "a refused restore signed a key attestation")
	require.Nil(t, storedTry(t, r.n, r.world.Account.ID, 1).KeyAttestation)
	require.Zero(t, keyAttestedEvents(t, r.n))

	requireAnswersNothing(t, r.nextManifest(t, transfers, try), "")
}

// A later try that replaces the account's try takes the earlier try's
// attestations and share with it, and the later try's restore stores its
// own key attestation, which the later try's next manifest is answered with.
func TestAReplacedShareTakesItsKeyAttestation(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	accountID := r.world.Account.ID
	transfers := r.world.Transfers(t, r.n)

	first := r.open(t, 1)
	require.Empty(t, r.attestationOf(t, restoreWith(t, transfers, r.honest(t, first))).Refusal)
	require.NotNil(t, storedTry(t, r.n, accountID, 1).KeyAttestation)

	second := r.open(t, 2)
	require.Nil(t, storedTry(t, r.n, accountID, 2).KeyAttestation,
		"the later try took the replaced try's key attestation")
	require.Empty(t, r.attestationOf(t, restoreWith(t, transfers, r.honest(t, second))).Refusal)

	holding := r.storedKeyAttestation(t, 2)
	require.Equal(t, second.attemptID.UUID(), holding.AttemptID)
	require.Equal(t, storedTry(t, r.n, accountID, 2).KeyAttestation,
		r.nextManifest(t, transfers, second).KeyAttestation)
}

// zeroingCase is one way a restore ends after the parts were opened.
type zeroingCase struct {
	name string
	// change sets the watched ports' hooks; cancel ends the restore's
	// context.
	change func(t *testing.T, r *restoring, try opened, cancel context.CancelFunc) func(*restoreLibrary, *restoreCustody)
	// failed is whether the restore ends with the node's own failure, and
	// panics whether it ends with a panic.
	failed, panics bool
}

var (
	errSeal    = errors.New("the custodian refused to seal")
	errSignKey = errors.New("the custodian refused to sign the key attestation")
)

func zeroingCases() []zeroingCase {
	return []zeroingCase{
		{name: "a restore", change: nil, failed: false, panics: false},
		{name: "a seal failure", failed: true, panics: false,
			change: func(*testing.T, *restoring, opened, context.CancelFunc) func(*restoreLibrary, *restoreCustody) {
				return func(_ *restoreLibrary, custody *restoreCustody) {
					custody.seal = func(context.Context, domainsigner.MaterialBinding, *secret.Buf) (secret.Sealed, error) {
						return secret.Sealed{}, werr.Wrap(errSeal)
					}
				}
			}},
		{name: "a key attestation signing failure", failed: true, panics: false,
			change: func(*testing.T, *restoring, opened, context.CancelFunc) func(*restoreLibrary, *restoreCustody) {
				return func(_ *restoreLibrary, custody *restoreCustody) {
					custody.signKey = func(context.Context, artifacts.KeyAttestation) (artifact.Signed, error) {
						return artifact.Signed{}, werr.Wrap(errSignKey)
					}
				}
			}},
		{name: "a panic inside the seal", failed: false, panics: true,
			change: func(*testing.T, *restoring, opened, context.CancelFunc) func(*restoreLibrary, *restoreCustody) {
				return func(_ *restoreLibrary, custody *restoreCustody) {
					custody.seal = func(context.Context, domainsigner.MaterialBinding, *secret.Buf) (secret.Sealed, error) {
						panic("the custodian panicked")
					}
				}
			}},
		{
			name:   "a cancelled context",
			failed: true,
			panics: false,
			change: func(_ *testing.T, _ *restoring, _ opened, cancel context.CancelFunc) func(*restoreLibrary, *restoreCustody) {
				return func(_ *restoreLibrary, custody *restoreCustody) { custody.opened = cancel }
			},
		},
		{
			name:   "a try gone before the unit",
			failed: false,
			panics: false,
			change: func(t *testing.T, r *restoring, try opened, _ context.CancelFunc) func(*restoreLibrary, *restoreCustody) {
				t.Helper()

				return func(_ *restoreLibrary, custody *restoreCustody) {
					custody.opened = func() {
						_, err := r.n.Database.Owner.Exec(context.WithoutCancel(t.Context()),
							"DELETE FROM transfer_tries WHERE attempt_id = $1", try.attemptID.UUID())
						require.NoError(t, err)
					}
				}
			},
		},
		{
			name:   "a version moved before the unit",
			failed: false,
			panics: false,
			change: func(t *testing.T, r *restoring, _ opened, _ context.CancelFunc) func(*restoreLibrary, *restoreCustody) {
				t.Helper()

				return func(_ *restoreLibrary, custody *restoreCustody) {
					custody.opened = func() { r.world.Replace(t, r.b) }
				}
			},
		},
	}
}

// Whatever the restore opened -- the parts and the restored share -- is
// zeroed however it ends: restored, failed to seal, failed to sign its key
// attestation, which leaves nothing stored, panicked in the seal, cancelled,
// or stopped by a try or version that moved before the unit.
func TestTheRestorerZeroesWhatItOpenedOnEveryExit(t *testing.T) {
	t.Parallel()

	for _, tc := range zeroingCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRestoring(t, transfertest.LayoutTwo)
			try := r.open(t, 1)
			bundle := r.honest(t, try)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var change func(*restoreLibrary, *restoreCustody)
			if tc.change != nil {
				change = tc.change(t, r, try, cancel)
			}

			watched := r.watchN(t, change)
			ended := restoreRecovered(ctx, watched.transfers, bundle)
			outcome := ended.outcome

			require.Equal(t, tc.panics, ended.panicked)
			require.Equal(t, tc.failed, ended.err != nil, "%v", ended.err)

			switch tc.name {
			case "a try gone before the unit":
				requireErrorFrame(t, outcome, transfer.ReasonTryGone)
			case "a version moved before the unit":
				requireErrorFrame(t, outcome, transfer.ReasonVersionMoved)
			case "a restore":
				require.Empty(t, r.attestationOf(t, outcome).Refusal)
			case "a key attestation signing failure":
				r.requireNothingStored(t)
			default:
			}

			require.NotEmpty(t, watched.custody.parts, "the restore opened no part")
			requireAllZero(t, watched.secrets())
		})
	}
}

// recovered is how a restore ended: its outcome and error, or a panic.
type recovered struct {
	outcome  transfer.Outcome
	err      error
	panicked bool
}

// restoreRecovered runs the restore and recovers a panic inside it.
func restoreRecovered(
	ctx context.Context, transfers *transferservice.Transfers, bundle pairing.RestoreBundle,
) recovered {
	ended := recovered{outcome: transfer.Outcome{}, err: nil, panicked: true}

	func() {
		defer func() { _ = recover() }()

		ended.outcome, ended.err = transfers.Restore(ctx, bundle)
		ended.panicked = false
	}()

	return ended
}

// No error and no answer of a restore quotes a secret: neither the failure
// to seal, nor a cancelled restore, nor the refusal of a corrupted part
// carries the bytes of a part or of the restored share.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one world; each replaces the try of the last.
func TestNoRestoreErrorQuotesASecret(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	partial := make([]byte, 96)
	_, err := rand.Read(partial)
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		bundle func(try opened) pairing.RestoreBundle
		change func(cancel context.CancelFunc) func(*restoreLibrary, *restoreCustody)
	}{
		{name: "a seal failure", bundle: func(try opened) pairing.RestoreBundle { return r.honest(t, try) },
			change: func(context.CancelFunc) func(*restoreLibrary, *restoreCustody) {
				return func(_ *restoreLibrary, custody *restoreCustody) {
					custody.seal = func(context.Context, domainsigner.MaterialBinding, *secret.Buf) (secret.Sealed, error) {
						return secret.Sealed{}, werr.Wrap(errSeal)
					}
				}
			}},
		{name: "a cancelled restore", bundle: func(try opened) pairing.RestoreBundle { return r.honest(t, try) },
			change: func(cancel context.CancelFunc) func(*restoreLibrary, *restoreCustody) {
				return func(_ *restoreLibrary, custody *restoreCustody) { custody.opened = cancel }
			}},
		{name: "a corrupted part", change: nil, bundle: func(try opened) pairing.RestoreBundle {
			return r.bundle(t, try, r.part(t, r.a, try), r.sealedBy(t, r.b, try, nil, r.sealToN(try), bytes.Clone(partial)))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			try := r.open(t, 1)
			bundle := tc.bundle(try)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var change func(*restoreLibrary, *restoreCustody)
			if tc.change != nil {
				change = tc.change(cancel)
			}

			watched := r.watchN(t, change)
			outcome, restoreErr := watched.transfers.Restore(ctx, bundle)

			secrets := watched.copies()
			require.NotEmpty(t, secrets, "the restore opened nothing")

			var quoted [][]byte
			if restoreErr != nil {
				quoted = append(quoted, []byte(restoreErr.Error()), []byte(fmt.Sprintf("%+v", restoreErr)))
			}

			if outcome.Attestation != nil {
				quoted = append(quoted, outcome.Attestation.Canonical)
			}

			require.NotEmpty(t, quoted, "the restore answered nothing to check")

			for _, text := range quoted {
				for _, value := range secrets {
					require.NotEmpty(t, value)
					require.False(t, bytes.Contains(text, value), "an answer quotes a secret")
				}
			}
		})
	}
}

// For an account certified in the first layout, which records no own public
// share, the share the restore must give is the copy's own: an honest copy
// restores, and a copy whose own share is not the one its ciphertext and
// public blob carry fails the library's check.
func TestARestoreFromALayoutOneCertificateComparesTheCopysShare(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutOne)
	transfers := r.world.Transfers(t, r.n)

	stored := storedCopy(t, r.a, r.backupHash)
	honest, err := artifacts.DecodeShareBackup(stored.Canonical)
	require.NoError(t, err)

	try := r.open(t, 1)
	restored := r.attestationOf(t, restoreWith(t, transfers, r.honest(t, try)))
	require.Empty(t, restored.Refusal)
	require.Equal(t, honest.OwnPublicShare, restored.OwnPublicShare)

	aSeat, err := artifacts.DecodeShareBackup(
		storedCopy(t, r.a, copyHash(t, r.world, r.a, r.seatOf(t, r.a))).Canonical)
	require.NoError(t, err)

	try = r.open(t, 1)
	bundle := r.honest(t, try)
	bundle.Backup = r.resignedCopy(t, r.l, "", func(value *artifacts.ShareBackup) {
		value.OwnPublicShare = aSeat.OwnPublicShare
	})

	refused := r.attestationOf(t, restoreWith(t, transfers, bundle))
	require.Equal(t, artifacts.RestoreAttestationBackupInvalid, refused.Refusal)
}

// For an account certified in the first layout, which records no own public
// share for the seat, the restored key attestation names the copy's own
// public share, the one the restore attestation carries.
func TestARestoreOnALayoutOneBaseAttestsTheCopysOwnShare(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutOne)

	stored := storedCopy(t, r.a, r.backupHash)
	copied, err := artifacts.DecodeShareBackup(stored.Canonical)
	require.NoError(t, err)

	try := r.open(t, 1)
	attestation := r.attestationOf(t, restoreWith(t, r.world.Transfers(t, r.n), r.honest(t, try)))
	require.Empty(t, attestation.Refusal)

	key := r.storedKeyAttestation(t, 1)
	require.Equal(t, artifacts.KeyOriginRestored, key.Origin)
	require.Equal(t, copied.OwnPublicShare, key.OwnPublicShare)
	require.Equal(t, attestation.OwnPublicShare, key.OwnPublicShare)
	require.Equal(t, r.seat, key.Seat)
}

// markRestored sets or clears N's mark of the vault as restored from a
// backup, as a restore of N's own state would set it.
func (r *restoring) markRestored(t *testing.T, marked bool) {
	t.Helper()

	_, err := r.n.Database.Owner.Exec(context.WithoutCancel(t.Context()),
		"UPDATE vaults SET restored_from_backup = $1 WHERE vault_id = $2", marked, r.world.VaultID().UUID())
	require.NoError(t, err)
}

// A node that marked the vault as restored from a backup after it admitted
// the try takes no part in it: an honest bundle is the error frame, before
// any part is opened, and so is one whose vault is marked between the
// lock-free look and the unit; nothing is stored or signed.
func TestARestoredVaultTakesNoBundle(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)

	try := r.open(t, 1)
	bundle := r.honest(t, try)
	r.markRestored(t, true)

	watched := r.watchN(t, nil)
	outcome := restoreWith(t, watched.transfers, bundle)
	requireErrorFrame(t, outcome, transfer.ReasonRestoredVault)
	require.Nil(t, outcome.Attestation)
	require.Zero(t, watched.custody.asked(), "a part was opened for a marked vault")
	r.requireNothingStored(t)

	r.markRestored(t, false)

	try = r.open(t, 1)
	bundle = r.honest(t, try)
	watched = r.watchN(t, func(_ *restoreLibrary, custody *restoreCustody) {
		custody.opened = func() { r.markRestored(t, true) }
	})

	outcome = restoreWith(t, watched.transfers, bundle)
	requireErrorFrame(t, outcome, transfer.ReasonRestoredVault)
	r.requireNothingStored(t)
	requireAllZero(t, watched.secrets())
}

// The try's own window ends the restore, whatever expiry the parts carry:
// at the window's end the bundle is the error frame and a millisecond before
// it restores, and a window that ends between the lock-free look and the
// unit is judged again under the locks.
func TestTheTrysWindowEndsItsRestore(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	shorten := func(try opened, end time.Time) {
		_, err := r.n.Database.Owner.Exec(context.WithoutCancel(t.Context()),
			"UPDATE transfer_tries SET expires_at = $1 WHERE attempt_id = $2", end, try.attemptID.UUID())
		require.NoError(t, err)
	}

	try := r.open(t, 1)
	bundle := r.honest(t, try)
	watched := r.watchN(t, func(_ *restoreLibrary, custody *restoreCustody) {
		custody.opened = func() { shorten(try, time.Now().Add(-time.Second)) }
	})

	requireErrorFrame(t, restoreWith(t, watched.transfers, bundle), transfer.ReasonExpired)
	r.requireNothingStored(t)

	try = r.open(t, 1)
	bundle = r.honest(t, try)

	// The parts and the bundle stay valid for ten minutes; the window now
	// ends in five.
	end := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Millisecond)
	shorten(try, end)

	clockedAt := func(instant time.Time) *transferservice.Transfers {
		params := r.world.TransfersParams(t, r.n)
		params.Now = func() time.Time { return instant }

		return transfertest.Compose(t, params)
	}

	requireErrorFrame(t, restoreWith(t, clockedAt(end), bundle), transfer.ReasonExpired)
	r.requireNothingStored(t)

	restored := r.attestationOf(t, restoreWith(t, clockedAt(end.Add(-time.Millisecond)), bundle))
	require.Empty(t, restored.Refusal)
}

// Two deliveries of one bundle at once both reach the unit: the vault lock
// serializes them, one stores the share and the attestation, and the other
// answers what the first stored.
func TestTwoBundlesOfOneTryStoreOneShare(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	bundle := r.honest(t, try)

	var (
		mu      sync.Mutex
		arrived int
		both    = make(chan struct{})
	)

	watched := r.watchN(t, func(_ *restoreLibrary, custody *restoreCustody) {
		custody.opened = func() {
			mu.Lock()
			arrived++
			if arrived == 2 {
				close(both)
			}
			mu.Unlock()

			select {
			case <-both:
			case <-time.After(time.Minute):
			}
		}
	})

	outcomes := make([]transfer.Outcome, 2)
	errs := make([]error, 2)

	var workers sync.WaitGroup
	for i := range outcomes {
		workers.Go(func() { outcomes[i], errs[i] = watched.transfers.Restore(t.Context(), bundle) })
	}

	workers.Wait()

	for i := range outcomes {
		require.NoError(t, errs[i])
		require.Empty(t, r.attestationOf(t, outcomes[i]).Refusal)
	}

	require.Equal(t, 2, watched.custody.asked(), "both deliveries did not reach the restore")
	require.Equal(t, outcomes[0].Attestation, outcomes[1].Attestation, "the two callers got different answers")
	require.Equal(t, 1, count(t, r.n, "SELECT count(*) FROM restored_shares"))
	require.Equal(t, 1, count(t, r.n, "SELECT count(*) FROM transfer_tries WHERE attestation_canonical IS NOT NULL"))
	require.Equal(t, 1, shareEvents(t, r.n))
	requireAllZero(t, watched.secrets())
}

// A copy restores only into a target that keeps the seat rule of the
// version the copy was made under: the restored share is framed for the
// target's seats, so a copy of a version under another rule is refused.
func TestACopyOfAnotherSeatRuleIsRefused(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)

	var memory vault.Memory

	require.NoError(t, postgres.NewManager(r.n.Worker).DoConsistentRead(t.Context(), func(ctx context.Context) error {
		var err error
		memory, err = postgres.NewVaultVersionRepo(r.n.Worker).LoadMemory(ctx, r.world.VaultID())

		return err
	}))

	target, final := memory.CurrentFinal()
	require.True(t, final)

	base := r.world.Account.Certificate
	require.True(t, transferservice.TakesCopyVersion(memory, target, base, r.world.First.Hash()),
		"a copy of the first version does not restore into a target of its rule")

	otherRule := target
	otherRule.Manifest.AccessRule.Threshold++
	require.False(t, transferservice.TakesCopyVersion(memory, otherRule, base, r.world.First.Hash()),
		"a copy restores into a target of another seat rule")

	require.False(t, transferservice.TakesCopyVersion(memory, target, base, fmt.Sprintf("sha256:%064x", 7)),
		"a copy of a version off the chain was taken")
}

// A delivery of a bundle N answered gets the stored attestation back byte
// for byte, whatever N's standing became since: after the try's window, and
// after the vault is marked restored. One that was past the match when
// another delivery stored the attestation, and reaches the unit after the
// window ended, gets the same bytes; nothing new is stored or signed.
func TestAnAnsweredBundleIsAnsweredAgainWhateverTheStanding(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	bundle := r.honest(t, try)

	first := restoreWith(t, r.world.Transfers(t, r.n), bundle)
	require.Empty(t, r.attestationOf(t, first).Refusal)

	late := r.world.TransfersParams(t, r.n)
	late.Now = func() time.Time { return time.Now().Add(2 * time.Hour).UTC() }
	require.Equal(t, first.Attestation, restoreWith(t, transfertest.Compose(t, late), bundle).Attestation,
		"a bundle after the window was not answered from storage")

	r.markRestored(t, true)
	require.Equal(t, first.Attestation, restoreWith(t, r.world.Transfers(t, r.n), bundle).Attestation,
		"a bundle after the mark was not answered from storage")
	r.markRestored(t, false)

	try = r.open(t, 1)
	bundle = r.honest(t, try)

	var stored transfer.Outcome

	nested := false
	watched := r.watchN(t, func(_ *restoreLibrary, custody *restoreCustody) {
		custody.opened = func() {
			if nested {
				return
			}

			nested = true

			// Another delivery stores the attestation while this one is
			// past the match, and then the try's window ends.
			stored = restoreWith(t, r.world.Transfers(t, r.n), bundle)

			_, err := r.n.Database.Owner.Exec(context.WithoutCancel(t.Context()),
				"UPDATE transfer_tries SET expires_at = $1 WHERE attempt_id = $2",
				time.Now().Add(-time.Second), try.attemptID.UUID())
			require.NoError(t, err)
		}
	})

	outcome := restoreWith(t, watched.transfers, bundle)
	require.Empty(t, r.attestationOf(t, stored).Refusal)
	require.Equal(t, stored.Attestation, outcome.Attestation, "the unit did not answer the stored attestation")
	require.Equal(t, 1, count(t, r.n, "SELECT count(*) FROM restored_shares"))
	requireAllZero(t, watched.secrets())
}
