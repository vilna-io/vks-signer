package transferservice_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A holder that keeps its seat answers a transfer manifest with its key
// attestation of origin carried: signed once from its own stored facts,
// stored with the try, and repeated from the try row. Every node of these
// tests is a real one with a database of its own, and every share is the
// real library's; a share is compared by length and equality, never shown.

// keyCustody counts what the custodian is asked to open and sign.
type keyCustody struct {
	transferservice.Custody

	mu        sync.Mutex
	opened    int
	signed    int
	recovered int
}

func (c *keyCustody) OpenMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	c.mu.Lock()
	c.opened++
	c.mu.Unlock()

	return c.Custody.OpenMaterial(ctx, binding, sealed)
}

func (c *keyCustody) SignKeyAttestation(
	ctx context.Context, value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	c.mu.Lock()
	c.signed++
	c.mu.Unlock()

	return c.Custody.SignKeyAttestation(ctx, value)
}

func (c *keyCustody) OpenRecoveryKey(
	ctx context.Context, binding domainsigner.RecoveryKeyBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	c.mu.Lock()
	c.recovered++
	c.mu.Unlock()

	return c.Custody.OpenRecoveryKey(ctx, binding, sealed)
}

// custodyCalls are how often the custodian was asked for each thing.
type custodyCalls struct {
	opened, signed, recovered int
}

// counts are how often the custodian opened a share, signed a key
// attestation and opened a recovery key.
func (c *keyCustody) counts() custodyCalls {
	c.mu.Lock()
	defer c.mu.Unlock()

	return custodyCalls{opened: c.opened, signed: c.signed, recovered: c.recovered}
}

// keyWatched is party's transfers with its custodian watched.
func keyWatched(
	t *testing.T,
	world *transfertest.World,
	party *transfertest.Party,
) (*transferservice.Transfers, *keyCustody) {
	t.Helper()

	params := world.TransfersParams(t, party)
	custody := &keyCustody{Custody: params.Custody}
	params.Custody = custody

	return transfertest.Compose(t, params), custody
}

// keyAttestationOf is the key attestation outcome answers, verified under
// party's identity key and the profile of the account's suite.
func keyAttestationOf(
	t *testing.T, world *transfertest.World, party *transfertest.Party, outcome transfer.Outcome,
) *artifacts.KeyAttestation {
	t.Helper()

	require.Nil(t, outcome.Refusal, "the manifest was refused")
	require.NotNil(t, outcome.KeyAttestation, "the manifest was answered with no key attestation")

	decoded, err := artifacts.DecodeKeyAttestation(outcome.KeyAttestation.Canonical)
	require.NoError(t, err)

	decoded.IdentitySignature = outcome.KeyAttestation.IdentitySignature

	profile, known := keyprofile.For(world.Account.Manifest.Protocol.Suite)
	require.True(t, known)
	require.NoError(t, decoded.Verify(party.Identity.IdentityPublicKey, profile),
		"the key attestation does not verify under the node's identity key")

	return decoded
}

// recordedShareOf is the own public share the base certificate records for
// seat.
func recordedShareOf(t *testing.T, base *artifacts.AccountCertificate, seat string) []byte {
	t.Helper()

	for _, attestation := range base.KeyAttestations {
		if attestation.Seat == seat {
			return attestation.OwnPublicShare
		}
	}

	require.Fail(t, "the base records no share for the seat")

	return nil
}

func keyAttestedEvents(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM audit_events WHERE event_type = $1",
		string(audit.EventTypeTransferKeyAttested))
}

func cachedShares(t *testing.T, party *transfertest.Party) int {
	t.Helper()

	return count(t, party, "SELECT count(*) FROM own_public_shares")
}

func cachedShare(t *testing.T, party *transfertest.Party, accountID ids.AccountID, keyEpoch int64) []byte {
	t.Helper()

	share, found, err := postgres.NewOwnShareRepo(party.Owner).Get(t.Context(), accountID, keyEpoch)
	require.NoError(t, err)
	require.True(t, found, "no own public share is cached")

	return share
}

// rebase replaces party's stored active certificate of the account with
// the one change makes of it, and points the account row at it: the node
// then holds the changed certificate as the base its tries start from.
func rebase(
	t *testing.T, world *transfertest.World, party *transfertest.Party, change func(*artifacts.AccountCertificate),
) *artifacts.AccountCertificate {
	t.Helper()

	stored, found, err := postgres.NewCertificateRepo(party.Owner).GetByAccountIDAndKeyEpoch(
		t.Context(), world.Account.ID, int64(world.Account.Certificate.KeyEpoch))
	require.NoError(t, err)
	require.True(t, found)

	certificate, err := artifacts.DecodeAccountCertificate(stored.CertificateBytes)
	require.NoError(t, err)

	change(certificate)

	var active string
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT active_certificate_hash FROM accounts WHERE account_id = $1", world.Account.ID.UUID()).Scan(&active))

	hash := certificate.Hash()
	activeHash := hash
	if !strings.HasPrefix(active, "sha256:") {
		activeHash = strings.TrimPrefix(hash, "sha256:")
	}

	// One statement, so the account row's reference to its certificate is
	// checked once both rows changed.
	_, err = party.Database.Owner.Exec(t.Context(), `
		WITH certificate AS (
			UPDATE account_certificates SET certificate_bytes = $2, certificate_hash = $3 WHERE account_id = $1
		)
		UPDATE accounts SET active_certificate_hash = $4 WHERE account_id = $1`,
		world.Account.ID.UUID(), certificate.Canonical(), hash, activeHash)
	require.NoError(t, err)

	return certificate
}

// A kept holder answers its manifest with a carried key attestation, signed
// under its identity key, naming the try as the node stored it, the base's
// key, address and hash, its own seat and the own public share the base
// records for it. The try row holds the same bytes, and the chain one event
// filed under the account in the vault.
func TestAKeptHolderAnswersItsManifestWithACarriedKeyAttestation(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	manifest := made.world.Manifest(1)
	admission := manifestDoor(manifest, 0)

	outcome := admitManifest(t, made.world.Transfers(t, made.a), admission)
	attestation := keyAttestationOf(t, made.world, made.a, outcome)

	base := made.world.Account.Certificate
	seat := made.world.SeatOf(t, made.a)

	require.Equal(t, artifacts.KeyOriginCarried, attestation.Origin)
	require.Equal(t, made.world.Account.ID.UUID(), attestation.AccountID)
	require.Equal(t, manifest.Hash(), attestation.AccountManifestHash)
	require.Equal(t, uint64(1), attestation.KeyEpoch)
	require.Equal(t, admission.AttemptID.UUID(), attestation.AttemptID)
	require.Equal(t, base.PublicKey, attestation.PublicKey)
	require.Equal(t, base.Address, attestation.Address)
	require.Equal(t, base.Hash(), attestation.BaseCertificateHash)
	require.Equal(t, made.a.ID.UUID(), attestation.SignerID)
	require.Equal(t, seat, attestation.Seat)
	require.Equal(t, recordedShareOf(t, base, seat), attestation.OwnPublicShare)

	stored := storedTry(t, made.a, made.world.Account.ID, 1)
	require.Equal(t, outcome.KeyAttestation, stored.KeyAttestation, "the answer is not the stored attestation")

	require.Equal(t, 1, keyAttestedEvents(t, made.a))
	require.Equal(t, 1, count(t, made.a,
		"SELECT count(*) FROM audit_events WHERE event_type = $1 AND vault_id = $2 AND account_id = $3",
		string(audit.EventTypeTransferKeyAttested), made.world.VaultID().UUID(), made.world.Account.ID.UUID()))
}

// A repeat of the manifest is answered with the stored bytes: nothing is
// signed again and nothing is appended.
func TestARepeatedManifestIsAnsweredWithTheStoredKeyAttestation(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	transfers, custody := keyWatched(t, made.world, made.a)
	admission := manifestDoor(made.world.Manifest(1), 0)

	first := admitManifest(t, transfers, admission)
	require.NotNil(t, first.KeyAttestation)

	again := admitManifest(t, transfers, admission)
	require.Equal(t, first, again, "a repeat is not answered byte for byte")

	require.Equal(t, 1, custody.counts().signed, "a repeat was signed again")
	require.Equal(t, 1, keyAttestedEvents(t, made.a))
}

// What a key attestation names is the try as the node stored it: the frame
// gives the service the account, the attempt, the manifest and the base
// epoch, nothing else. A fresh attempt replaces the try and is attested
// anew for that attempt; the fact on the chain is the same, so the chain
// holds one event, and so it does after a try at another key epoch. A try
// of another target version is another fact.
func TestAKeyAttestationNamesTheTryAsTheNodeRecordedIt(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	transfers := made.world.Transfers(t, made.a)
	manifest := made.world.Manifest(1)

	first := manifestDoor(manifest, 0)
	firstAttestation := keyAttestationOf(t, made.world, made.a, admitManifest(t, transfers, first))

	fresh := first
	fresh.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	freshOutcome := admitManifest(t, transfers, fresh)
	freshAttestation := keyAttestationOf(t, made.world, made.a, freshOutcome)

	require.Equal(t, fresh.AttemptID.UUID(), freshAttestation.AttemptID)
	require.Equal(t, first.AttemptID.UUID(), firstAttestation.AttemptID)
	require.Equal(t, firstAttestation.OwnPublicShare, freshAttestation.OwnPublicShare)
	require.Equal(t, firstAttestation.AccountManifestHash, freshAttestation.AccountManifestHash)

	stored := storedTry(t, made.a, made.world.Account.ID, 1)
	require.Equal(t, fresh.AttemptID, stored.AttemptID)
	require.Equal(t, freshOutcome.KeyAttestation, stored.KeyAttestation)

	require.Equal(t, 1, keyAttestedEvents(t, made.a), "the same fact was recorded twice")

	keyAttestationOf(t, made.world, made.a, admitManifest(t, transfers, manifestDoor(made.world.Manifest(2), 0)))
	require.Equal(t, 1, keyAttestedEvents(t, made.a), "another key epoch recorded the same fact again")

	made.world.Replace(t, made.b)
	keyAttestationOf(t, made.world, made.a, admitManifest(t, transfers, manifestDoor(made.world.Manifest(3), 0)))
	require.Equal(t, 2, keyAttestedEvents(t, made.a), "another target version is no fact of its own")
}

// A first-layout base records no own public share: the node opens its
// share once, reads the public part and caches it; a second try of the same
// key epoch under a fresh attempt reads the cache and opens nothing.
func TestALayoutOneKeptHolderReadsItsShareOnce(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutOne)
	transfers, custody := keyWatched(t, made.world, made.a)

	first := keyAttestationOf(t, made.world, made.a,
		admitManifest(t, transfers, manifestDoor(made.world.Manifest(1), 0)))

	require.Equal(t, 1, custody.counts().opened, "the share was not opened exactly once")
	require.Equal(t, 1, cachedShares(t, made.a))

	share, err := made.a.Backend.OwnPublicShare(t.Context(), made.world.Account.Shares[made.a.ID])
	require.NoError(t, err)
	require.Equal(t, share, first.OwnPublicShare, "the attestation names another share than the node holds")
	require.Equal(t, share, cachedShare(t, made.a, made.world.Account.ID, 0))

	second := keyAttestationOf(t, made.world, made.a,
		admitManifest(t, transfers, manifestDoor(made.world.Manifest(1), 0)))

	require.Equal(t, custodyCalls{opened: 1, signed: 2}, custody.counts(), "a later try opened the share again")
	require.Equal(t, first.OwnPublicShare, second.OwnPublicShare)
}

// The own public share is cached as soon as it is read, before the try's
// storing unit: a first-layout try aborted between the opening of the share
// and that unit leaves the value cached, and the next try of the account
// and epoch opens nothing.
func TestAnAbortedTryLeavesTheShareItOpenedCached(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutOne)
	params := made.world.TransfersParams(t, made.a)
	custody := &keyCustody{Custody: params.Custody}
	params.Custody = custody
	plain := transfertest.Compose(t, params)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	first := manifestDoor(made.world.Manifest(1), 0)
	manifest, err := artifacts.DecodeAccountManifest(first.Manifest)
	require.NoError(t, err)

	// The second vault lock is the key attestation's storing unit: the
	// abort runs to its end before the unit asks for it.
	stepped := &steppedVaults{VaultLocker: params.Vaults, call: 2, held: false}
	stepped.at = func(context.Context) bool {
		// The test's own context: the abort is a unit of its own, and the
		// hook runs inside the storing unit's.
		return plain.Abort(ctx, pairing.CeremonyAbort{
			AttemptID: first.AttemptID, AccountID: made.world.Account.ID, AccountManifestHash: manifest.Hash(),
		}) == nil
	}

	steppedParams := params
	steppedParams.Vaults = stepped
	outcome, err := transfertest.Compose(t, steppedParams).AdmitManifest(ctx, first)
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonTryGone)

	require.Equal(t, 1, custody.counts().opened)
	require.Zero(t, keyAttestedEvents(t, made.a), "a try aborted before its unit was recorded")
	require.Equal(t, 1, cachedShares(t, made.a), "the share read for the aborted try was not cached")

	keyAttestationOf(t, made.world, made.a, admitManifest(t, plain, manifestDoor(made.world.Manifest(1), 0)))
	require.Equal(t, 1, custody.counts().opened, "the next try opened the share again")
}

// A second-layout base whose record of the node's seat is the node's own
// gives the own public share: nothing is opened, and the cache holds the
// recorded value.
func TestALayoutTwoKeptHolderOpensNothing(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	transfers, custody := keyWatched(t, made.world, made.a)

	keyAttestationOf(t, made.world, made.a, admitManifest(t, transfers, manifestDoor(made.world.Manifest(1), 0)))

	require.Zero(t, custody.counts().opened, "a share was opened for a base that records it")
	require.Equal(t,
		recordedShareOf(t, made.world.Account.Certificate, made.world.SeatOf(t, made.a)),
		cachedShare(t, made.a, made.world.Account.ID, 0))
}

// A record of the node's seat that names another signer or another
// identity key is not the node's own statement: the node opens its share
// once and caches what it read.
func TestALayoutTwoRecordNotTheNodesOwnIsNotTrusted(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(record *artifacts.KeyAttestation, other identity.PublicKey){
		"another signer id": func(record *artifacts.KeyAttestation, _ identity.PublicKey) {
			record.SignerID = uuid.Must(uuid.NewV7())
		},
		"another identity key": func(record *artifacts.KeyAttestation, other identity.PublicKey) { record.IdentityPublicKey = other },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			made := newIssuing(t, transfertest.LayoutTwo)
			seat := made.world.SeatOf(t, made.a)
			// A value the node would name only if it trusted the record.
			recorded := append([]byte{2}, bytes.Repeat([]byte{7}, 32)...)

			rebase(t, made.world, made.a, func(base *artifacts.AccountCertificate) {
				for _, record := range base.KeyAttestations {
					if record.Seat == seat {
						change(record, made.b.Identity.IdentityPublicKey)
						record.OwnPublicShare = bytes.Clone(recorded)
					}
				}
			})

			transfers, custody := keyWatched(t, made.world, made.a)
			attestation := keyAttestationOf(t, made.world, made.a,
				admitManifest(t, transfers, manifestDoor(made.world.Manifest(1), 0)))

			share, err := made.a.Backend.OwnPublicShare(t.Context(), made.world.Account.Shares[made.a.ID])
			require.NoError(t, err)

			require.Equal(t, 1, custody.counts().opened, "the share was not opened exactly once")
			require.NotEqual(t, recorded, attestation.OwnPublicShare, "a record of another holder was trusted")
			require.Equal(t, share, attestation.OwnPublicShare)
			require.Equal(t, share, cachedShare(t, made.a, made.world.Account.ID, 0))
		})
	}
}

// A base version whose holder of the node's seat has the node's signer id
// under another identity key is no seat the node keeps: holder_mismatch on
// both doors, with nothing stored, signed or opened.
func TestASeatOfTheNodesIdWithOtherKeysIsRefused(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)

	rebase(t, made.world, made.a, func(base *artifacts.AccountCertificate) {
		for index, participant := range base.VaultManifest.Participants {
			if participant.SignerID == made.a.ID.UUID() {
				base.VaultManifest.Participants[index].IdentityKeyFingerprint = made.b.Identity.IdentityFingerprint
			}
		}
	})

	requireHolderMismatch(t, made)
}

// A base version that seats the node on another seat than its seat in the
// target is no seat the node keeps, nor one it restores: holder_mismatch on
// both doors, with nothing stored, signed or opened.
func TestANodeOnAnotherSeatOfTheBaseIsRefused(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)

	rebase(t, made.world, made.a, func(base *artifacts.AccountCertificate) {
		var own, other int

		for index, participant := range base.VaultManifest.Participants {
			if participant.SignerID == made.a.ID.UUID() {
				own = index
			} else if participant.SignerID == made.b.ID.UUID() {
				other = index
			}
		}

		seats := base.VaultManifest.Participants
		seats[own].Seat, seats[other].Seat = seats[other].Seat, seats[own].Seat
	})

	requireHolderMismatch(t, made)
}

// requireHolderMismatch checks that A refuses its manifest and a request
// for N's seat with holder_mismatch, and stores, signs and opens nothing.
func requireHolderMismatch(t *testing.T, made issuing) {
	t.Helper()

	transfers, custody := keyWatched(t, made.world, made.a)

	requireRefused(t, admitManifest(t, transfers, manifestDoor(made.world.Manifest(1), 0)),
		transfer.ReasonHolderMismatch)

	refused := issue(t, transfers, requestFor(t, made.world, made.a, made.seat), made.world.Directory())
	requireRefused(t, refused, transfer.ReasonHolderMismatch)
	require.Nil(t, refused.KeyAttestation)

	require.Equal(t, custodyCalls{}, custody.counts(), "a share or a recovery key was opened, or something signed")
	require.Zero(t, tryRows(t, made.a))
	require.Zero(t, answerRows(t, made.a))
	require.Zero(t, cachedShares(t, made.a))
	require.Zero(t, keyAttestedEvents(t, made.a))
}

// A kept try the request door admitted holds no key attestation: the next
// manifest of the same attempt signs and stores it.
func TestAKeptTryAdmittedOnTheRequestDoorIsAttestedAtItsNextManifest(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	transfers := made.world.Transfers(t, made.a)
	req := requestFor(t, made.world, made.a, made.seat)

	require.NotNil(t, issue(t, transfers, req, made.world.Directory()).Part)
	require.Nil(t, storedTry(t, made.a, made.world.Account.ID, 1).KeyAttestation,
		"the request door signed a key attestation")

	admission := manifestDoor(made.world.Manifest(1), 0)
	admission.AttemptID, admission.Manifest = req.AttemptID, req.Manifest

	outcome := admitManifest(t, transfers, admission)
	attestation := keyAttestationOf(t, made.world, made.a, outcome)
	require.Equal(t, req.AttemptID.UUID(), attestation.AttemptID)
	require.Equal(t, outcome.KeyAttestation, storedTry(t, made.a, made.world.Account.ID, 1).KeyAttestation)
}

// An account whose active certificate is no longer the try's base is
// base_moved: the try stays stored, and nothing is signed.
func TestTheBaseMovedRefusesAKeyAttestation(t *testing.T) {
	t.Parallel()

	made := newIssuing(t, transfertest.LayoutTwo)
	admission := manifestDoor(made.world.Manifest(1), 0)

	admitted, err := transferservice.Admit(t.Context(), made.world.Transfers(t, made.a), requestDoor(admission))
	require.NoError(t, err)
	require.NotNil(t, admitted.Try)

	rebase(t, made.world, made.a, func(base *artifacts.AccountCertificate) { base.CreatedAtUnixMs++ })

	transfers, custody := keyWatched(t, made.world, made.a)
	requireRefused(t, admitManifest(t, transfers, admission), transfer.ReasonBaseMoved)

	require.Zero(t, custody.counts().signed)

	stored := storedTry(t, made.a, made.world.Account.ID, 1)
	require.Nil(t, stored.KeyAttestation)
	require.Equal(t, admission.AttemptID, stored.AttemptID, "a refused key attestation dropped the try")
	require.Zero(t, keyAttestedEvents(t, made.a))
}

// A seat's new holder answers its manifest with nothing before its restore,
// and signs nothing.
func TestANewHolderAnswersNothingBeforeItsRestore(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	transfers, custody := keyWatched(t, r.world, r.n)
	admission := manifestDoor(r.world.Manifest(1), r.world.Account.Certificate.KeyEpoch)

	requireAnswersNothing(t, admitManifest(t, transfers, admission), "")
	requireAnswersNothing(t, admitManifest(t, transfers, admission), "")

	require.Equal(t, custodyCalls{}, custody.counts())
	require.Zero(t, keyAttestedEvents(t, r.n))
}

// A new holder's try that holds its restore attestation and its restored
// share while its key attestation columns are empty is not repaired: its
// manifest is answered with nothing and nothing is signed.
func TestANewHolderTryWithoutAKeyAttestationAnswersNothing(t *testing.T) {
	t.Parallel()

	r := newRestoring(t, transfertest.LayoutTwo)
	try := r.open(t, 1)
	require.Empty(t, r.attestationOf(t, restoreWith(t, r.world.Transfers(t, r.n), r.honest(t, try))).Refusal)

	_, err := r.n.Database.Owner.Exec(t.Context(), `
		UPDATE transfer_tries SET key_attestation_canonical = NULL, key_attestation_signature = NULL,
			key_attested_at = NULL
		WHERE account_id = $1`, r.world.Account.ID.UUID())
	require.NoError(t, err)

	_, found := restoredShareOf(t, r.n, r.world.Account.ID)
	require.True(t, found)
	require.NotNil(t, storedTry(t, r.n, r.world.Account.ID, 1).Attestation)

	transfers, custody := keyWatched(t, r.world, r.n)
	admission := manifestDoor(try.manifest, r.world.Account.Certificate.KeyEpoch)
	admission.AttemptID = try.attemptID

	requireAnswersNothing(t, admitManifest(t, transfers, admission), "")

	require.Equal(t, custodyCalls{}, custody.counts())
	require.Nil(t, storedTry(t, r.n, r.world.Account.ID, 1).KeyAttestation)
}
