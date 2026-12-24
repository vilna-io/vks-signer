package announcementresponder_test

import (
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
)

// withDKGAttempt arms the Attempt lookup that answers the succeeded DKG
// attempt row a certificate handler reads back to build its own local half of
// a certificate check (the public key and address THIS signer's DKG
// produced): exactly deliveries calls, one per certificate announcement the
// test drives.
func withDKGAttempt(t *testing.T, self *harness, sample *fixture, deliveries int) {
	t.Helper()

	row := sample.dkgAttemptRow(t)
	self.ceremonies.EXPECT().Attempt(mock.Anything, ids.AttemptID(sample.dkgAttemptID())).
		Return(row, true, nil).Times(deliveries)
}

func withAcceptedCertificateFixture(t *testing.T, deliveries int) (*harness, *fixture) {
	t.Helper()

	self := newHarness(t)
	sample := newFixture(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	withAcceptedVault(self, sample)
	withDKGAttempt(t, self, sample, deliveries)

	return self, sample
}

// The local half of a certificate check reads whichever attestation this
// signer stored for the certificate's key generation. A DKG attestation, which
// an account certified in the first layout holds, still gives the public key
// and address and names no seat; a key attestation gives them, the seat it
// names and the stored attestation itself, byte for byte.
func TestTheLocalHalfReadsBothAttestations(t *testing.T) {
	t.Parallel()

	t.Run("a stored DKG attestation", func(t *testing.T) {
		t.Parallel()

		self := newHarness(t)
		sample := newFixture(t)
		withAcceptedVault(self, sample)
		withDKGAttempt(t, self, sample, 1)

		certificate := sample.certificate(t)

		local, err := self.worker.LocalCertificateForTest(
			t.Context(), sample.activeAccountRow(certificate.Hash()), certificate)
		require.NoError(t, err)

		require.Equal(t, sample.publicKey, local.PublicKey)
		require.Equal(t, sample.address, local.Address)
		require.Equal(t, sample.vaultManifest.Canonical(), local.Vault.Canonical())
		require.Equal(t, ids.AccountID(sample.accountID), local.AccountID)
		require.Empty(t, local.Seat)
		require.Empty(t, local.KeyAttestation.Canonical)
		require.Empty(t, local.KeyAttestation.IdentitySignature)
	})

	t.Run("a stored key attestation", func(t *testing.T) {
		t.Parallel()

		self := newHarness(t)
		sample := newFixture(t)
		withAcceptedVault(self, sample)

		row, attestation := sample.keyAttemptRow(t)
		self.ceremonies.EXPECT().Attempt(mock.Anything, row.AttemptID).Return(row, true, nil).Once()

		local, err := self.worker.LocalCertificateForTest(
			t.Context(), sample.accountRow(account.StateProvisioning), sample.certificate(t))
		require.NoError(t, err)

		seat, _ := sample.vaultManifest.SeatOf(sample.signerID.UUID())

		require.Equal(t, sample.publicKey, local.PublicKey)
		require.Equal(t, sample.address, local.Address)
		require.Equal(t, seat, local.Seat)
		require.Equal(t, attestation, local.KeyAttestation)
	})
}

// The draft round: every check a certificate lacking acceptances can run
// passes, this signer signs its own acceptance exactly once, and the epoch
// is NOT activated -- that is the complete round's doing.
func TestControlAccountCertificateAcceptsADraftAndAnswersTheAcceptance(t *testing.T) {
	t.Parallel()

	self, sample := withAcceptedCertificateFixture(t, 1)
	certificate := sample.certificate(t)

	// One local, not two literals: the bytes the row stores and the bytes the
	// hash commits to are the SAME bytes, which only a shared value can
	// guarantee.
	signed := artifact.Signed{
		Canonical:         []byte("my acceptance"),
		IdentitySignature: []byte("my signature"),
	}

	accepted := self.acceptCertificate(
		t,
		&account.Certificate{
			AccountID:       ids.AccountID(sample.accountID),
			KeyEpoch:        0,
			AcceptanceBytes: signed.Encode(),
			AcceptanceHash:  artifact.Hash(signed.Encode()),
		},
		nil,
	)

	frame := self.announce(t, sample.certificateControl(certificate, nil))

	response := requireResponse(t, frame, pairing.ResponseCertificateAcceptance)
	require.Equal(t, []byte("my acceptance"), response.Artifact.Canonical)
	require.Equal(t, []byte("my signature"), response.Artifact.IdentitySignature)

	checks := waittest.Within(t, accepted, recordWait, "the acceptance was never recorded")
	require.Equal(t, certificate.Hash(), checks.CertificateHash)
	// No Activate expectation is armed: an unexpected call fails the test by
	// name — "a draft round activated the account".
}

// The complete round: all acceptances present, all fifteen checks run, and
// only NOW does the epoch activate -- with the certificate's own public key
// and address, not anything read back from storage.
func TestControlAccountCertificateActivatesOnTheCompleteRound(t *testing.T) {
	t.Parallel()

	self, sample := withAcceptedCertificateFixture(t, 1)
	certificate := sample.certificate(t)
	acceptances := sample.acceptancesFor(t, certificate, sample.roster)

	accepted := self.acceptCertificate(
		t,
		&account.Certificate{
			AcceptanceBytes: artifact.Signed{
				Canonical: []byte("my acceptance"), IdentitySignature: []byte("my signature"),
			}.Encode(),
		},
		nil,
	)
	activated := self.activate(t, nil)

	frame := self.announce(t, sample.certificateControl(certificate, acceptances))

	requireResponse(t, frame, pairing.ResponseCertificateAcceptance)

	waittest.Within(t, accepted, recordWait, "the acceptance was never recorded")
	activation := waittest.Within(t, activated, recordWait, "the epoch was never activated")
	require.Equal(t, certificate.PublicKey, activation.PublicKey)
	require.Equal(t, certificate.Address, activation.Address)
	require.Equal(t, certificate.Hash(), activation.CertificateHash)
}

// A certificate naming an account this signer never admitted is refused
// before anything is checked -- there is no local half to check it against.
func TestControlAccountCertificateRefusesAnUnknownAccount(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.accounts.value = nil

	certificate := sample.certificate(t)
	frame := self.announce(t, sample.certificateControl(certificate, nil))

	requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	// No Accept expectation is armed: an unexpected call fails the test by
	// name.
}

// A certificate whose embedded vault manifest is not the one this signer
// locally accepted is refused before it is preaccepted -- the local check
// compares canonical BYTES, not merely a hash a hostile Hub could have
// rewritten to match a swapped manifest.
func TestCertificateWithMutatedVaultManifestIsNotPreaccepted(t *testing.T) {
	t.Parallel()

	self, sample := withAcceptedCertificateFixture(t, 1)
	certificate := sample.certificate(t)

	// The LOCAL vault this signer actually accepted is not byte-identical to
	// the one the certificate embeds, whatever hash the fake happens to file
	// it under: same key, different canonical manifest.
	mutated := sample.vaultRow(vault.StateAccepted)
	mutated.Manifest.CreatedAtUnixMs -= 1000
	self.acceptedVaults.byHash = map[string]*vault.Vault{certificate.VaultHash: mutated}

	frame := self.announce(t, sample.certificateControl(certificate, nil))

	requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	// No Accept expectation is armed: an unexpected call fails the test by
	// name — "a certificate whose vault manifest was mutated was preaccepted".
}

// A second, DIFFERENT certificate for one account epoch is the Hub
// contradicting itself: recorded in the append-only chain and refused, never
// treated as a benign duplicate.
func TestControlAccountCertificateRefusesAConflictingCertificate(t *testing.T) {
	t.Parallel()

	self, sample := withAcceptedCertificateFixture(t, 1)
	certificate := sample.certificate(t)

	self.acceptCertificate(t, nil, errWrap(errorz.AccountCertificateConflict))

	frame := self.announce(t, sample.certificateControl(certificate, nil))

	refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded)

	// The certificate frame declares no correlation of its own, so the artifact
	// supplies all four — the DKG attempt included. An account whose
	// certificate this signer refuses cannot become active on that key
	// generation, so a Hub still holding it open has exactly this refusal as
	// its reason to close it; on one already terminal, naming it is a no-op.
	requireCorrelation(t, refusal, sample.accountAxes().
		withAttempt(ids.AttemptID(sample.dkgAttemptID())))
}

// A complete certificate whose activation races AccountClosed receives the
// same terminal refusal on every delivery. The delayed draft path is covered
// through a genuinely failed Postgres account in certificate_closed_live_test.
func TestCertificateActivationRefusesTerminatedAccount(t *testing.T) {
	t.Parallel()

	self, sample := withAcceptedCertificateFixture(t, 2)
	certificate := sample.certificate(t)
	stored := &account.Certificate{
		AcceptanceBytes: artifact.Signed{Canonical: []byte("accepted")}.Encode(),
	}
	self.acceptCertificate(t, stored, nil)
	self.acceptCertificate(t, stored, nil)
	self.activate(t, errWrap(errorz.AccountStateInvalid))
	self.activate(t, errWrap(errorz.AccountStateInvalid))

	control := sample.certificateControl(certificate, sample.acceptancesFor(t, certificate, sample.roster))
	first := self.announce(t, control)
	second := self.announce(t, control)

	requireRefusal(t, first, pairing.ErrorAccountStateInvalid)
	require.Equal(t, first, second)
	require.Empty(t, self.evidence.recorded)
}
