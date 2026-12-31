package announcementresponder_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
)

// withDKGAttempt arms the Attempt lookup that answers the succeeded key
// generation attempt row a certificate handler reads back to build its own
// local half of a certificate check (the public key, address, seat and key
// attestation THIS signer's key generation produced): exactly deliveries
// calls, one per certificate announcement the test drives.
func withDKGAttempt(t *testing.T, self *harness, sample *fixture, deliveries int) {
	t.Helper()

	row, _ := sample.keyAttemptRow(t)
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

// The local half of a certificate check reads the key attestation this
// signer stored for the certificate's key generation: the public key, the
// address, the seat it names and the stored attestation itself, byte for
// byte. A stored answer that is not a key attestation is this signer's own
// storage fault.
func TestTheLocalHalfReadsTheStoredKeyAttestation(t *testing.T) {
	t.Parallel()

	t.Run("a stored answer that is not a key attestation", func(t *testing.T) {
		t.Parallel()

		self := newHarness(t)
		sample := newFixture(t)
		withAcceptedVault(self, sample)

		row, _ := sample.keyAttemptRow(t)
		row.ResponseBytes = artifact.Response{
			Canonical: []byte("no key attestation"), IdentitySignature: []byte("signature"),
		}.Encode()
		self.ceremonies.EXPECT().Attempt(mock.Anything, row.AttemptID).Return(row, true, nil).Once()

		certificate := sample.certificate(t)

		_, err := self.worker.LocalCertificateForTest(
			t.Context(), sample.activeAccountRow(certificate.Hash()), certificate)
		require.ErrorIs(t, err, errorz.StorageFailure)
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
		require.Equal(t, sample.vaultManifest.Canonical(), local.Vault.Canonical())
		require.Equal(t, ids.AccountID(sample.accountID), local.AccountID)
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
// before anything is checked -- there is no local half to check it against --
// in either round.
func TestControlAccountCertificateRefusesAnUnknownAccount(t *testing.T) {
	t.Parallel()

	for _, complete := range []bool{false, true} {
		self := newHarness(t)
		sample := newFixture(t)
		self.accounts.value = nil

		certificate := sample.certificate(t)

		var acceptances []pairing.SignedArtifact
		if complete {
			acceptances = sample.acceptancesFor(t, certificate, sample.roster)
		}

		frame := self.announce(t, sample.certificateControl(certificate, acceptances))

		refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
		require.Equal(t, "this signer never admitted the account this certificate names", refusal.Message,
			"complete %v", complete)
		require.Empty(t, self.evidence.recorded, "complete %v: evidence was recorded", complete)
		// No Accept expectation is armed: an unexpected call fails the test by
		// name.
	}
}

// A certificate of another format version does not decode, so the door
// cannot name an account or an attempt to refuse it under: the announcement
// ends with an error, no frame is sent and nothing is written or handed on,
// whether or not the signer holds the account and whatever the key epoch.
func TestACertificateOfAnotherVersionIsAnErrorAndWritesNothing(t *testing.T) {
	t.Parallel()

	for _, held := range []bool{false, true} {
		for _, keyEpoch := range []uint64{0, 1} {
			self := newHarness(t)
			sample := newFixture(t)

			if held {
				self.accounts.value = sample.accountRow(account.StateProvisioning)
			}

			certificate := sample.certificate(t)
			certificate.KeyEpoch = keyEpoch
			certificate.Version = artifacts.AccountCertificateVersion + 1

			frame, err := self.worker.Announce(t.Context(), sample.certificateControl(certificate, nil), nil)

			require.ErrorIs(t, err, artifacts.ErrUnsupported, "held %v, key epoch %d", held, keyEpoch)
			require.Nil(t, frame, "held %v, key epoch %d: a frame was sent", held, keyEpoch)
			require.Empty(t, self.evidence.recorded, "held %v, key epoch %d: evidence was recorded", held, keyEpoch)
			// No Ceremonies expectation is armed: an Accept or an activation
			// fails the test as an unexpected call.
		}
	}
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

// withCertificateFixture is an account of a vault, provisioning, whose key
// generation this signer answered with a key attestation: the attempt row is
// read back once per certificate announcement. It returns the stored
// attestation.
func withCertificateFixture(t *testing.T, deliveries int) (*harness, *fixture, artifact.Signed) {
	t.Helper()

	self := newHarness(t)
	sample := newFixture(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	withAcceptedVault(self, sample)

	row, own := sample.keyAttemptRow(t)
	self.ceremonies.EXPECT().Attempt(mock.Anything, row.AttemptID).Return(row, true, nil).Times(deliveries)

	return self, sample, own
}

// A certificate that carries this signer's own attestation and a lineage that
// is its chain of the vault is accepted in the draft round and makes the
// account active in the complete round.
func TestACertificateIsAcceptedAndActivatesTheAccount(t *testing.T) {
	t.Parallel()

	self, sample, own := withCertificateFixture(t, 2)
	certificate := sample.certificateWith(t, own)

	stored := &account.Certificate{
		AcceptanceBytes: artifact.Signed{Canonical: []byte("my acceptance"), IdentitySignature: []byte("sig")}.Encode(),
	}
	draftAccepted := self.acceptCertificate(t, stored, nil)

	draft := self.announce(t, sample.certificateControl(certificate, nil))
	requireResponse(t, draft, pairing.ResponseCertificateAcceptance)

	checks := waittest.Within(t, draftAccepted, recordWait, "the draft's acceptance was never recorded")
	require.Equal(t, certificate.Hash(), checks.CertificateHash)

	completeAccepted := self.acceptCertificate(t, stored, nil)
	activated := self.activate(t, nil)

	complete := self.announce(t,
		sample.certificateControl(certificate, sample.acceptancesFor(t, certificate, sample.roster)))
	requireResponse(t, complete, pairing.ResponseCertificateAcceptance)

	waittest.Within(t, completeAccepted, recordWait, "the complete round's acceptance was never recorded")
	activation := waittest.Within(t, activated, recordWait, "the account was never activated")
	require.Equal(t, certificate.Hash(), activation.CertificateHash)
	require.Equal(t, certificate.PublicKey, activation.PublicKey)
	require.Equal(t, certificate.Address, activation.Address)
}

// A hub chooses every byte of the certificate frame. A certificate whose
// attestation for this signer's seat is not the one this signer stored is
// refused before any acceptance is signed, even when this signer's own key
// signed it: a re-signed attestation over another own public share passes
// every core check. So is a certificate whose lineage does not start at this
// signer's first version of the vault.
func TestACertificateThatIsNotThisSignersOwnIsRefused(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, self *harness, sample *fixture, own artifact.Signed) *artifacts.AccountCertificate{
		"its own seat carries another own public share": func(
			t *testing.T, _ *harness, sample *fixture, own artifact.Signed,
		) *artifacts.AccountCertificate {
			t.Helper()

			certificate := sample.certificateWith(t, own)
			for index, attestation := range certificate.KeyAttestations {
				if attestation.SignerID == sample.signerID.UUID() {
					certificate.KeyAttestations[index] = sample.keyAttestationOf(t, sample.signerID)
				}
			}

			return certificate
		},
		"its lineage is not this signer's chain": func(
			t *testing.T, self *harness, sample *fixture, own artifact.Signed,
		) *artifacts.AccountCertificate {
			t.Helper()

			// The certificate is coherent; this signer's chain of the vault
			// starts at another first version.
			other := newFixture(t)

			zero, onChain := vault.VersionZero(other.vaultRow(vault.StateAccepted))
			require.True(t, onChain)

			self.acceptedVaults.chain = []vault.Version{zero}

			return sample.certificateWith(t, own)
		},
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self, sample, own := withCertificateFixture(t, 1)
			certificate := bend(t, self, sample, own)

			require.True(t, certificate.VerifyDraft(testChains).OK(),
				"vks-core refuses the certificate, so the case proves nothing about this signer's own checks")

			frame := self.announce(t, sample.certificateControl(certificate, nil))

			requireRefusal(t, frame, pairing.ErrorStaleAttempt)
			// No Accept expectation is armed: an unexpected call fails the
			// test by name, which is how the mock spells "an acceptance was
			// signed".
		})
	}
}

// A complete certificate the door refuses -- one that fails verification,
// conflicts with the stored certificate of its epoch, or names an account
// that turned terminal -- is answered with its refusal.
func TestARefusedCompleteCertificateIsAnsweredWithItsRefusal(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		code    pairing.ErrorCode
		prepare func(t *testing.T, self *harness, acceptances []pairing.SignedArtifact) []pairing.SignedArtifact
	}{
		{name: "it fails verification", code: pairing.ErrorStaleAttempt,
			prepare: func(_ *testing.T, _ *harness, acceptances []pairing.SignedArtifact) []pairing.SignedArtifact {
				altered := slices.Clone(acceptances)
				altered[0].Canonical = []byte("not an acceptance")

				return altered
			}},
		{name: "it conflicts with the stored certificate", code: pairing.ErrorStaleAttempt,
			prepare: func(t *testing.T, self *harness, acceptances []pairing.SignedArtifact) []pairing.SignedArtifact {
				t.Helper()
				self.acceptCertificate(t, nil, errWrap(errorz.AccountCertificateConflict))

				return acceptances
			}},
		{name: "its account turned terminal", code: pairing.ErrorAccountStateInvalid,
			prepare: func(t *testing.T, self *harness, acceptances []pairing.SignedArtifact) []pairing.SignedArtifact {
				t.Helper()
				self.acceptCertificate(t, &account.Certificate{
					AcceptanceBytes: artifact.Signed{Canonical: []byte("accepted")}.Encode(),
				}, nil)
				self.activate(t, errWrap(errorz.AccountStateInvalid))

				return acceptances
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			self, sample := withAcceptedCertificateFixture(t, 1)
			certificate := sample.certificate(t)
			acceptances := tc.prepare(t, self, sample.acceptancesFor(t, certificate, sample.roster))

			frame := self.announce(t, sample.certificateControl(certificate, acceptances))

			requireRefusal(t, frame, tc.code)
		})
	}
}

// A certificate above key epoch 0, a draft or a complete one, is refused
// whether or not the signer holds the account, and nothing is accepted,
// activated or recorded: every account the signer holds is at key epoch 0,
// and the certificate fails the local check of one it holds. No Accept or
// Activate expectation is armed, so either call fails the test by name.
func TestACertificateAboveKeyEpochZeroIsRefusedAndStoresNothing(t *testing.T) {
	t.Parallel()

	for _, held := range []bool{false, true} {
		for _, complete := range []bool{false, true} {
			self := newHarness(t)
			sample := newFixture(t)
			self.accounts.value = nil

			if held {
				self.accounts.value = sample.accountRow(account.StateActive)
				withAcceptedVault(self, sample)
				withDKGAttempt(t, self, sample, 1)
			}

			certificate := sample.certificate(t)
			certificate.KeyEpoch = 1

			var acceptances []pairing.SignedArtifact
			if complete {
				acceptances = sample.acceptancesFor(t, certificate, sample.roster)
			}

			frame := self.announce(t, sample.certificateControl(certificate, acceptances))

			requireRefusal(t, frame, pairing.ErrorStaleAttempt)
			require.Empty(t, self.evidence.recorded, "held %v, complete %v: evidence was recorded", held, complete)
		}
	}
}
