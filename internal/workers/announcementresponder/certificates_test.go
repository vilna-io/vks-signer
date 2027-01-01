package announcementresponder_test

import (
	"bytes"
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
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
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
		&account.CertificateRow{
			AccountID:  ids.AccountID(sample.accountID),
			KeyEpoch:   0,
			Acceptance: &account.SignedBytes{Bytes: signed.Encode(), Hash: artifact.Hash(signed.Encode())},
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
// and address, not anything read back from storage. The final is then stored
// and stated by the change's service, and the answer is its statement.
func TestControlAccountCertificateActivatesOnTheCompleteRound(t *testing.T) {
	t.Parallel()

	self, sample := withAcceptedCertificateFixture(t, 1)
	certificate := sample.certificate(t)
	acceptances := sample.acceptancesFor(t, certificate, sample.roster)

	accepted := self.acceptCertificate(
		t,
		&account.CertificateRow{
			Acceptance: &account.SignedBytes{Bytes: artifact.Signed{
				Canonical: []byte("my acceptance"), IdentitySignature: []byte("my signature"),
			}.Encode()},
		},
		nil,
	)
	activated := self.activate(t, nil)
	stored := statedBy(self)

	frame := self.announce(t, sample.certificateControl(certificate, acceptances))

	requireStored(t, frame, certificate, stored)

	waittest.Within(t, accepted, recordWait, "the acceptance was never recorded")
	activation := waittest.Within(t, activated, recordWait, "the epoch was never activated")
	require.Equal(t, certificate.PublicKey, activation.PublicKey)
	require.Equal(t, certificate.Address, activation.Address)
	require.Equal(t, certificate.Hash(), activation.CertificateHash)
	require.Len(t, self.transfers.finals, 1, "the activated final was not stored and stated")
	require.Len(t, self.transfers.finals[0].Acceptances, len(acceptances))
}

// statedBy arms the change's service to answer a final with a statement,
// and returns it.
func statedBy(self *harness) *account.SignedArtifact {
	stored := &account.SignedArtifact{
		Canonical: bytes.Repeat([]byte{5}, pairing.StoredCanonicalBytes),
		Signature: bytes.Repeat([]byte{6}, pairing.StoredSignatureBytes),
	}
	self.transfers.taken = transfer.Final{Stored: stored}

	return stored
}

// requireStored requires frame to answer certificate with stored, byte for
// byte.
func requireStored(
	t *testing.T, frame *pairing.SignerFrame, certificate *artifacts.AccountCertificate,
	stored *account.SignedArtifact,
) {
	t.Helper()

	require.NotNil(t, frame, "expected a stored statement, got silence")
	require.Equal(t, pairing.SignerFrameAnswer, frame.Kind)
	requireSubject(t, frame.Answer, certificateSubjectOf(t, certificate))
	require.NotNil(t, frame.Answer.Stored)
	require.True(t, bytes.Equal(stored.Canonical, frame.Answer.Stored.Canonical))
	require.True(t, bytes.Equal(stored.Signature, frame.Answer.Stored.IdentitySignature))
}

// A certificate of another format version does not decode, so the door
// cannot name an account or an attempt to refuse it under: the frame is
// dropped with no error of the node's, no frame is sent and nothing is
// written or handed on, whether or not the signer holds the account and
// whatever the key epoch.
func TestACertificateOfAnotherVersionIsDroppedAndWritesNothing(t *testing.T) {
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

			require.NoError(t, err, "held %v, key epoch %d: the hub's bytes were reported as a failure", held, keyEpoch)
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

	requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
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

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded)

	// The certificate frame carries nothing outside its artifact, so the
	// answer names the certificate: its account, key epoch and hash.
	requireSubject(t, refusal, certificateSubjectOf(t, certificate))
}

// A complete certificate whose activation races AccountClosed receives the
// same terminal refusal on every delivery. The delayed draft path is covered
// through a genuinely failed Postgres account in certificate_closed_live_test.
func TestCertificateActivationRefusesTerminatedAccount(t *testing.T) {
	t.Parallel()

	self, sample := withAcceptedCertificateFixture(t, 2)
	certificate := sample.certificate(t)
	stored := &account.CertificateRow{
		Acceptance: &account.SignedBytes{Bytes: artifact.Signed{Canonical: []byte("accepted")}.Encode()},
	}
	self.acceptCertificate(t, stored, nil)
	self.acceptCertificate(t, stored, nil)
	self.activate(t, errWrap(errorz.AccountStateInvalid))
	self.activate(t, errWrap(errorz.AccountStateInvalid))

	control := sample.certificateControl(certificate, sample.acceptancesFor(t, certificate, sample.roster))
	first := self.announce(t, control)
	second := self.announce(t, control)

	requireRefused(t, first, pairing.RefusalReasonCheckFailed)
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
// account active in the complete round, which answers the statement that the
// final is stored.
func TestACertificateIsAcceptedAndActivatesTheAccount(t *testing.T) {
	t.Parallel()

	self, sample, own := withCertificateFixture(t, 2)
	certificate := sample.certificateWith(t, own)

	stored := &account.CertificateRow{
		Acceptance: &account.SignedBytes{
			Bytes: artifact.Signed{Canonical: []byte("my acceptance"), IdentitySignature: []byte("sig")}.Encode(),
		},
	}
	draftAccepted := self.acceptCertificate(t, stored, nil)

	draft := self.announce(t, sample.certificateControl(certificate, nil))
	requireResponse(t, draft, pairing.ResponseCertificateAcceptance)

	checks := waittest.Within(t, draftAccepted, recordWait, "the draft's acceptance was never recorded")
	require.Equal(t, certificate.Hash(), checks.CertificateHash)

	completeAccepted := self.acceptCertificate(t, stored, nil)
	activated := self.activate(t, nil)
	statement := statedBy(self)

	complete := self.announce(t,
		sample.certificateControl(certificate, sample.acceptancesFor(t, certificate, sample.roster)))
	requireStored(t, complete, certificate, statement)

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

			requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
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
		reason  pairing.RefusalReason
		prepare func(t *testing.T, self *harness, acceptances []pairing.SignedArtifact) []pairing.SignedArtifact
	}{
		{name: "it fails verification", reason: pairing.RefusalReasonCheckFailed,
			prepare: func(_ *testing.T, _ *harness, acceptances []pairing.SignedArtifact) []pairing.SignedArtifact {
				altered := slices.Clone(acceptances)
				altered[0].Canonical = []byte("not an acceptance")

				return altered
			}},
		{name: "it conflicts with the stored certificate", reason: pairing.RefusalReasonCheckFailed,
			prepare: func(t *testing.T, self *harness, acceptances []pairing.SignedArtifact) []pairing.SignedArtifact {
				t.Helper()
				self.acceptCertificate(t, nil, errWrap(errorz.AccountCertificateConflict))

				return acceptances
			}},
		{name: "its account turned terminal", reason: pairing.RefusalReasonCheckFailed,
			prepare: func(t *testing.T, self *harness, acceptances []pairing.SignedArtifact) []pairing.SignedArtifact {
				t.Helper()
				self.acceptCertificate(t, &account.CertificateRow{
					Acceptance: &account.SignedBytes{Bytes: artifact.Signed{Canonical: []byte("accepted")}.Encode()},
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

			refusal := requireRefused(t, frame, tc.reason)
			requireSubject(t, refusal, certificateSubjectOf(t, certificate))
		})
	}
}

// A final certificate goes to the change's service, whatever its key epoch,
// when the signer holds no row of its account, and above key epoch 0 when it
// holds one; the key generation's path is not taken. It is handed on with
// the frame's acceptances attached, and answered by what the service came
// to: its refusal's verdict about the certificate, or the statement it
// stored, byte for byte. A final whose acceptances do not decode is refused
// check_failed and not handed on. No Accept or Activate expectation is
// armed, so either call fails the test by name.
func TestAFinalIsAnsweredByTheChangesService(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		held     bool
		keyEpoch uint64
	}{{held: false, keyEpoch: 0}, {held: false, keyEpoch: 1}, {held: true, keyEpoch: 1}} {
		sample := newFixture(t)
		certificate := sample.certificate(t)
		certificate.KeyEpoch = tc.keyEpoch
		acceptances := sample.acceptancesFor(t, certificate, sample.roster)

		holding := func(self *harness) *harness {
			self.accounts.value = nil
			if tc.held {
				self.accounts.value = sample.accountRow(account.StateActive)
			}

			return self
		}

		refused := holding(newHarness(t))
		refused.transfers.taken = transfer.Final{Refused: transfer.FinalReasonPredecessorNotYet}

		answer := requireNotYet(t, refused.announce(t, sample.certificateControl(certificate, acceptances)),
			pairing.NotYetReasonAccountStateBehind)
		requireSubject(t, answer, certificateSubjectOf(t, certificate))
		require.Len(t, refused.transfers.finals, 1, "%+v", tc)
		require.Equal(t, certificate.Hash(), refused.transfers.finals[0].Hash())
		require.Len(t, refused.transfers.finals[0].Acceptances, len(acceptances))
		require.Empty(t, refused.transfers.drafts, "%+v: a final was judged as a draft", tc)

		stored := &account.SignedArtifact{
			Canonical: bytes.Repeat([]byte{3}, pairing.StoredCanonicalBytes),
			Signature: bytes.Repeat([]byte{4}, pairing.StoredSignatureBytes),
		}

		taken := holding(newHarness(t))
		taken.transfers.taken = transfer.Final{Stored: stored}

		frame := taken.announce(t, sample.certificateControl(certificate, acceptances))
		require.NotNil(t, frame)
		require.Equal(t, pairing.SignerFrameAnswer, frame.Kind)
		requireSubject(t, frame.Answer, certificateSubjectOf(t, certificate))
		require.NotNil(t, frame.Answer.Stored, "%+v", tc)
		require.True(t, bytes.Equal(stored.Canonical, frame.Answer.Stored.Canonical), "%+v", tc)
		require.True(t, bytes.Equal(stored.Signature, frame.Answer.Stored.IdentitySignature), "%+v", tc)

		broken := holding(newHarness(t))
		undecodable := slices.Clone(acceptances)
		undecodable[0] = pairing.SignedArtifact{Canonical: []byte("no acceptance"), IdentitySignature: []byte{1}}

		requireRefused(t, broken.announce(t, sample.certificateControl(certificate, undecodable)),
			pairing.RefusalReasonCheckFailed)
		require.Empty(t, broken.transfers.finals, "%+v: a final whose acceptances did not decode was handed on", tc)
	}
}

// A draft above key epoch 0 goes to the change's service alone, whether or
// not the signer holds a row of the account, and is answered by what the
// service came to: its refusal's verdict about the certificate, or the
// acceptance it stored, byte for byte. No Accept expectation of the key
// generation's path is armed, so a call of it fails the test by name.
func TestADraftAboveKeyEpochZeroIsAnsweredByTheChangesService(t *testing.T) {
	t.Parallel()

	for _, held := range []bool{false, true} {
		sample := newFixture(t)
		certificate := sample.certificate(t)
		certificate.KeyEpoch = 1

		// held is the one thing the passes differ in: the node's row of the
		// account, there or not, in both halves.
		holding := func(self *harness) *harness {
			self.accounts.value = nil
			if held {
				self.accounts.value = sample.accountRow(account.StateActive)
			}

			return self
		}

		refused := holding(newHarness(t))
		refused.transfers.accepted = transfer.Accepted{Refused: transfer.DraftReasonNoShare}

		answer := requireRefused(t, refused.announce(t, sample.certificateControl(certificate, nil)),
			pairing.RefusalReasonNoShare)
		requireSubject(t, answer, certificateSubjectOf(t, certificate))
		require.Len(t, refused.transfers.drafts, 1, "held %v", held)
		require.Equal(t, certificate.Hash(), refused.transfers.drafts[0].Hash())

		stored := artifact.Signed{
			Canonical: []byte("the acceptance the service stored"), IdentitySignature: bytes.Repeat([]byte{7}, 64),
		}

		accepted := holding(newHarness(t))
		accepted.transfers.accepted = transfer.Accepted{Acceptance: stored.Encode()}

		response := requireResponse(t, accepted.announce(t, sample.certificateControl(certificate, nil)),
			pairing.ResponseCertificateAcceptance)
		require.True(t, bytes.Equal(stored.Canonical, response.Artifact.Canonical), "held %v", held)
		require.True(t, bytes.Equal(stored.IdentitySignature, response.Artifact.IdentitySignature))
		require.Len(t, accepted.transfers.drafts, 1, "held %v", held)
	}
}

// ---------------------------------------------------------------------------
// A certificate at key epoch zero this node lacks the state of.
// ---------------------------------------------------------------------------

// A draft at key epoch 0 of an account this signer holds no row of, under a
// vault it holds no version of, is refused not_participant, and nothing is
// stored. A final goes to the change's service
// (TestAFinalIsAnsweredByTheChangesService).
func TestACertificateOfAnUnknownVaultIsNotParticipant(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.accounts.value = nil
	self.acceptedVaults.byHash = map[string]*vault.Vault{}

	certificate := sample.certificate(t)

	frame := self.announce(t, sample.certificateControl(certificate, nil))

	refusal := requireRefused(t, frame, pairing.RefusalReasonNotParticipant)
	requireSubject(t, refusal, certificateSubjectOf(t, certificate))
	require.Empty(t, self.evidence.recorded, "evidence was recorded")
	// No Accept expectation is armed: an unexpected call fails the test by
	// name.
}

// A certificate of an account this signer holds no row of, under a vault
// version it holds as final, names a key generation this node holds no
// share of; under a version of the vault it holds but not as final, the
// version is behind.
func TestACertificateOfAnUnheldAccountSaysWhatTheNodeLacks(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.accounts.value = nil
	withAcceptedVault(self, sample)

	certificate := sample.certificate(t)
	refusal := requireRefused(t, self.announce(t, sample.certificateControl(certificate, nil)),
		pairing.RefusalReasonNoShare)
	requireSubject(t, refusal, certificateSubjectOf(t, certificate))

	self = newHarness(t)
	self.accounts.value = nil
	self.acceptedVaults.byHash = map[string]*vault.Vault{
		sample.vaultManifest.Hash(): sample.vaultRow(vault.StateInvited),
	}

	answer := requireNotYet(t, self.announce(t, sample.certificateControl(certificate, nil)),
		pairing.NotYetReasonVaultVersionBehind)
	requireSubject(t, answer, certificateSubjectOf(t, certificate))
}

// A final at key epoch 0 takes the key generation's path only while the
// node's row of the account is at key epoch 0. A holder that joined the
// account through a change, its row provisioning at key epoch 1, is answered
// the base delivered again with the statement the change's service stored,
// byte for byte; a holder active above key epoch 0 hands the final at key
// epoch 0 to the same service. No Accept, Activate or Attempt expectation is
// armed, so the key generation's path fails the test by name.
func TestAFinalAtKeyEpochZeroOfAHolderAboveItIsTakenByTheChangesService(t *testing.T) {
	t.Parallel()

	for _, held := range []struct {
		state    account.State
		keyEpoch int64
	}{{state: account.StateProvisioning, keyEpoch: 1}, {state: account.StateActive, keyEpoch: 2}} {
		self := newHarness(t)
		sample := newFixture(t)
		self.accounts.value = sample.accountRow(held.state)
		self.accounts.value.KeyEpoch = held.keyEpoch
		stored := statedBy(self)

		certificate := sample.certificate(t)
		frame := self.announce(t, sample.certificateControl(certificate,
			sample.acceptancesFor(t, certificate, sample.roster)))

		requireStored(t, frame, certificate, stored)
		require.Len(t, self.transfers.finals, 1, "%+v", held)
		require.Equal(t, certificate.Hash(), self.transfers.finals[0].Hash())
	}
}
