package announcementresponder_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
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
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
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
	require.Empty(t, self.transfers.baseCalls(), "a draft was handed over as a try's base")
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

// withLayoutTwoCertificateFixture is an account of a vault whose first
// version names seats, provisioning, whose key generation this signer
// answered with a key attestation: the attempt row is read back once per
// certificate announcement. It returns the stored attestation.
func withLayoutTwoCertificateFixture(t *testing.T, deliveries int) (*harness, *fixture, artifact.Signed) {
	t.Helper()

	self := newHarness(t)
	sample := newFixture(t)
	sample.namingSeats(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	withAcceptedVault(self, sample)

	row, own := sample.keyAttemptRow(t)
	self.ceremonies.EXPECT().Attempt(mock.Anything, row.AttemptID).Return(row, true, nil).Times(deliveries)

	return self, sample, own
}

// A certificate of the second layout that carries this signer's own
// attestation and a lineage that is its chain of the vault is accepted in
// the draft round and makes the account active in the complete round.
func TestALayoutTwoCertificateIsAcceptedAndActivatesTheAccount(t *testing.T) {
	t.Parallel()

	self, sample, own := withLayoutTwoCertificateFixture(t, 2)
	certificate := sample.certificateV2(t, own)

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
func TestALayoutTwoCertificateThatIsNotThisSignersOwnIsRefused(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, self *harness, sample *fixture, own artifact.Signed) *artifacts.AccountCertificate{
		"its own seat carries another own public share": func(
			t *testing.T, _ *harness, sample *fixture, own artifact.Signed,
		) *artifacts.AccountCertificate {
			t.Helper()

			certificate := sample.certificateV2(t, own)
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
			other.namingSeats(t)

			zero, onChain := vault.VersionZero(other.vaultRow(vault.StateAccepted))
			require.True(t, onChain)

			self.acceptedVaults.chain = []vault.Version{zero}

			return sample.certificateV2(t, own)
		},
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self, sample, own := withLayoutTwoCertificateFixture(t, 1)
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

// An account whose key generation this signer answered with a key
// attestation is certified in the second layout only: a first-layout
// certificate of it, even one every core check accepts, is refused.
func TestALayoutOneCertificateOfAKeyAttestedAccountIsRefused(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	withAcceptedVault(self, sample)

	row, _ := sample.keyAttemptRow(t)
	self.ceremonies.EXPECT().Attempt(mock.Anything, row.AttemptID).Return(row, true, nil).Once()

	certificate := sample.certificate(t)
	require.True(t, certificate.VerifyDraft(testChains).OK())

	frame := self.announce(t, sample.certificateControl(certificate, nil))

	requireRefusal(t, frame, pairing.ErrorStaleAttempt)
}

// A first-layout certificate at key epoch 1 of an account row at key epoch
// 1 is refused in either round with the stale-attempt answer, and no
// acceptance is signed. The certificate keeps the attestations and
// acceptances of the fixture, made at key epoch 0, so the core checks refuse
// it as well: this pins the worker's answer, not which check refuses. That
// the node refuses a certificate above key epoch zero on its own, one every
// core check accepts, is pinned in domain/artifact.
func TestALayoutOneCertificateAboveKeyEpochZeroIsRefusedBeforeAnythingIsSigned(t *testing.T) {
	t.Parallel()

	for name, complete := range map[string]bool{"the draft": false, "the complete certificate": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self, sample := withAcceptedCertificateFixture(t, 1)
			self.accounts.value.KeyEpoch = 1

			certificate := sample.certificate(t)
			certificate.KeyEpoch = 1

			var acceptances []pairing.SignedArtifact
			if complete {
				acceptances = sample.acceptancesFor(t, certificate, sample.roster)
			}

			frame := self.announce(t, sample.certificateControl(certificate, acceptances))

			requireRefusal(t, frame, pairing.ErrorStaleAttempt)
			// No Accept expectation is armed: an unexpected call fails the
			// test by name, which is how the mock spells "an acceptance was
			// signed".
		})
	}
}

// fakeHistories answers every certificate with answer and records the
// account and frame of each call.
type fakeHistories struct {
	mu sync.Mutex

	answer   transfer.Recorded
	accounts []ids.AccountID
	frames   []pairing.CertificateFrame
}

func (f *fakeHistories) Record(
	_ context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) (transfer.Recorded, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.accounts = append(f.accounts, accountID)
	f.frames = append(f.frames, frame)

	return f.answer, nil
}

func (f *fakeHistories) calls() ([]ids.AccountID, []pairing.CertificateFrame) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.accounts), slices.Clone(f.frames)
}

// While the build announces share restore, the complete certificate of an
// account this signer never admitted is kept as the account's history, with
// the frame's certificate and acceptances, and answered with no frame. A
// certificate the history cannot judge yet gets no frame either, and one it
// refuses is refused in the words an unknown account always was.
func TestACertificateForAnAccountWithoutStateIsStoredAndUnanswered(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		answer  transfer.Recorded
		refused bool
	}{
		{answer: transfer.RecordedStored},
		{answer: transfer.RecordedRepeated},
		{answer: transfer.RecordedNotYet},
		{answer: transfer.RecordedRefused, refused: true},
	} {
		t.Run(string(tc.answer), func(t *testing.T) {
			t.Parallel()

			self := newRestoreHarness(t)
			sample := newFixture(t)
			self.accounts.value = nil
			self.histories.answer = tc.answer

			certificate := sample.certificate(t)
			acceptances := sample.acceptancesFor(t, certificate, sample.roster)
			frame := self.announce(t, sample.certificateControl(certificate, acceptances))

			accounts, frames := self.histories.calls()
			require.Equal(t, []ids.AccountID{ids.AccountID(certificate.AccountID)}, accounts)
			require.Len(t, frames, 1)
			require.Equal(t, certificate.Canonical(), frames[0].Canonical)
			require.Equal(t, acceptances, frames[0].Acceptances)

			if !tc.refused {
				require.Nil(t, frame, "a certificate kept as history is not answered")

				return
			}

			refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
			require.Equal(t, "this signer never admitted the account this certificate names", refusal.Message)
		})
	}

	t.Run("a draft", func(t *testing.T) {
		t.Parallel()

		self := newRestoreHarness(t)
		sample := newFixture(t)
		self.accounts.value = nil
		self.histories.answer = transfer.RecordedStored

		frame := self.announce(t, sample.certificateControl(sample.certificate(t), nil))

		requireRefusal(t, frame, pairing.ErrorStaleAttempt)

		accounts, _ := self.histories.calls()
		require.Empty(t, accounts, "a draft is not history")
	})
}

// A build that does not announce share restore refuses the certificate of
// an account it never admitted, complete or not, and keeps nothing.
func TestWithoutTheRestoreCapabilityACertificateForAnUnknownAccountIsRefusedAsBefore(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.accounts.value = nil
	self.histories.answer = transfer.RecordedStored

	certificate := sample.certificate(t)
	acceptances := sample.acceptancesFor(t, certificate, sample.roster)
	frame := self.announce(t, sample.certificateControl(certificate, acceptances))

	refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	require.Equal(t, "this signer never admitted the account this certificate names", refusal.Message)

	accounts, _ := self.histories.calls()
	require.Empty(t, accounts, "nothing is kept as history")
}

// baseDeliveries announces the complete certificate of sample's account at
// key epoch 0 deliveries times to a worker whose record of a try's base
// answers recordErr, and is each answer and the worker's transfers.
func baseDeliveries(
	t *testing.T, sample *fixture, deliveries int, recordErr error,
) ([]*pairing.SignerFrame, *fakeTransfers, pairing.Control) {
	t.Helper()

	self := newHarness(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.transfers.baseErr = recordErr
	withAcceptedVault(self, sample)
	withDKGAttempt(t, self, sample, deliveries)

	stored := &account.Certificate{
		AcceptanceBytes: artifact.Signed{
			Canonical: []byte("my acceptance"), IdentitySignature: []byte("my signature"),
		}.Encode(),
	}
	self.ceremonies.EXPECT().Accept(mock.Anything, mock.Anything).Return(stored, nil).Times(deliveries)
	self.ceremonies.EXPECT().Activate(mock.Anything, mock.Anything).Return(nil).Times(deliveries)

	certificate := sample.certificate(t)
	control := sample.certificateControl(certificate, sample.acceptancesFor(t, certificate, sample.roster))

	frames := make([]*pairing.SignerFrame, 0, deliveries)
	for range deliveries {
		frames = append(frames, self.announce(t, control))
	}

	return frames, self.transfers, control
}

// The complete certificate of a held account at key epoch 0 is handed to
// the record of a try's base after it is answered, as the frame carried it,
// once per delivery.
func TestAHeldAccountsCompleteCertificateIsHandedOverAsATrysBase(t *testing.T) {
	t.Parallel()

	sample := newFixture(t)
	frames, transfers, control := baseDeliveries(t, sample, 1, nil)

	response := requireResponse(t, frames[0], pairing.ResponseCertificateAcceptance)
	require.Equal(t, []byte("my acceptance"), response.Artifact.Canonical)
	require.Equal(t, []recordedBase{{
		accountID: ids.AccountID(sample.accountID),
		frame:     pairing.CertificateFrame{Canonical: control.Canonical, Acceptances: control.Acceptances},
	}}, transfers.baseCalls())
}

// A complete certificate the door refuses -- one that fails verification,
// conflicts with the stored certificate of its epoch, or names an account
// that turned terminal -- is answered with its refusal as before and handed
// to the record of a try's base never: only an accepted certificate is.
func TestARefusedCompleteCertificateIsNotHandedOverAsATrysBase(t *testing.T) {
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
			require.Empty(t, self.transfers.baseCalls(), "a refused certificate was handed over as a try's base")
		})
	}
}

// A failure to record a try's base changes nothing the hub sees: every
// delivery is answered with the stored acceptance exactly as when the
// record succeeds, and two thousand failures write at most the budget of
// transfer faults and one more line, naming nothing the frame carried.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAFailureToRecordTheBaseKeepsTheAnswer(t *testing.T) {
	logs := captureLog(t)

	const deliveries = 2000

	sample := newFixture(t)
	recorded, _, _ := baseDeliveries(t, sample, 1, nil)
	failed, transfers, _ := baseDeliveries(t, sample, deliveries, errors.New("the database is away"))

	require.Len(t, transfers.baseCalls(), deliveries)

	for _, frame := range failed {
		require.Equal(t, recorded[0], frame, "a failed record changed the answer")
	}

	var lines []string

	for line := range strings.SplitSeq(strings.TrimSpace(logs.buf.String()), "\n") {
		if strings.Contains(line, "transfer base") {
			lines = append(lines, line)
		}
	}

	require.NotEmpty(t, lines)
	require.LessOrEqual(t, len(lines), workersannouncementresponder.TransferFaultLogBudget+1)

	for _, line := range lines {
		require.Contains(t, line, "the database is away")
		require.NotContains(t, line, sample.accountID.String(), "a line names the frame's account")
	}
}

// successorControl is the draft of a certificate that moves sample's account
// to key epoch 1, as the hub announces it: no acceptances.
func successorControl(t *testing.T, sample *fixture) (*artifacts.AccountCertificate, pairing.Control) {
	t.Helper()

	certificate := sample.certificate(t)
	certificate.KeyEpoch = 1

	return certificate, sample.certificateControl(certificate, nil)
}

// While the build announces share restore, the draft of a certificate above
// key epoch 0 reaches the acceptance of a successor, whether or not the
// signer holds an account row, as the frame carried it, and the acceptance
// it answers is the response. It reaches neither the local half of a
// certificate check nor the ceremonies' acceptance: no Attempt or Accept
// expectation is armed, so either call fails the test by name.
func TestADraftAboveKeyEpochZeroReachesTheAcceptanceOfASuccessor(t *testing.T) {
	t.Parallel()

	for name, held := range map[string]bool{"a held account": true, "an account without a row": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self := newRestoreHarness(t)
			sample := newFixture(t)
			self.accounts.value = nil

			if held {
				self.accounts.value = sample.accountRow(account.StateActive)
			}

			signed := artifact.Signed{Canonical: []byte("my acceptance"), IdentitySignature: []byte("my signature")}
			self.transfers.draftOutcome = transfer.Outcome{Acceptance: signed.Encode()}

			_, control := successorControl(t, sample)
			frame := self.announce(t, control)

			response := requireResponse(t, frame, pairing.ResponseCertificateAcceptance)
			require.Equal(t, signed.Canonical, response.Artifact.Canonical)
			require.Equal(t, signed.IdentitySignature, response.Artifact.IdentitySignature)
			require.Equal(t, []recordedBase{{
				accountID: ids.AccountID(sample.accountID),
				frame:     pairing.CertificateFrame{Canonical: control.Canonical, Acceptances: nil},
			}}, self.transfers.draftCalls())

			histories, _ := self.histories.calls()
			require.Empty(t, histories, "a draft was kept as history")
		})
	}
}

// A draft at key epoch 0 keeps the ceremonies' path while the build
// announces share restore: it is accepted there and never reaches the
// acceptance of a successor.
func TestADraftAtKeyEpochZeroIsAcceptedByTheCeremonies(t *testing.T) {
	t.Parallel()

	self := newRestoreHarness(t)
	sample := newFixture(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	withAcceptedVault(self, sample)
	withDKGAttempt(t, self, sample, 1)

	accepted := self.acceptCertificate(t, &account.Certificate{
		AcceptanceBytes: artifact.Signed{
			Canonical: []byte("my acceptance"), IdentitySignature: []byte("my signature"),
		}.Encode(),
	}, nil)

	frame := self.announce(t, sample.certificateControl(sample.certificate(t), nil))

	requireResponse(t, frame, pairing.ResponseCertificateAcceptance)
	waittest.Within(t, accepted, recordWait, "the draft never reached the ceremonies")
	require.Empty(t, self.transfers.draftCalls(), "a draft at key epoch 0 reached the acceptance of a successor")
}

// A draft the acceptance of a successor cannot judge yet is answered with
// no frame, and one it refuses with the error frame of the reason, naming
// the account, the manifest, the key epoch and the attempt the draft names:
// a successor's is the transfer's attempt.
func TestTheAnswerToADraftAboveKeyEpochZeroIsTheAcceptancesOutcome(t *testing.T) {
	t.Parallel()

	t.Run("silent", func(t *testing.T) {
		t.Parallel()

		self := newRestoreHarness(t)
		sample := newFixture(t)
		self.transfers.draftOutcome = transfer.Outcome{Silent: transfer.ReasonPredecessorNotYet}

		_, control := successorControl(t, sample)
		require.Nil(t, self.announce(t, control), "a draft the signer cannot judge yet was answered")
		require.Len(t, self.transfers.draftCalls(), 1)
	})

	for _, tc := range []struct {
		reason transfer.Reason
		code   pairing.ErrorCode
	}{
		{reason: transfer.ReasonCertificateConflict, code: pairing.ErrorStaleAttempt},
		{reason: transfer.ReasonExpired, code: pairing.ErrorAttemptExpired},
	} {
		t.Run(string(tc.reason), func(t *testing.T) {
			t.Parallel()

			self := newRestoreHarness(t)
			sample := newFixture(t)
			self.transfers.draftOutcome = transfer.Outcome{
				Refusal: &transfer.Refusal{Expired: tc.code == pairing.ErrorAttemptExpired, Reason: tc.reason},
			}

			certificate, control := successorControl(t, sample)
			refusal := requireRefusal(t, self.announce(t, control), tc.code)

			epoch := certificate.KeyEpoch
			requireCorrelation(t, refusal, wireCorrelation{
				accountID: sample.accountID, manifestHash: certificate.AccountManifestHash, keyEpoch: &epoch,
				attemptID: ids.AttemptID(certificate.DKGAttemptID), resourceID: uuid.Nil,
			})
		})
	}
}

// fakeSwitches answers every final certificate with answer and err and
// records the account and frame of each call.
type fakeSwitches struct {
	mu sync.Mutex

	answer transfer.Switched
	err    error
	takes  []recordedBase
}

func (f *fakeSwitches) Take(
	_ context.Context, accountID ids.AccountID, frame pairing.CertificateFrame,
) (transfer.Switched, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.takes = append(f.takes, recordedBase{accountID: accountID, frame: frame})

	return f.answer, f.err
}

func (f *fakeSwitches) calls() []recordedBase {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.takes)
}

// finalAt is sample's complete certificate at keyEpoch, with every member's
// acceptance, as the control lane announces it.
func finalAt(t *testing.T, sample *fixture, keyEpoch uint64) (*artifacts.AccountCertificate, pairing.Control) {
	t.Helper()

	certificate := sample.certificate(t)
	certificate.KeyEpoch = keyEpoch

	return certificate, sample.certificateControl(certificate, sample.acceptancesFor(t, certificate, sample.roster))
}

// requireTakenOnly checks that the switch was handed control's certificate
// of sample's account once, as the frame carried it, and that nothing else
// saw it: neither the acceptance of a successor's draft, nor the history,
// nor the record of a try's base. No ceremony expectation is armed, so the
// path of a key generation's certificate is not taken either.
func requireTakenOnly(t *testing.T, self *harness, sample *fixture, control pairing.Control) {
	t.Helper()

	require.Equal(t, []recordedBase{{
		accountID: ids.AccountID(sample.accountID),
		frame:     pairing.CertificateFrame{Canonical: control.Canonical, Acceptances: control.Acceptances},
	}}, self.switches.calls())
	require.Empty(t, self.transfers.draftCalls(), "a complete certificate reached the acceptance of a successor")
	require.Empty(t, self.transfers.baseCalls(), "a final the switch judged was recorded as a try's base")

	accounts, _ := self.histories.calls()
	require.Empty(t, accounts, "a final the switch judged reached the history")
}

// While the build announces share restore, every complete certificate above
// key epoch 0 goes to the switch, whether or not the signer holds a row of
// the account, and so does a complete certificate at key epoch 0 of an
// account whose row is above key epoch 0.
func TestAFinalCertificateOfAMovedAccountIsTakenByTheSwitch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		held     func(sample *fixture) *account.Account
		keyEpoch uint64
	}{
		{name: "above key epoch 0 without an account row", held: func(*fixture) *account.Account { return nil }, keyEpoch: 1},
		{name: "above key epoch 0 of a held account", keyEpoch: 2, held: func(sample *fixture) *account.Account {
			return sample.accountRow(account.StateActive)
		}},
		{name: "at key epoch 0 of an account above it", keyEpoch: 0, held: func(sample *fixture) *account.Account {
			held := sample.accountRow(account.StateActive)
			held.KeyEpoch = 1

			return held
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			self := newRestoreHarness(t)
			sample := newFixture(t)
			self.accounts.value = tc.held(sample)
			self.switches.answer = transfer.Switched{Outcome: transfer.SwitchOutcomeNotYet}

			_, control := finalAt(t, sample, tc.keyEpoch)
			require.Nil(t, self.announce(t, control))
			requireTakenOnly(t, self, sample, control)
		})
	}
}

// A complete certificate at key epoch 0 of an account at key epoch 0 keeps
// the path of a key generation's certificate while the build announces
// share restore: it is accepted, activated and then recorded as a try's
// base, and the switch never sees it. A build that does not announce share
// restore takes no certificate to the switch at all.
func TestACertificateOfAnAccountThatNeverMovedKeepsItsPath(t *testing.T) {
	t.Parallel()

	t.Run("at key epoch 0", func(t *testing.T) {
		t.Parallel()

		sample := newFixture(t)
		self := newRestoreHarness(t)
		self.accounts.value = sample.accountRow(account.StateProvisioning)
		withAcceptedVault(self, sample)
		withDKGAttempt(t, self, sample, 1)

		stored := &account.Certificate{
			AcceptanceBytes: artifact.Signed{
				Canonical: []byte("my acceptance"), IdentitySignature: []byte("my signature"),
			}.Encode(),
		}
		self.ceremonies.EXPECT().Accept(mock.Anything, mock.Anything).Return(stored, nil).Once()
		self.ceremonies.EXPECT().Activate(mock.Anything, mock.Anything).Return(nil).Once()

		_, control := finalAt(t, sample, 0)
		response := requireResponse(t, self.announce(t, control), pairing.ResponseCertificateAcceptance)
		require.Equal(t, []byte("my acceptance"), response.Artifact.Canonical)
		require.Len(t, self.transfers.baseCalls(), 1, "the certificate was not recorded as a try's base")
		require.Empty(t, self.switches.calls(), "a certificate of an account that never moved reached the switch")
	})

	t.Run("without share restore", func(t *testing.T) {
		t.Parallel()

		sample := newFixture(t)
		self := newHarness(t)
		self.accounts.value = nil

		_, control := finalAt(t, sample, 1)
		requireRefusal(t, self.announce(t, control), pairing.ErrorStaleAttempt)
		require.Empty(t, self.switches.calls(), "a build without share restore handed a certificate to the switch")
	})
}

// The answer to a final certificate is the switch's outcome: the signer's
// acceptance for switched and stored, with nothing recorded as a try's base
// after it; no frame for history and not_yet; and for refused the error
// frame of the reason in the signer's words, naming the account, manifest,
// key epoch and attempt the certificate names.
func TestTheAnswerToAFinalCertificateIsTheSwitchsOutcome(t *testing.T) {
	t.Parallel()

	acceptance := artifact.Signed{Canonical: []byte("my acceptance"), IdentitySignature: []byte("my signature")}

	for _, outcome := range []transfer.SwitchOutcome{transfer.SwitchOutcomeSwitched, transfer.SwitchOutcomeStored} {
		t.Run(string(outcome), func(t *testing.T) {
			t.Parallel()

			self := newRestoreHarness(t)
			sample := newFixture(t)
			self.switches.answer = transfer.Switched{Outcome: outcome, Acceptance: acceptance.Encode()}

			_, control := finalAt(t, sample, 1)
			response := requireResponse(t, self.announce(t, control), pairing.ResponseCertificateAcceptance)
			require.Equal(t, acceptance.Canonical, response.Artifact.Canonical)
			require.Equal(t, acceptance.IdentitySignature, response.Artifact.IdentitySignature)
			requireTakenOnly(t, self, sample, control)
		})
	}

	for _, outcome := range []transfer.SwitchOutcome{transfer.SwitchOutcomeHistory, transfer.SwitchOutcomeNotYet} {
		t.Run(string(outcome), func(t *testing.T) {
			t.Parallel()

			self := newRestoreHarness(t)
			sample := newFixture(t)
			self.switches.answer = transfer.Switched{Outcome: outcome}

			_, control := finalAt(t, sample, 1)
			require.Nil(t, self.announce(t, control), "a final the switch did not take was answered")
			requireTakenOnly(t, self, sample, control)
		})
	}

	for _, reason := range []transfer.Reason{
		transfer.ReasonCertificateConflict, transfer.ReasonCertificateInvalid, transfer.ReasonShareMismatch,
	} {
		t.Run(string(reason), func(t *testing.T) {
			t.Parallel()

			self := newRestoreHarness(t)
			sample := newFixture(t)
			self.switches.answer = transfer.Switched{
				Outcome: transfer.SwitchOutcomeRefused, Refusal: &transfer.Refusal{Reason: reason},
			}

			certificate, control := finalAt(t, sample, 1)
			refusal := requireRefusal(t, self.announce(t, control), pairing.ErrorStaleAttempt)
			require.Equal(t, workersannouncementresponder.TransferRefusalWords(reason), refusal.Message)

			epoch := certificate.KeyEpoch
			requireCorrelation(t, refusal, wireCorrelation{
				accountID: sample.accountID, manifestHash: certificate.AccountManifestHash, keyEpoch: &epoch,
				attemptID: ids.AttemptID(certificate.DKGAttemptID), resourceID: uuid.Nil,
			})
			requireTakenOnly(t, self, sample, control)
		})
	}
}

// The switch's own failure, and an outcome the worker does not know or a
// refusal without its reason, are the signer's failure: the control stays
// due, nothing is answered and the signer process goes on.
func TestAFailedSwitchAnswersNothing(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		answer transfer.Switched
		err    error
	}{
		{name: "an error", err: errors.New("the database is away")},
		{name: "an unknown outcome", answer: transfer.Switched{Outcome: transfer.SwitchOutcome("moved")}},
		{name: "a refusal without its reason", answer: transfer.Switched{Outcome: transfer.SwitchOutcomeRefused}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			self := newRestoreHarness(t)
			sample := newFixture(t)
			self.switches.answer, self.switches.err = tc.answer, tc.err

			_, control := finalAt(t, sample, 1)
			frame, err := self.worker.Announce(t.Context(), control, nil)
			require.Error(t, err)
			require.Nil(t, frame)
		})
	}
}
