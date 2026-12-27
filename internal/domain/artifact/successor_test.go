package artifact_test

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// successorFixture is the second-layout world one transfer later: the
// account's final certificate at key epoch 0 under the vault's first
// version (predecessor), and the version after it that gives the seat of
// parties[2] to a newcomer, with the account's manifest at key epoch 1
// under it and the try's attempt (next). Every holder of the later version
// attests the key for the try, the kept holders as carried and the
// newcomer as restored, each naming the own public share the predecessor
// records for its seat; every minimal quorum of the later version passes
// its activation test under the account's key. Every signature is made at
// run time. parties[0] is this signer, a holder that keeps its seat.
type successorFixture struct {
	*layoutTwo

	next         *certFixture
	predecessor  *artifacts.AccountCertificate
	lineage      []artifacts.LineageEntry
	attestations []*artifacts.KeyAttestation
	tests        []*artifacts.ActivationTest
}

func newSuccessorFixture(t *testing.T) *successorFixture {
	t.Helper()

	base := newLayoutTwo(t)
	predecessor := base.complete(t)
	leaving := base.parties[2]
	newcomer := newCertParty(t)

	target := base.vault
	target.Sequence = 1
	target.PreviousVaultHash = base.vault.Hash()
	target.Change = artifacts.ChangeReplacement
	target.Participants = slices.Clone(base.vault.Participants)

	for index, participant := range target.Participants {
		if participant.SignerID == leaving.signerID {
			target.Participants[index] = artifacts.Participant{
				SignerID: newcomer.signerID, Seat: participant.Seat,
				IdentityKeyFingerprint:   newcomer.public.Fingerprint(),
				EncryptionKeyFingerprint: newcomer.encFingerprint,
			}
		}
	}

	slices.SortFunc(target.Participants, func(left, right artifacts.Participant) int {
		return bytes.Compare(left.SignerID[:], right.SignerID[:])
	})

	target.AccessRule = accessrule.Rule{
		Required:  []accessrule.SignerID{base.parties[0].signerID},
		Optional:  []accessrule.SignerID{base.parties[1].signerID, newcomer.signerID},
		Threshold: 1,
	}.Canonicalize()
	require.NoError(t, target.Validate())
	require.NoError(t, artifacts.CheckSuccessor(base.vault, target))

	holders := []certParty{base.parties[0], base.parties[1], newcomer}
	slices.SortFunc(holders, func(left, right certParty) int {
		return bytes.Compare(left.signerID[:], right.signerID[:])
	})

	lineage := append(slices.Clone(base.lineage), accepted(t, base.certFixture, target, holders))
	require.NoError(t, artifacts.VerifyLineage(lineage))

	next := *base.certFixture
	next.parties = holders
	next.vault = target
	next.account.VaultHash = target.Hash()
	next.account.KeyEpoch = 1
	next.dkgAttemptID = uuid.New()
	require.NoError(t, next.account.Validate())

	fixture := &successorFixture{
		layoutTwo: base, next: &next, predecessor: predecessor, lineage: lineage,
		attestations: nil, tests: nil,
	}
	fixture.attestations = fixture.attestUnder(t, predecessor.Hash())

	quorums, err := target.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	for index, quorum := range quorums {
		fixture.tests = append(fixture.tests, next.activationTest(t, index, quorum))
	}

	return fixture
}

// attestUnder is every holder's key attestation of the try for the key of
// the certificate with hash base, in signer order: carried by a holder the
// predecessor seats on the same seat, restored by the newcomer, each with
// the own public share the predecessor records for the seat.
func (f *successorFixture) attestUnder(t *testing.T, base string) []*artifacts.KeyAttestation {
	t.Helper()

	attestations := make([]*artifacts.KeyAttestation, 0, len(f.next.parties))

	for _, party := range f.next.parties {
		seat, seated := f.next.vault.SeatOf(party.signerID)
		require.True(t, seated)

		origin := artifacts.KeyOriginRestored
		if held, kept := f.predecessor.VaultManifest.HolderOf(seat); kept && held.SignerID == party.signerID {
			origin = artifacts.KeyOriginCarried
		}

		attestations = append(attestations, f.signAttestation(t, party, artifacts.KeyAttestation{
			AccountID: f.next.account.AccountID, AccountManifestHash: f.next.account.Hash(),
			KeyEpoch: f.next.account.KeyEpoch, AttemptID: f.next.dkgAttemptID, PublicKey: f.next.publicKey,
			Address: f.next.address, SignerID: party.signerID, Seat: seat,
			OwnPublicShare: f.recordedShare(t, seat), Origin: origin, BaseCertificateHash: base,
			CreatedAtUnixMs: f.next.now.UnixMilli(),
		}))
	}

	return attestations
}

func (*successorFixture) signAttestation(
	t *testing.T, party certParty, value artifacts.KeyAttestation,
) *artifacts.KeyAttestation {
	t.Helper()

	attestation, err := artifacts.NewKeyAttestation(party.private, value)
	require.NoError(t, err)

	return attestation
}

// recordedShare is the own public share the predecessor records for seat.
func (f *successorFixture) recordedShare(t *testing.T, seat string) []byte {
	t.Helper()

	for _, attestation := range f.predecessor.KeyAttestations {
		if attestation.Seat == seat {
			return attestation.OwnPublicShare
		}
	}

	require.FailNow(t, "assertion failed", "the predecessor records no share of a seat")

	return nil
}

// draftOf is the successor's draft of the try, continuing the certificate
// with hash previous with attestations: no acceptances. Each call carries
// copies of the attestations and tests.
func (f *successorFixture) draftOf(
	previous string, attestations []*artifacts.KeyAttestation,
) *artifacts.AccountCertificate {
	certificate := &artifacts.AccountCertificate{
		Version: artifacts.AccountCertificateVersion2, AccountID: f.next.account.AccountID,
		VaultManifest: f.next.vault, VaultHash: f.next.vault.Hash(), AccountManifest: f.next.account,
		AccountManifestHash: f.next.account.Hash(), KeyEpoch: f.next.account.KeyEpoch,
		DKGAttemptID: f.next.dkgAttemptID, PublicKey: f.next.publicKey, Address: f.next.address,
		DKGAttestations: nil, ActivationTests: nil, Acceptances: nil, CreatedAtUnixMs: f.next.now.UnixMilli(),
		KeyAttestations: nil, PreviousCertificateHash: previous, Lineage: slices.Clone(f.lineage),
	}

	for _, attestation := range attestations {
		copied := *attestation
		certificate.KeyAttestations = append(certificate.KeyAttestations, &copied)
	}

	for _, test := range f.tests {
		copied := *test
		certificate.ActivationTests = append(certificate.ActivationTests, &copied)
	}

	return certificate
}

// draft is the honest draft: it continues the predecessor.
func (f *successorFixture) draft() *artifacts.AccountCertificate {
	return f.draftOf(f.predecessor.Hash(), f.attestations)
}

// final is the honest draft with every holder's acceptance: a final
// certificate at the draft's own key epoch.
func (f *successorFixture) final(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	certificate := f.draft()
	certificate.Acceptances = f.next.acceptancesFor(t, certificate, f.next.parties)
	require.True(t, certificate.Verify(f.chains).OK(), "the accepted draft is not a final certificate")

	return certificate
}

// own is this signer's key attestation of the try.
func (f *successorFixture) own() *artifacts.KeyAttestation {
	index := slices.IndexFunc(f.attestations, func(attestation *artifacts.KeyAttestation) bool {
		return attestation.SignerID == f.parties[0].signerID
	})

	return f.attestations[index]
}

// successorLocal is this signer's view of the try: its seat and key
// attestation, its chain up to the target, and for every other seat the own
// public share of a copy and of the pin it stores, the share the
// predecessor records.
func (f *successorFixture) successorLocal() artifact.SuccessorLocal {
	own := f.own()
	shares := map[string][][]byte{}

	for _, attestation := range f.attestations {
		if attestation.Seat != own.Seat {
			shares[attestation.Seat] = [][]byte{attestation.OwnPublicShare, attestation.OwnPublicShare}
		}
	}

	chain := make([]string, 0, len(f.lineage))
	for _, entry := range f.lineage {
		chain = append(chain, entry.Manifest.Hash())
	}

	return artifact.SuccessorLocal{
		AccountID: ids.AccountID(f.next.account.AccountID), AccountManifestHash: f.next.account.Hash(),
		KeyEpoch: f.next.account.KeyEpoch, TargetHash: f.next.vault.Hash(), Seat: own.Seat,
		KeyAttestation: artifact.Signed{Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature},
		Chain:          chain, Shares: shares,
	}
}

// otherSeat is a seat of the target other than this signer's.
func (f *successorFixture) otherSeat() string {
	own := f.own()

	for _, attestation := range f.attestations {
		if attestation.Seat != own.Seat {
			return attestation.Seat
		}
	}

	return ""
}

// The honest draft passes against what this signer stores, and against a
// node that stores no copy and no pin of the account.
func TestAnHonestDraftPasses(t *testing.T) {
	t.Parallel()

	fixture := newSuccessorFixture(t)
	local := fixture.successorLocal()

	require.NoError(t, artifact.VerifySuccessorDraft(fixture.predecessor, fixture.draft(), local, fixture.chains))

	local.Shares = map[string][][]byte{}
	require.NoError(t, artifact.VerifySuccessorDraft(fixture.predecessor, fixture.draft(), local, fixture.chains))
}

// Every local check refuses a draft that differs from the node's own rows
// in what it checks, naming the check.
func TestADraftIsRefusedForEachLocalMismatch(t *testing.T) {
	t.Parallel()

	type judged struct {
		predecessor *artifacts.AccountCertificate
		draft       *artifacts.AccountCertificate
		local       artifact.SuccessorLocal
	}

	for _, tc := range []struct {
		name   string
		change func(t *testing.T, fixture *successorFixture, j *judged)
		is     error
		names  string
	}{
		{
			name: "another account",
			change: func(_ *testing.T, _ *successorFixture, j *judged) {
				j.local.AccountID = ids.AccountID(uuid.New())
			},
			is: artifact.ErrManifestMismatch, names: "the try is of",
		},
		{
			name: "another manifest hash",
			change: func(_ *testing.T, _ *successorFixture, j *judged) {
				j.local.AccountManifestHash = artifact.Hash([]byte("another manifest"))
			},
			is: artifact.ErrManifestMismatch, names: "a manifest other than the try's",
		},
		{
			name:   "another key epoch",
			change: func(_ *testing.T, _ *successorFixture, j *judged) { j.local.KeyEpoch++ },
			is:     artifact.ErrManifestMismatch, names: "the try runs at",
		},
		{
			name: "another target",
			change: func(_ *testing.T, fixture *successorFixture, j *judged) {
				j.local.TargetHash = fixture.vault.Hash()
			},
			is: artifact.ErrManifestMismatch, names: "other than the try's target",
		},
		{
			name: "a predecessor other than the try's base",
			change: func(t *testing.T, fixture *successorFixture, j *judged) {
				t.Helper()

				j.predecessor = fixture.final(t)
			},
			is: artifact.ErrCertificateInvalid, names: `"successor names its predecessor"`,
		},
		{
			name: "a lineage that is not a start of the chain",
			change: func(_ *testing.T, _ *successorFixture, j *judged) {
				j.local.Chain = []string{j.local.Chain[0], artifact.Hash([]byte("another version"))}
			},
			is: artifact.ErrManifestMismatch, names: "lineage",
		},
		{
			name: "the node's own key attestation signed at another instant",
			change: func(t *testing.T, fixture *successorFixture, j *judged) {
				t.Helper()

				value := *fixture.own()
				value.CreatedAtUnixMs++
				again := fixture.signAttestation(t, fixture.parties[0], value)
				j.local.KeyAttestation = artifact.Signed{
					Canonical: again.Canonical(), IdentitySignature: again.IdentitySignature,
				}
			},
			is: artifact.ErrManifestMismatch, names: "this signer did not sign",
		},
		{
			name: "another seat's share differing from one share the node stores for the seat",
			change: func(t *testing.T, fixture *successorFixture, j *judged) {
				t.Helper()

				seat := fixture.otherSeat()
				j.local.Shares[seat] = [][]byte{j.local.Shares[seat][0], ownPublicShare(t)}
			},
			is: artifact.ErrManifestMismatch, names: "differs from one this signer stores",
		},
		{
			name:   "no stored shares given",
			change: func(_ *testing.T, _ *successorFixture, j *judged) { j.local.Shares = nil },
			is:     artifact.ErrLocalIncomplete, names: "no stored own public shares",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newSuccessorFixture(t)
			made := judged{predecessor: fixture.predecessor, draft: fixture.draft(), local: fixture.successorLocal()}
			tc.change(t, fixture, &made)

			err := artifact.VerifySuccessorDraft(made.predecessor, made.draft, made.local, fixture.chains)
			require.ErrorIs(t, err, tc.is)
			require.ErrorContains(t, err, tc.names)
		})
	}
}

// A failed check of vks-core is reported by its name, and the refusal
// quotes nothing of either certificate: a draft at the key epoch of the
// final certificate it continues fails "key epoch increases" first.
func TestACoreFailureIsReportedByItsCheckName(t *testing.T) {
	t.Parallel()

	fixture := newSuccessorFixture(t)
	final := fixture.final(t)
	sameEpoch := fixture.draftOf(final.Hash(), fixture.attestUnder(t, final.Hash()))

	err := artifact.VerifySuccessorDraft(final, sameEpoch, fixture.successorLocal(), fixture.chains)
	require.ErrorIs(t, err, artifact.ErrCertificateInvalid)
	require.ErrorContains(t, err, `"key epoch increases"`)

	for _, quoted := range []string{
		final.Hash(), sameEpoch.Hash(), final.Address, hex.EncodeToString(final.PublicKey), "not after",
	} {
		require.NotContains(t, err.Error(), quoted)
	}
}

// The doors that take an account's first certificate refuse a successor,
// its draft and its final certificate alike, before any check runs.
func TestTheCreationDoorsStillRefuseASuccessor(t *testing.T) {
	t.Parallel()

	fixture := newSuccessorFixture(t)
	successor := fixture.successorLocal()
	local := artifact.Local{
		Vault: fixture.next.vault, AccountID: successor.AccountID, AccountManifestHash: successor.AccountManifestHash,
		KeyEpoch: successor.KeyEpoch, PublicKey: fixture.publicKey, Address: fixture.address, Seat: successor.Seat,
		KeyAttestation: successor.KeyAttestation, Chain: successor.Chain,
	}

	for name, err := range map[string]error{
		"draft":       artifact.VerifyDraftCertificate(fixture.draft(), local, fixture.chains),
		"certificate": artifact.VerifyCertificate(fixture.draft(), local, fixture.chains),
		"final":       artifact.VerifyCertificate(fixture.final(t), local, fixture.chains),
	} {
		require.ErrorIs(t, err, artifact.ErrCertificateInvalid, name)
		require.ErrorContains(t, err, "continues an earlier certificate", name)
	}
}
