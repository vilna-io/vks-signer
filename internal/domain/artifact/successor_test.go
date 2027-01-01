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

// successorFixture is the certified world one change of access later: the
// account's final certificate at key epoch 0 under the vault's first
// version (predecessor), and the version after it that gives the seat of
// parties[2] to a newcomer, with the account's manifest at key epoch 1
// under it and the change's attempt (next). Every holder of the later
// version attests the key for the change, each naming a new own public
// share of its own, the change's library session id and the predecessor as
// the certificate the change started from; every minimal quorum of the
// later version passes its activation test under the account's key. Every
// signature is made at run time. parties[0] is this signer, a holder that
// keeps its seat.
type successorFixture struct {
	*certifiedWorld

	next         *certFixture
	predecessor  *artifacts.AccountCertificate
	lineage      []artifacts.LineageEntry
	attestations []*artifacts.KeyAttestation
	tests        []*artifacts.ActivationTest
}

func newSuccessorFixture(t *testing.T) *successorFixture {
	t.Helper()

	base := newCertifiedWorld(t)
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
	next.sessionID = librarySessionID(t)
	require.NoError(t, next.account.Validate())

	fixture := &successorFixture{
		certifiedWorld: base, next: &next, predecessor: predecessor, lineage: lineage,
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

// attestUnder is every holder's key attestation of the change for the key
// of the certificate with hash base, in signer order: each names a new own
// public share, one the predecessor records for no seat, and the change's
// library session id.
func (f *successorFixture) attestUnder(t *testing.T, base string) []*artifacts.KeyAttestation {
	t.Helper()

	attestations := make([]*artifacts.KeyAttestation, 0, len(f.next.parties))

	for _, party := range f.next.parties {
		seat, seated := f.next.vault.SeatOf(party.signerID)
		require.True(t, seated)

		attestations = append(attestations, f.signAttestation(t, party, artifacts.KeyAttestation{
			AccountID: f.next.account.AccountID, AccountManifestHash: f.next.account.Hash(),
			KeyEpoch: f.next.account.KeyEpoch, AttemptID: f.next.dkgAttemptID, PublicKey: f.next.publicKey,
			Address: f.next.address, SignerID: party.signerID, Seat: seat,
			OwnPublicShare: f.newShare(t), LibrarySessionID: f.next.sessionID, BaseCertificateHash: base,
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

// newShare is an own public share the predecessor records for no seat.
func (f *successorFixture) newShare(t *testing.T) []byte {
	t.Helper()

	share := ownPublicShare(t)

	for _, attestation := range f.predecessor.KeyAttestations {
		require.False(t, bytes.Equal(attestation.OwnPublicShare, share), "a fresh share repeats a recorded one")
	}

	return share
}

// draftOf is the successor's draft of the change, continuing the certificate
// with hash previous with attestations: no acceptances. Each call carries
// copies of the attestations and tests.
func (f *successorFixture) draftOf(
	previous string, attestations []*artifacts.KeyAttestation,
) *artifacts.AccountCertificate {
	certificate := &artifacts.AccountCertificate{
		Version: artifacts.AccountCertificateVersion, AccountID: f.next.account.AccountID,
		VaultManifest: f.next.vault, VaultHash: f.next.vault.Hash(), AccountManifest: f.next.account,
		AccountManifestHash: f.next.account.Hash(), KeyEpoch: f.next.account.KeyEpoch,
		DKGAttemptID: f.next.dkgAttemptID, PublicKey: f.next.publicKey, Address: f.next.address,
		ActivationTests: nil, Acceptances: nil, CreatedAtUnixMs: f.next.now.UnixMilli(),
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

// own is this signer's key attestation of the change.
func (f *successorFixture) own() *artifacts.KeyAttestation {
	index := slices.IndexFunc(f.attestations, func(attestation *artifacts.KeyAttestation) bool {
		return attestation.SignerID == f.parties[0].signerID
	})

	return f.attestations[index]
}

// successorLocal is this signer's view of the change: its seat and key
// attestation and its chain up to the target.
func (f *successorFixture) successorLocal() artifact.SuccessorLocal {
	own := f.own()

	return artifact.SuccessorLocal{
		AccountID: ids.AccountID(f.next.account.AccountID), AccountManifestHash: f.next.account.Hash(),
		KeyEpoch: f.next.account.KeyEpoch, BaseKeyEpoch: f.predecessor.KeyEpoch, TargetHash: f.next.vault.Hash(),
		Seat:           own.Seat,
		KeyAttestation: artifact.Signed{Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature},
		OwnPublicShare: own.OwnPublicShare,
		Chain:          f.successorChain(),
	}
}

// successorChain is the node's chain of the vault while the target is its
// current final version: the hashes of the successor's lineage.
func (f *successorFixture) successorChain() []string {
	links := make([]string, 0, len(f.lineage))
	for _, entry := range f.lineage {
		links = append(links, entry.Manifest.Hash())
	}

	return links
}

// successorBinding is what this signer matches a final certificate of the
// successor to: the account, its chain up to the target, its own signer id
// and identity key.
func (f *successorFixture) successorBinding() artifact.SuccessorBinding {
	self := f.parties[0]

	return artifact.SuccessorBinding{
		AccountID: ids.AccountID(f.next.account.AccountID), Chain: f.successorChain(),
		SelfID: ids.SignerID(self.signerID), SelfKey: self.public,
	}
}

// The honest draft passes against this signer's view of the change.
func TestAnHonestDraftPasses(t *testing.T) {
	t.Parallel()

	fixture := newSuccessorFixture(t)

	require.NoError(t, artifact.VerifySuccessorDraft(fixture.predecessor, fixture.draft(), fixture.successorLocal(),
		fixture.chains))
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
			is: artifact.ErrManifestMismatch, names: "the run is of",
		},
		{
			name: "another manifest hash",
			change: func(_ *testing.T, _ *successorFixture, j *judged) {
				j.local.AccountManifestHash = artifact.Hash([]byte("another manifest"))
			},
			is: artifact.ErrManifestMismatch, names: "a manifest other than the run's",
		},
		{
			name:   "another key epoch",
			change: func(_ *testing.T, _ *successorFixture, j *judged) { j.local.KeyEpoch++ },
			is:     artifact.ErrManifestMismatch, names: "the run ran at",
		},
		{
			name: "another target",
			change: func(_ *testing.T, fixture *successorFixture, j *judged) {
				j.local.TargetHash = fixture.vault.Hash()
			},
			is: artifact.ErrManifestMismatch, names: "other than the run's target",
		},
		{
			name: "a predecessor other than the change's base",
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
			name: "an own public share other than the one stored with the node's share",
			change: func(t *testing.T, _ *successorFixture, j *judged) {
				t.Helper()

				j.local.OwnPublicShare = ownPublicShare(t)
			},
			is: artifact.ErrManifestMismatch, names: "other than the share it holds",
		},
		{
			name:   "a predecessor at another key epoch than the run's base",
			change: func(_ *testing.T, _ *successorFixture, j *judged) { j.local.BaseKeyEpoch++ },
			is:     artifact.ErrManifestMismatch, names: "the run started from",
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
func TestTheCreationDoorsStillRefuseAContinuingCertificate(t *testing.T) {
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

// acceptanceOf is the acceptance of signer certificate carries; nil when it
// carries none.
func acceptanceOf(certificate *artifacts.AccountCertificate, signer uuid.UUID) *artifacts.CertificateAcceptance {
	for _, acceptance := range certificate.Acceptances {
		if acceptance.SignerID == signer {
			return acceptance
		}
	}

	return nil
}

// The honest final certificate of the successor is taken, and the answer is
// this signer's own acceptance in it, byte for byte.
func TestAnHonestFinalIsTakenWithTheNodesOwnAcceptance(t *testing.T) {
	t.Parallel()

	fixture := newSuccessorFixture(t)
	final := fixture.final(t)
	answered := acceptanceOf(final, fixture.parties[0].signerID)
	require.NotNil(t, answered)

	own, err := artifact.VerifySuccessorFinal(fixture.predecessor, final, fixture.successorBinding(), fixture.chains)
	require.NoError(t, err)
	require.Equal(t, answered.Canonical(), own.Canonical())
	require.Equal(t, answered.IdentitySignature, own.IdentitySignature)
}

// A final certificate is taken only with the acceptance this signer signed
// under its own identity key. Leaving it out, or putting in its place one
// signed by another identity under this signer's id, fails the core's own
// check; a binding with another identity key, or with a signer id that
// holds no acceptance in the certificate, passes every core check and is
// refused by this signer's own.
func TestAFinalWithoutTheNodesOwnAcceptanceIsRefused(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		change func(t *testing.T, fixture *successorFixture, final *artifacts.AccountCertificate,
			bound *artifact.SuccessorBinding)
		corePasses bool
	}{
		{
			name: "the node's acceptance left out",
			change: func(_ *testing.T, fixture *successorFixture, final *artifacts.AccountCertificate,
				_ *artifact.SuccessorBinding,
			) {
				final.Acceptances = slices.DeleteFunc(final.Acceptances, func(acceptance *artifacts.CertificateAcceptance) bool {
					return acceptance.SignerID == fixture.parties[0].signerID
				})
			},
			corePasses: false,
		},
		{
			name: "the node's acceptance signed by another identity",
			change: func(t *testing.T, fixture *successorFixture, final *artifacts.AccountCertificate,
				_ *artifact.SuccessorBinding,
			) {
				t.Helper()

				impostor := newCertParty(t)
				impostor.signerID = fixture.parties[0].signerID
				index := slices.IndexFunc(final.Acceptances, func(acceptance *artifacts.CertificateAcceptance) bool {
					return acceptance.SignerID == impostor.signerID
				})
				final.Acceptances[index] = fixture.next.acceptancesFor(t, final, []certParty{impostor})[0]
			},
			corePasses: false,
		},
		{
			name: "another identity key in the binding",
			change: func(t *testing.T, _ *successorFixture, _ *artifacts.AccountCertificate,
				bound *artifact.SuccessorBinding,
			) {
				t.Helper()

				bound.SelfKey = newCertParty(t).public
			},
			corePasses: true,
		},
		{
			name: "a signer id that holds no acceptance in the certificate",
			change: func(_ *testing.T, _ *successorFixture, _ *artifacts.AccountCertificate,
				bound *artifact.SuccessorBinding,
			) {
				bound.SelfID = ids.SignerID(uuid.New())
			},
			corePasses: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newSuccessorFixture(t)
			final := fixture.final(t)
			bound := fixture.successorBinding()
			tc.change(t, fixture, final, &bound)

			require.Equal(t, tc.corePasses, artifacts.VerifySuccessor(fixture.predecessor, final, fixture.chains).OK())

			own, err := artifact.VerifySuccessorFinal(fixture.predecessor, final, bound, fixture.chains)
			require.ErrorIs(t, err, artifact.ErrCertificateInvalid)
			require.Nil(t, own)

			if tc.corePasses {
				require.ErrorContains(t, err, "this signer's own acceptance")
			}
		})
	}
}

// Each binding of a final certificate to what this signer holds refuses a
// certificate that differs from it, naming the check.
func TestAFinalIsRefusedForEachBindingMismatch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		change func(t *testing.T, fixture *successorFixture, predecessor **artifacts.AccountCertificate,
			bound *artifact.SuccessorBinding)
		names string
	}{
		{
			name: "another account",
			change: func(_ *testing.T, _ *successorFixture, _ **artifacts.AccountCertificate,
				bound *artifact.SuccessorBinding,
			) {
				bound.AccountID = ids.AccountID(uuid.New())
			},
			names: "another account",
		},
		{
			name: "a version off the chain",
			change: func(t *testing.T, _ *successorFixture, _ **artifacts.AccountCertificate,
				bound *artifact.SuccessorBinding,
			) {
				t.Helper()

				bound.Chain = newCertifiedWorld(t).chain()
			},
			names: "did not verify",
		},
		{
			name: "a lineage that is not a start of the chain",
			change: func(t *testing.T, _ *successorFixture, _ **artifacts.AccountCertificate,
				bound *artifact.SuccessorBinding,
			) {
				t.Helper()

				bound.Chain = append(newCertifiedWorld(t).chain(), bound.Chain...)
			},
			names: "lineage",
		},
		{
			name: "a predecessor other than the one it names",
			change: func(t *testing.T, fixture *successorFixture, predecessor **artifacts.AccountCertificate,
				_ *artifact.SuccessorBinding,
			) {
				t.Helper()

				*predecessor = fixture.final(t)
			},
			names: `"successor names its predecessor"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newSuccessorFixture(t)
			predecessor := fixture.predecessor
			bound := fixture.successorBinding()
			tc.change(t, fixture, &predecessor, &bound)

			own, err := artifact.VerifySuccessorFinal(predecessor, fixture.final(t), bound, fixture.chains)
			require.ErrorIs(t, err, artifact.ErrCertificateInvalid)
			require.ErrorContains(t, err, tc.names)
			require.Nil(t, own)
		})
	}

	fixture := newSuccessorFixture(t)
	final := fixture.final(t)

	for name, refused := range map[string]struct {
		predecessor, final *artifacts.AccountCertificate
		bound              artifact.SuccessorBinding
	}{
		"no predecessor":   {nil, final, fixture.successorBinding()},
		"no final":         {fixture.predecessor, nil, fixture.successorBinding()},
		"an empty binding": {fixture.predecessor, final, artifact.SuccessorBinding{}},
	} {
		own, err := artifact.VerifySuccessorFinal(refused.predecessor, refused.final, refused.bound, fixture.chains)
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "%s was taken", name)
		require.Nil(t, own, name)
	}
}

// A certificate that continues another is verified on its own where the
// node holds no file it continues: a certificate of an account the node does
// not hold. Above key epoch 0 it names the certificate it continues; at key
// epoch 0 it names none. A shape outside that rule is refused before any core
// check runs. One of another certificate version fails the core's first
// check.
func TestAContinuingCertificateOfAnAccountTheNodeDoesNotHoldIsVerifiedOnItsOwn(t *testing.T) {
	t.Parallel()

	fixture := newSuccessorFixture(t)
	bound := artifact.FinalBinding{
		AccountID: ids.AccountID(fixture.next.account.AccountID), Chain: fixture.successorChain(),
	}

	require.NoError(t, artifact.VerifyFinalCertificate(fixture.final(t), bound, fixture.chains))

	for name, bend := range map[string]func(*artifacts.AccountCertificate){
		"key epoch 2 without a predecessor": func(c *artifacts.AccountCertificate) {
			c.KeyEpoch = 2
			c.PreviousCertificateHash = ""
		},
		"key epoch 0 with a predecessor": func(c *artifacts.AccountCertificate) { c.KeyEpoch = 0 },
	} {
		final := fixture.final(t)
		bend(final)

		err := artifact.VerifyFinalCertificate(final, bound, fixture.chains)
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "%s was taken", name)
		require.NotContainsf(t, err.Error(), "failed at check", "%s ran the core checks", name)
	}

	other := fixture.final(t)
	other.Version = artifacts.AccountCertificateVersion + 1

	err := artifact.VerifyFinalCertificate(other, bound, fixture.chains)
	require.ErrorIs(t, err, artifact.ErrCertificateInvalid, "another certificate version above key epoch 0 was taken")
	require.ErrorContains(t, err, `failed at check "vault manifest is valid"`)
}

// A draft or a final certificate that continues a predecessor of another
// certificate version than the one the node verifies is refused: vks-core
// refuses the predecessor's version in its first check.
func TestASuccessorOfAPredecessorOfAnotherVersionIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newSuccessorFixture(t)

	for _, version := range []uint64{0, artifacts.AccountCertificateVersion + 1} {
		predecessor := *fixture.predecessor
		predecessor.Version = version

		err := artifact.VerifySuccessorDraft(&predecessor, fixture.draft(), fixture.successorLocal(), fixture.chains)
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "a draft on version %d was taken", version)
		require.ErrorContainsf(t, err, `failed at check "predecessor verifies"`,
			"a draft on version %d was refused for another reason", version)

		own, err := artifact.VerifySuccessorFinal(&predecessor, fixture.final(t), fixture.successorBinding(),
			fixture.chains)
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "a final on version %d was taken", version)
		require.ErrorContainsf(t, err, `failed at check "both certificates verify"`,
			"a final on version %d was refused for another reason", version)
		require.Nil(t, own)
	}
}

// A final this node stores without taking it is verified against its
// predecessor and bound to the account and the node's chain, whether or not
// it carries the node's own acceptance, which is asked on its own.
func TestAContinuingFinalIsVerifiedApartFromTheNodesOwnAcceptance(t *testing.T) {
	t.Parallel()

	fixture := newSuccessorFixture(t)
	bound := fixture.successorBinding()
	final := fixture.final(t)
	binding := artifact.FinalBinding{AccountID: bound.AccountID, Chain: bound.Chain}

	require.NoError(t, artifact.VerifyContinuingFinal(fixture.predecessor, final, binding, fixture.chains))
	require.True(t, artifact.CarriesOwnAcceptance(final, bound.SelfID, bound.SelfKey))
	require.False(t, artifact.CarriesOwnAcceptance(final, bound.SelfID, newCertParty(t).public),
		"an acceptance under another identity key counted as the node's own")
	require.False(t, artifact.CarriesOwnAcceptance(final, ids.SignerID(uuid.New()), bound.SelfKey),
		"a signer without an acceptance in the final counted as accepting it")

	other := binding
	other.AccountID = ids.AccountID(uuid.New())
	require.ErrorIs(t, artifact.VerifyContinuingFinal(fixture.predecessor, final, other, fixture.chains),
		artifact.ErrCertificateInvalid, "a final of another account was bound")

	renamed := fixture.final(t)
	renamed.PreviousCertificateHash = artifact.Hash([]byte("another predecessor"))
	require.ErrorIs(t, artifact.VerifyContinuingFinal(fixture.predecessor, renamed, binding, fixture.chains),
		artifact.ErrCertificateInvalid, "a final naming another predecessor was taken")
}
