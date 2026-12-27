package artifact_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// The happy path, in both rounds. It is asserted first and on its own because
// every hostile case below is built by bending one field of exactly this
// value: a fixture that did not verify would make all of them pass for the
// wrong reason.
func TestABothRoundCertificateOfThisSignersOwnAccountVerifies(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	require.NoError(t, artifact.VerifyDraftCertificate(fixture.draft(t), fixture.local(), fixture.families()))
	require.NoError(t, artifact.VerifyCertificate(fixture.complete(t), fixture.local(), fixture.families()))
}

// The draft round exists because a CertificateAcceptance binds the
// certificate's own hash, so no acceptance can exist before the certificate
// does. A draft is therefore accepted with none, and the complete round is
// refused without every one of them.
func TestTheTwoRoundsDifferOnlyInTheAcceptancesTheyRequire(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	draft := fixture.draft(t)

	// The same bytes the draft round accepts are refused by the full
	// verification, which is the whole reason the two entry points exist.
	require.NoError(t, artifact.VerifyDraftCertificate(draft, fixture.local(), fixture.families()))
	require.ErrorIs(
		t,
		artifact.VerifyCertificate(draft, fixture.local(), fixture.families()),
		artifact.ErrCertificateInvalid,
	)

	// One acceptance short is still short: the check counts participants, not
	// signatures.
	partial := fixture.draft(t)
	partial.Acceptances = fixture.acceptancesFor(t, partial, fixture.parties[:len(fixture.parties)-1])

	require.ErrorIs(
		t,
		artifact.VerifyCertificate(partial, fixture.local(), fixture.families()),
		artifact.ErrCertificateInvalid,
	)
}

// Core certificate verification must run before local-state comparisons.
// Mutating the nested vault manifest breaks its hash binding and must fail that
// check, rather than compare local state against an incoherent certificate.
func TestCertificateVerificationUsesCoreChecks(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	cases := map[string]struct {
		bend func(*artifacts.AccountCertificate)
		want string
	}{
		"the nested vault manifest was rewritten": {
			bend: func(c *artifacts.AccountCertificate) {
				c.VaultManifest.ExpiresAtUnixMs += 1000
			},
			want: "vault hash matches vault manifest",
		},
		"the nested account manifest was rewritten": {
			bend: func(c *artifacts.AccountCertificate) {
				c.AccountManifest.ExpiresAtUnixMs += 1000
			},
			want: "account manifest hash matches account manifest",
		},
		"the address is not the one the key derives": {
			bend: func(c *artifacts.AccountCertificate) {
				c.Address = "0x000000000000000000000000000000000000dEaD"
			},
			want: "address derives from public key",
		},
		"a participant did not attest": {
			bend: func(c *artifacts.AccountCertificate) {
				c.DKGAttestations = c.DKGAttestations[:len(c.DKGAttestations)-1]
			},
			want: "every participant attested the DKG result",
		},
		"an activation signature was replaced": {
			bend: func(c *artifacts.AccountCertificate) {
				c.ActivationTests[0].Signature = []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}
			},
			want: "activation signatures verify against the account public key",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			certificate := fixture.draft(t)
			tc.bend(certificate)

			err := artifact.VerifyDraftCertificate(certificate, fixture.local(), fixture.families())
			require.Error(t, err)
			require.ErrorIs(t, err, artifact.ErrCertificateInvalid)

			// The failing CHECK is named, and its detail is not: a detail
			// quotes artifact contents, which come from an untrusted Hub.
			require.Containsf(t, err.Error(), tc.want,
				"the refusal does not name the core check that should have failed")
		})
	}
}

// A draft of the second layout is verified against what this signer holds
// itself, after every core check passed: the attestation for its own seat
// must be the one it stored, byte for byte, the lineage must be its own chain
// of the vault or a start of it, and the vault manifest must be the version
// it stored. Each refused case is a certificate vks-core accepts, so the
// refusal is this signer's own.
func TestALayoutTwoDraftIsVerifiedAgainstTheNodesOwnFacts(t *testing.T) {
	t.Parallel()

	world := newLayoutTwo(t)
	self := world.parties[0]

	require.NoError(t, artifact.VerifyDraftCertificate(world.draft(t), world.local(), world.families()),
		"a draft that matches everything this signer holds was refused")
	require.NoError(t, artifact.VerifyCertificate(world.complete(t), world.local(), world.families()),
		"a complete certificate that matches everything this signer holds was refused")

	cases := map[string]struct {
		bend  func(*artifacts.AccountCertificate)
		local func(*artifact.Local)
	}{
		"its seat carries another own public share, signed by this signer": {
			bend: func(c *artifacts.AccountCertificate) {
				c.KeyAttestations[0] = world.keyAttestation(t, self, world.dkgAttemptID, ownPublicShare(t))
			},
			local: func(*artifact.Local) {},
		},
		"its seat carries another holder's own public share, signed by this signer": {
			bend: func(c *artifacts.AccountCertificate) {
				c.KeyAttestations[0] = world.keyAttestation(t, self, world.dkgAttemptID,
					world.attestations[1].OwnPublicShare)
			},
			local: func(*artifact.Local) {},
		},
		"the stored attestation is of another attempt": {
			bend: func(*artifacts.AccountCertificate) {},
			local: func(local *artifact.Local) {
				other := world.keyAttestation(t, self, uuid.New(), world.attestations[0].OwnPublicShare)
				local.KeyAttestation = artifact.Signed{
					Canonical: other.Canonical(), IdentitySignature: other.IdentitySignature,
				}
			},
		},
		"the lineage starts at another vault's first version": {
			bend:  func(*artifacts.AccountCertificate) {},
			local: func(local *artifact.Local) { local.Chain = newLayoutTwo(t).chain() },
		},
		"this signer holds no chain of the vault": {
			bend:  func(*artifacts.AccountCertificate) {},
			local: func(local *artifact.Local) { local.Chain = nil },
		},
		"the vault manifest is not the stored version": {
			bend: func(*artifacts.AccountCertificate) {},
			local: func(local *artifact.Local) {
				moved := world.vault
				moved.ExpiresAtUnixMs += 1000
				local.Vault = moved
			},
		},
		"this signer stored a DKG attestation": {
			bend: func(*artifacts.AccountCertificate) {},
			local: func(local *artifact.Local) {
				local.Seat = ""
				local.KeyAttestation = artifact.Signed{Canonical: nil, IdentitySignature: nil}
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			certificate := world.draft(t)
			tc.bend(certificate)

			require.True(t, certificate.VerifyDraft(world.families()).OK(),
				"vks-core refuses the bent draft, so the case proves nothing about this signer's own checks")

			local := world.local()
			tc.local(&local)

			err := artifact.VerifyDraftCertificate(certificate, local, world.families())
			require.ErrorIs(t, err, artifact.ErrManifestMismatch)
		})
	}
}

// A certificate whose shape does not say what it continues is refused in
// either round of an account's creation and by a holder without the
// account, before any core check runs over it: one at key epoch 0 that
// names a previous certificate, and one at key epoch 1 that names none.
func TestALayoutTwoCertificateThatContinuesAnotherIsRefused(t *testing.T) {
	t.Parallel()

	world := newLayoutTwo(t)

	for name, bend := range map[string]func(*artifacts.AccountCertificate){
		"a previous certificate hash": func(c *artifacts.AccountCertificate) { c.PreviousCertificateHash = otherHash },
		"key epoch 1":                 func(c *artifacts.AccountCertificate) { c.KeyEpoch = 1 },
	} {
		draft := world.draft(t)
		bend(draft)

		complete := world.complete(t)
		bend(complete)

		for round, err := range map[string]error{
			"the draft round":    artifact.VerifyDraftCertificate(draft, world.local(), world.families()),
			"the complete round": artifact.VerifyCertificate(complete, world.local(), world.families()),
			"a holder without the account": artifact.VerifyFinalCertificate(
				complete, world.binding(world.chain()), world.families()),
		} {
			require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "%s accepted %s", round, name)
			require.NotContainsf(t, err.Error(), "failed at check", "%s ran the core checks over %s", round, name)
		}
	}
}

// A certificate of the first layout above key epoch zero continues a key
// as well, though its layout names no previous certificate. It is refused
// like one of the second layout: as a draft and as a complete certificate
// of an account this signer holds, and for an account it does not hold,
// before any core check runs. Every core check accepts it, so the refusal
// is this signer's own.
func TestALayoutOneCertificateAboveKeyEpochZeroIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	fixture.account.KeyEpoch = 1
	require.NoError(t, fixture.account.Validate())

	draft := fixture.draft(t)
	complete := fixture.complete(t)
	require.True(t, draft.VerifyDraft(fixture.families()).OK(), "vks-core refuses the draft")
	require.True(t, complete.Verify(fixture.families()).OK(), "vks-core refuses the complete certificate")

	assembled, err := artifact.AssembleCertificate(complete.Canonical(), signedAcceptances(complete))
	require.NoError(t, err)

	for round, err := range map[string]error{
		"the draft round":              artifact.VerifyDraftCertificate(draft, fixture.local(), fixture.families()),
		"the complete round":           artifact.VerifyCertificate(complete, fixture.local(), fixture.families()),
		"a holder without the account": artifact.VerifyFinalCertificate(assembled, fixture.binding(), fixture.families()),
	} {
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "%s accepted the certificate", round)
		require.NotContainsf(t, err.Error(), "failed at check", "%s ran the core checks", round)
	}
}

// A certificate of the first layout, as an earlier build certified its
// accounts, verifies as it always has: for this signer's own account in both
// rounds, and for a holder without the account.
func TestALayoutOneCertificateOfAnEarlierBuildStillVerifies(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	require.NoError(t, artifact.VerifyDraftCertificate(fixture.draft(t), fixture.local(), fixture.families()),
		"held, the draft round")
	require.NoError(t, artifact.VerifyCertificate(fixture.complete(t), fixture.local(), fixture.families()),
		"held, the complete round")

	complete := fixture.complete(t)
	assembled, err := artifact.AssembleCertificate(complete.Canonical(), signedAcceptances(complete))
	require.NoError(t, err)
	require.NoError(t, artifact.VerifyFinalCertificate(assembled, fixture.binding(), fixture.families()),
		"not held")

	// This signer attested the key in a key attestation: a first-layout
	// certificate does not carry it, so it is not this signer's account.
	own := fixture.keyAttestation(t, fixture.parties[0], fixture.dkgAttemptID, ownPublicShare(t))
	local := fixture.local()
	local.Seat = own.Seat
	local.KeyAttestation = artifact.Signed{Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature}

	require.ErrorIs(t, artifact.VerifyDraftCertificate(fixture.draft(t), local, fixture.families()),
		artifact.ErrManifestMismatch)
}

// The local half, which vks-core cannot do: a certificate can be entirely
// self-consistent and be about a vault this signer never joined, an account it
// never generated a key for, or a key it does not hold.
//
// Each case bends the LOCAL side rather than the certificate, which is the
// hostile shape stated the honest way round: the certificate is exactly what a
// coherent hub would publish, and the question is whether this node recognises
// it as its own.
func TestCertificateVerificationRefusesACertificateThatIsNotThisSignersOwn(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	cases := map[string]func(local *artifact.Local){
		"another vault's manifest": func(local *artifact.Local) {
			// Byte-different and still valid: the same roster under a
			// different window. A hash comparison alone would catch this one
			// too; what it would not catch is a manifest rewritten together
			// with the hash beside it, which is why the bytes are compared.
			other := newCertFixture(t)
			local.Vault = other.vault
		},
		"the same vault with one field moved": func(local *artifact.Local) {
			moved := fixture.vault
			moved.ExpiresAtUnixMs += 1000
			local.Vault = moved
		},
		"another account":           func(local *artifact.Local) { local.AccountID = ids.AccountID(uuid.New()) },
		"another account manifest":  func(local *artifact.Local) { local.AccountManifestHash = otherHash },
		"another key epoch":         func(local *artifact.Local) { local.KeyEpoch = 7 },
		"another key":               func(local *artifact.Local) { local.PublicKey = newCertFixture(t).publicKey },
		"an address nobody derived": func(local *artifact.Local) { local.Address = "0xdead" },
		"the same address, recased": func(local *artifact.Local) { local.Address = lowercased(fixture.address) },
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			local := fixture.local()
			bend(&local)

			err := artifact.VerifyCertificate(fixture.complete(t), local, fixture.families())
			require.Error(t, err)
			require.ErrorIs(t, err, artifact.ErrManifestMismatch)
		})
	}
}

// A caller that does not say what it holds must not be able to accept a
// certificate on the strength of comparisons that compared nothing.
//
// This is the signer's own defect rather than the Hub's, and it is a distinct
// sentinel for that reason: an empty public key or address would otherwise
// make the "my key" half vacuously true, and every certificate would pass it.
func TestCertificateVerificationRefusesAnIncompleteLocalAccount(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	certificate := fixture.complete(t)

	cases := map[string]func(local *artifact.Local){
		"no account id":     func(local *artifact.Local) { local.AccountID = ids.AccountID{} },
		"no manifest hash":  func(local *artifact.Local) { local.AccountManifestHash = "" },
		"no accepted vault": func(local *artifact.Local) { local.Vault = artifacts.VaultManifest{} },
		"no public key":     func(local *artifact.Local) { local.PublicKey = nil },
		"no address":        func(local *artifact.Local) { local.Address = "" },
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			local := fixture.local()
			bend(&local)

			err := artifact.VerifyCertificate(certificate, local, fixture.families())
			require.Error(t, err)
			require.ErrorIs(t, err, artifact.ErrLocalIncomplete)
		})
	}
}

// Neither entry point dereferences a certificate that is not there. The Hub is
// untrusted and a decoder that answered nil would otherwise crash the process
// that was asked to verify its output.
func TestCertificateVerificationRefusesTheAbsenceOfACertificate(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	require.ErrorIs(
		t,
		artifact.VerifyDraftCertificate(nil, fixture.local(), fixture.families()),
		artifact.ErrCertificateInvalid,
	)
	require.ErrorIs(
		t,
		artifact.VerifyCertificate(nil, fixture.local(), fixture.families()),
		artifact.ErrCertificateInvalid,
	)
}

// otherHash is a canonical-shaped hash nothing in these fixtures derives.
const otherHash = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

// lowercased is an EIP-55 address with its checksum casing removed: the same
// address to a human, a different string to a byte comparison, and the one
// guard a manager reading it by eye has.
func lowercased(address string) string {
	out := []rune(address)
	for index, character := range out {
		if character >= 'A' && character <= 'F' {
			out[index] = character + ('a' - 'A')
		}
	}

	return string(out)
}

// signedAcceptances splits a certificate's acceptances into the pairs a relay
// frame carries beside the certificate's canonical bytes.
func signedAcceptances(certificate *artifacts.AccountCertificate) []artifact.Signed {
	signed := make([]artifact.Signed, 0, len(certificate.Acceptances))

	for _, acceptance := range certificate.Acceptances {
		signed = append(signed, artifact.Signed{
			Canonical:         acceptance.Canonical(),
			IdentitySignature: acceptance.IdentitySignature,
		})
	}

	return signed
}

// A holder that does not hold the account rebuilds the certificate from the
// frame and verifies it with every core check and no local one.
func TestAnAssembledFinalCertificateVerifies(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	complete := fixture.complete(t)

	assembled, err := artifact.AssembleCertificate(complete.Canonical(), signedAcceptances(complete))
	require.NoError(t, err)
	require.Equal(t, complete.Hash(), assembled.Hash())
	require.NoError(t, artifact.VerifyFinalCertificate(assembled, fixture.binding(), fixture.families()))
}

func TestAFinalCertificateWithoutItsAcceptancesIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	complete := fixture.complete(t)

	for name, acceptances := range map[string][]artifact.Signed{
		"none":         nil,
		"one short":    signedAcceptances(complete)[1:],
		"one repeated": append(signedAcceptances(complete)[1:], signedAcceptances(complete)[1]),
	} {
		assembled, err := artifact.AssembleCertificate(complete.Canonical(), acceptances)
		require.NoErrorf(t, err, "%s: assembly judges nothing", name)

		err = artifact.VerifyFinalCertificate(assembled, fixture.binding(), fixture.families())
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid,
			"%s: a certificate short of acceptances verified", name)
	}
}

// A holder without the account verifies a second-layout certificate against
// its own chain of the vault: the certificate's version must be on it and its
// lineage must be the chain or a start of it.
func TestAFinalCertificateOfAnAccountTheNodeDoesNotHold(t *testing.T) {
	t.Parallel()

	world := newLayoutTwo(t)
	complete := world.complete(t)

	assembled, err := artifact.AssembleCertificate(complete.Canonical(), signedAcceptances(complete))
	require.NoError(t, err)

	require.NoError(t, artifact.VerifyFinalCertificate(assembled, world.binding(world.chain()), world.families()),
		"made under the node's current version, the lineage equal to the chain")
	require.NoError(t, artifact.VerifyFinalCertificate(assembled, world.binding(world.laterChain()), world.families()),
		"made under an earlier version of the chain, the lineage a start of it")

	// A version on the chain whose lineage is not a start of it: the chain
	// holds the version past another first version.
	shifted := append(newLayoutTwo(t).chain(), world.chain()...)

	for name, chain := range map[string][]string{
		"a version not on the chain":                 newLayoutTwo(t).chain(),
		"a lineage that is not a start of the chain": shifted,
	} {
		err := artifact.VerifyFinalCertificate(assembled, world.binding(chain), world.families())
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "%s was accepted", name)
		require.NotContainsf(t, err.Error(), "failed at check", "%s failed a core check, not the node's own", name)
	}

	err = artifact.VerifyFinalCertificate(nil, world.binding(world.chain()), world.families())
	require.ErrorIs(t, err, artifact.ErrCertificateInvalid)
}

// The lineage check over a second-layout certificate accepts exactly the
// lineages vault.CompareLineage places as equal to the node's chain or a
// start of it, whether the node holds the account or not. The certificate
// is made under the vault's second version, so its lineage holds two
// entries and every relation has a chain that produces it. An empty lineage
// is refused by vks-core's own checks before the node's; the others pass
// every core check, so their refusal is the node's own.
func TestTheLineageCheckAcceptsWhatCompareLineageCallsEqualOrPrefix(t *testing.T) {
	t.Parallel()

	world := newLaterLayoutTwo(t)
	links := world.chain()
	require.Len(t, links, 2)

	foreign := newLaterLayoutTwo(t).chain()
	after := world.laterChain()[2]

	kept := func(*artifacts.AccountCertificate) {}
	emptied := func(c *artifacts.AccountCertificate) { c.Lineage = nil }

	cases := map[string]struct {
		chain    []string
		lineage  func(*artifacts.AccountCertificate)
		relation vault.LineageRelation
	}{
		"equal":                         {links, kept, vault.LineageRelationEqual},
		"a start of the chain":          {append(slices.Clone(links), after), kept, vault.LineageRelationPrefix},
		"longer than the chain":         {links[:1], kept, vault.LineageRelationExtends},
		"a fork after the first":        {[]string{links[0], foreign[1]}, kept, vault.LineageRelationFork},
		"another vault's first version": {[]string{foreign[0], links[1]}, kept, vault.LineageRelationUnanchored},
		"an empty lineage":              {links, emptied, vault.LineageRelationUnanchored},
	}

	seen := make(map[vault.LineageRelation]bool, len(cases))

	for name, tc := range cases {
		complete := world.draft(t)
		tc.lineage(complete)
		complete.Acceptances = world.acceptancesFor(t, complete, world.parties)

		chain := make([]vault.Version, 0, len(tc.chain))
		for _, link := range tc.chain {
			chain = append(chain, vault.Version{VaultHash: link}) //nolint:exhaustruct // only the hash is compared.
		}

		relation := vault.CompareLineage(chain, complete.Lineage).Relation
		require.Equalf(t, tc.relation, relation, "%s is not the relation the case names", name)

		seen[relation] = true
		onChain := relation == vault.LineageRelationEqual || relation == vault.LineageRelationPrefix

		local := world.local()
		local.Chain = tc.chain

		for round, err := range map[string]error{
			"held":     artifact.VerifyCertificate(complete, local, world.families()),
			"not held": artifact.VerifyFinalCertificate(complete, world.binding(tc.chain), world.families()),
		} {
			if onChain {
				require.NoErrorf(t, err, "%s, %s: a lineage on the chain was refused", name, round)

				continue
			}

			require.Errorf(t, err, "%s, %s: a lineage off the chain was accepted", name, round)

			if len(complete.Lineage) != 0 {
				require.NotContainsf(t, err.Error(), "failed at check",
					"%s, %s: a core check refused it, not the node's own", name, round)
			}
		}
	}

	require.Len(t, seen, len(vault.LineageRelationValues()), "a relation has no case")
}

// The frame's bytes come from the hub: every malformed shape is a refusal that
// names no byte, and a list longer than any vault is refused before decoding.
func TestAssemblingACertificateRefusesMalformedFrames(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	complete := fixture.complete(t)
	acceptances := signedAcceptances(complete)

	tooMany := make([]artifact.Signed, 0, accessrule.MaxParticipants+1)
	for range accessrule.MaxParticipants + 1 {
		tooMany = append(tooMany, acceptances[0])
	}

	cases := map[string]struct {
		canonical   []byte
		acceptances []artifact.Signed
	}{
		"no canonical bytes":      {canonical: nil, acceptances: acceptances},
		"garbage canonical bytes": {canonical: []byte{0xff, 0xff, 0xff}, acceptances: acceptances},
		"a garbage acceptance": {
			canonical:   complete.Canonical(),
			acceptances: []artifact.Signed{{Canonical: []byte{0x01, 0x00}, IdentitySignature: nil}},
		},
		"more acceptances than any vault has participants": {canonical: complete.Canonical(), acceptances: tooMany},
	}

	for name, tc := range cases {
		certificate, err := artifact.AssembleCertificate(tc.canonical, tc.acceptances)
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "%s was assembled", name)
		require.Nilf(t, certificate, "%s returned a certificate", name)
	}
}

// binding is what a holder without the account matches the fixture's
// certificate to: its account and the vault version it verified.
func (f *certFixture) binding() artifact.FinalBinding {
	return artifact.FinalBinding{
		AccountID: ids.AccountID(f.account.AccountID),
		Chain:     []string{"sha256:" + strings.Repeat("0", 64), f.vault.Hash()},
	}
}

// A hub can build a certificate that passes every core check under a vault
// manifest of keys it chose: the certificate below is exactly that, a
// self-consistent world of other parties. It is refused because its vault
// hash is not one this signer verified.
func TestACertificateUnderAVaultVersionTheSignerDidNotVerifyIsRefused(t *testing.T) {
	t.Parallel()

	verified := newCertFixture(t)
	forged := newCertFixture(t)
	certificate := forged.complete(t)

	require.NoError(t, artifact.VerifyFinalCertificate(certificate, forged.binding(), forged.families()),
		"the forged certificate passes every core check")

	bound := artifact.FinalBinding{
		AccountID: ids.AccountID(certificate.AccountID),
		Chain:     []string{verified.vault.Hash()},
	}

	err := artifact.VerifyFinalCertificate(certificate, bound, forged.families())
	require.ErrorIs(t, err, artifact.ErrCertificateInvalid)
	require.NotContains(t, err.Error(), certificate.VaultHash, "the refusal quotes the certificate")
}

func TestACertificateOfAnotherAccountIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	certificate := fixture.complete(t)

	bound := fixture.binding()
	bound.AccountID = ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000099"))

	err := artifact.VerifyFinalCertificate(certificate, bound, fixture.families())
	require.ErrorIs(t, err, artifact.ErrCertificateInvalid)
	require.NotContains(t, err.Error(), certificate.AccountID.String(), "the refusal quotes the certificate")
}

func TestAnEmptyFinalBindingIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	certificate := fixture.complete(t)

	noAccount := fixture.binding()
	noAccount.AccountID = ids.AccountID{}

	noVersion := fixture.binding()
	noVersion.Chain = nil

	for name, bound := range map[string]artifact.FinalBinding{
		"the zero binding": {},
		"no account":       noAccount,
		"no version":       noVersion,
	} {
		err := artifact.VerifyFinalCertificate(certificate, bound, fixture.families())
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "%s accepted a certificate", name)
	}
}
