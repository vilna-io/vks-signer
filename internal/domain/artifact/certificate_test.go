package artifact_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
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

// A certificate in the second layout continues a key across vault versions,
// which this signer does not verify yet. Both rounds refuse it on its layout
// alone, before any core check runs over it.
func TestALayoutTwoCertificateIsRefusedBeforeCoreChecks(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	draft := fixture.draft(t)
	draft.Version = artifacts.AccountCertificateVersion2

	complete := fixture.complete(t)
	complete.Version = artifacts.AccountCertificateVersion2

	for name, err := range map[string]error{
		"the draft round":    artifact.VerifyDraftCertificate(draft, fixture.local(), fixture.families()),
		"the complete round": artifact.VerifyCertificate(complete, fixture.local(), fixture.families()),
	} {
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid, "%s accepted a second-layout certificate", name)
		require.NotContainsf(t, err.Error(), "failed at check",
			"%s ran the core checks over a second-layout certificate", name)
	}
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
	require.NoError(t, artifact.VerifyFinalCertificate(assembled, fixture.families()))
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

		err = artifact.VerifyFinalCertificate(assembled, fixture.families())
		require.ErrorIsf(t, err, artifact.ErrCertificateInvalid,
			"%s: a certificate short of acceptances verified", name)
	}
}

// A second-layout certificate is refused on its layout alone, before any core
// check runs over it.
func TestAFinalCertificateOfAnotherLayoutIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	complete := fixture.complete(t)

	assembled, err := artifact.AssembleCertificate(complete.Canonical(), signedAcceptances(complete))
	require.NoError(t, err)

	assembled.Version = artifacts.AccountCertificateVersion2

	err = artifact.VerifyFinalCertificate(assembled, fixture.families())
	require.ErrorIs(t, err, artifact.ErrCertificateInvalid)
	require.NotContains(t, err.Error(), "failed at check")

	require.ErrorIs(t, artifact.VerifyFinalCertificate(nil, fixture.families()), artifact.ErrCertificateInvalid)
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
