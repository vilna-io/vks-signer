package cbmpc

import (
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
)

// backendName names the implementation in the hello's backend descriptor.
const backendName = "cb-mpc-go"

// ecdsaMessageLen is the message length cb-mpc's ECDSA protocol signs: a
// 32-byte digest, because ECDSA hashes nothing itself. It is a property of the
// SCHEME rather than of a chain family, which is why it is checked here and
// not where a transaction is prepared.
const ecdsaMessageLen = 32

// Descriptors reports every protocol suite this build is linked against, in a
// stable order.
//
// A LIST, not one value, and today the list has one element. That is the
// difference the multi-suite model turns on: an account manifest names the
// suite its key is produced under, the hub keeps each signer's reported
// descriptors and refuses to place a signer in an account whose suite it never
// declared, and a build that could report only one suite would have to lie
// about the others rather than omit them.
//
// The elements are what CreateShare, SignDigests and ChangeAccess actually
// call. For the one suite here that is cb-mpc's ECDSA multi-party protocol in
// its access-structure variant (cbmpc_ecdsa_mp_dkg_ac, cbmpc_ecdsa_mp_sign_ac,
// cbmpc_ecdsa_mp_change_ac).
// The suite string's trailing /v1 is this project's own suite version, not an
// upstream identifier; it covers the key blob framing in blob.go, the DER
// signature encoding and the SEC1 public key encoding, so a change to any of
// those needs a new suite string.
//
// Version is the build description from version.go: the native library and
// wrapper this build links, as build/versions.env pins them.
//
// Scheme names the signature scheme each Suite actually runs, the one
// protocol.SchemeOf answers for the suite an account manifest names.
func (*Backend) Descriptors() []mpc.Descriptor { return builtDescriptors() }

// linkedSuite is one suite this build links: what the hello reports of it, and
// the library calls that run it.
type linkedSuite struct {
	descriptor mpc.Descriptor
	scheme     scheme
}

// linkedSuites is every suite this build links. It needs no backend: which
// suites a build links is a property of the binary, not of a library gate.
func linkedSuites() []linkedSuite {
	return []linkedSuite{{
		descriptor: mpc.Descriptor{
			Suite:   protocol.SuiteCBMPCEcdsaMPACv1,
			Scheme:  protocol.SchemeECDSAMPC,
			Curve:   protocol.CurveSecp256k1,
			Backend: backendName,
			Version: BuildDescription,
		},
		scheme: ecdsaSecp256k1{},
	}}
}

// builtDescriptors is the list Descriptors reports.
func builtDescriptors() []mpc.Descriptor {
	suites := linkedSuites()

	descriptors := make([]mpc.Descriptor, len(suites))
	for index, suite := range suites {
		descriptors[index] = suite.descriptor
	}

	return descriptors
}

// descriptorFor resolves one suite against what this build links, to its
// descriptor and the scheme whose library calls run it.
//
// It is the ONE gate every entry point that names a suite passes through
// before anything else happens, and its refusal is mpc.ErrSuiteUnsupported
// rather than an adapter-local sentinel: the classification a caller needs is
// "this build cannot do that at all", which is the same answer whichever
// package asks, and workers/announcementresponder reads it without importing
// this package.
func descriptorFor(suite protocol.Suite) (mpc.Descriptor, scheme, error) {
	for _, built := range linkedSuites() {
		if built.descriptor.Suite == suite {
			return built.descriptor, built.scheme, nil
		}
	}

	// The suite is echoed and nothing else is: it is a protocol constant a
	// caller supplied, not key material, and an operator reading the log needs
	// to know which value was refused.
	return mpc.Descriptor{}, nil, werr.Wrapf(mpc.ErrSuiteUnsupported, "suite %q", suite)
}

// checkSigningRequests is every rule a signing request list must satisfy
// before a job exists: how its messages are numbered, and how long they are.
//
// One function rather than two calls, because the two are the same
// obligation -- refuse the list before the protocol runs over it -- and a
// caller that ran one and forgot the other would find out from a signature
// that verifies against something nobody meant.
func checkSigningRequests(descriptor mpc.Descriptor, requests []chain.SigningRequest) error {
	err := checkRequestIndices(requests)
	if err != nil {
		return err
	}

	return checkMessageLengths(descriptor, requests)
}

// checkRequestIndices refuses a duplicate or negative request index. See
// ErrInvalidRequestIndex for what a duplicate costs.
func checkRequestIndices(requests []chain.SigningRequest) error {
	seen := make(map[int]struct{}, len(requests))

	for _, request := range requests {
		if request.Index < 0 {
			return werr.Wrapf(ErrInvalidRequestIndex, "request index %d is negative", request.Index)
		}

		if _, duplicate := seen[request.Index]; duplicate {
			// The index is echoed and the messages are not: an index is a
			// position in a plan the caller built, a message is a digest of
			// an intent.
			return werr.Wrapf(ErrInvalidRequestIndex, "index %d is carried by two requests", request.Index)
		}

		seen[request.Index] = struct{}{}
	}

	return nil
}

// checkMessageLengths refuses a request whose messages are not the length the
// suite's scheme signs.
//
// Per SCHEME, because that is where the rule lives: the ECDSA suites sign a
// 32-byte digest, while an EdDSA one hashes internally and signs a message of
// any length. A length check written for one scheme and applied to the other
// would refuse every Solana transaction, and no check at all would hand
// cb-mpc a buffer it truncates in silence.
func checkMessageLengths(descriptor mpc.Descriptor, requests []chain.SigningRequest) error {
	if descriptor.Scheme != protocol.SchemeECDSAMPC {
		return nil
	}

	for _, request := range requests {
		if len(request.Message) != ecdsaMessageLen {
			// The message itself is never printed: it is a digest of an
			// intent, and the index and the length are what an operator acts
			// on.
			return werr.Wrapf(
				ErrInvalidMessage,
				"request %d carries a %d-byte message and suite %q signs %d-byte digests",
				request.Index,
				len(request.Message),
				descriptor.Suite,
				ecdsaMessageLen,
			)
		}
	}

	return nil
}
