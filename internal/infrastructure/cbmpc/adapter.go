package cbmpc

import (
	"context"
	"fmt"
	"slices"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

// signatureReceiver is the index, within the signing quorum, of the party the
// backend hands the finished signature to.
const signatureReceiver = 0

// Backend runs this signer's ceremonies on cb-mpc's multi-party protocols in
// their access-structure variants.
//
// It holds no state at all, which is what makes it safe to share: one value
// serves every ceremony in the process, and the executor decides how many run
// at once. Everything a run needs travels in its request -- the suite, the
// roster, the rule, the material and the transport.
type Backend struct{}

// New returns the cb-mpc backend.
func New() *Backend { return &Backend{} }

// CreateShare runs distributed key generation for one party and returns that
// party's share of the account key, plus the account's public key.
//
// Every member of the roster must run it concurrently, and every member must
// pass the same roster IN THE SAME ORDER: cb-mpc addresses parties by their
// position in it. The names it is told are ids.PartyName of each roster
// entry, which is the URN form a vault manifest's participant list carries --
// and the access tree's leaves are those same names, because cb-mpc requires
// the two to agree.
//
// The suite is checked FIRST, before the rule, the roster or the transport:
// this build either implements the protocol the account manifest names or it
// does not, and a signer that discovered that after opening a job would have
// its peers waiting for messages that are never coming.
//
// The rule is then checked twice. vks-core checks it against the roster, so an
// access rule that does not describe its own party set fails here rather than
// inside the protocol; mpc.ValidateSignable then refuses a rule whose smallest
// authorized quorum is a single signer, which vks-core accepts and which would
// otherwise complete a DKG and fail at the first signature -- leaving an
// account key that exists and can never be used.
//
// The Material it returns belongs to the caller, which seals it, stores it
// and zeroes it; this package keeps no reference (Material's ownership note).
func (*Backend) CreateShare(
	ctx context.Context, req CreateShareRequest, transport Transport,
) (CreateShareResult, error) {
	empty := CreateShareResult{Material: nil, PublicKey: nil}

	_, err := descriptorFor(req.Suite)
	if err != nil {
		return empty, fmt.Errorf("cbmpc: keygen: %w", err)
	}

	// The access rule's own vks-core classification is left to propagate
	// untouched: it is a genuine vks-core boundary (accessrule.Validate is
	// the library's own check), and nothing here relabels it.
	err = req.Access.Validate(coreSignerIDs(req.Roster))
	if err != nil {
		return empty, fmt.Errorf("cbmpc: keygen: checking the access rule against the roster: %w", err)
	}

	// The domain error comes FIRST and the sentinel second, because that is
	// what an errors.Is search visits first: a two-verb fmt.Errorf is
	// traversed in the order the verbs were written, so
	// errors.Is(err, mpc.ErrAccessRuleInvalid) answers true for a rule that
	// really was supplied and refused -- the count that refused it is in that
	// error's own message. Written the other way round the pair still
	// satisfies errors.Is against both sentinels; only which one a search
	// visits first would change.
	err = mpc.ValidateSignable(req.Access)
	if err != nil {
		return empty, fmt.Errorf("cbmpc: keygen: %w: %w", err, ErrInvalidAccess)
	}

	job, err := newJob(req.Self, req.Roster, transport)
	if err != nil {
		return empty, fmt.Errorf("cbmpc: keygen: %w", err)
	}

	access := accessFrom(req.Access)

	tree, err := accessTree(access)
	if err != nil {
		return empty, fmt.Errorf("cbmpc: keygen: %w", err)
	}

	// The DKG quorum is the whole roster: every party contributes randomness to
	// the joint secret, so no proper subset of the parties ever knew it.
	keyBlob, _, err := cbmpc.ECDSAMPDKGAC(ctx, job, cbmpc.CurveSecp256k1, nil, tree, job.PartyNames)
	if err != nil {
		return empty, backendError(opKeygen, err)
	}

	// cb-mpc's own buffer, zeroized however this returns: encodeBlob COPIES it
	// into the framed material, and the public key is derived from it before
	// that. What the caller ends up owning is the copy.
	defer cbmpc.Zeroize(keyBlob)

	key, err := publicKeyOfSuite(req.Suite, keyBlob)
	if err != nil {
		return empty, err
	}

	return CreateShareResult{
		Material:  secretbuf.Wrap(encodeBlob(access, keyBlob)),
		PublicKey: key,
	}, nil
}

// SignDigests runs signing once per digest and returns signatures only to
// quorum[0]. Other parties return an empty slice and nil error on success;
// ErrSignatureRouting distinguishes an invalid receiver result. All parties
// must supply the same quorum in the same order.
//
// cb-mpc enforces the key material's access structure cryptographically. This
// adapter checks that the material belongs to the accepted manifests before
// sending any protocol message:
//   - The framing's untrusted access header must match req.Access from the
//     signed vault manifest.
//   - req.MaterialSuite, authenticated in the sealed material's AAD, must match
//     req.Suite from the account manifest. Framing carries no suite field.
//
// Either mismatch returns MANIFEST_MISMATCH. The access rule was validated
// against the roster at key generation; decodeBlob still validates its numeric
// header field. Material is borrowed, never retained or zeroed here.
func (*Backend) SignDigests(
	ctx context.Context,
	req SignDigestsRequest,
	material Material,
	transport Transport,
) ([]chain.Signature, error) {
	descriptor, err := descriptorFor(req.Suite)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: sign: %w", err)
	}

	err = sameSuite(req.MaterialSuite, req.Suite)
	if err != nil {
		return nil, err
	}

	header, keyBlob, err := decodeBlob(material.Bytes())
	if err != nil {
		return nil, fmt.Errorf("cbmpc: sign: %w", err)
	}

	access := accessFrom(req.Access)

	err = sameCeremony(header, access)
	if err != nil {
		return nil, err
	}

	if len(req.Requests) == 0 {
		return nil, fmt.Errorf("%w: signer %s was asked to sign nothing", ErrNoRequests, req.Self)
	}

	err = checkSigningRequests(descriptor, req.Requests)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: sign: %w", err)
	}

	job, err := newJob(req.Self, req.Quorum, transport)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: sign: %w", err)
	}

	err = validateQuorum(req.Quorum, req.Access)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: sign: %w", err)
	}

	// The tree still names every party, not just the online quorum: the
	// backend matches its leaves against the party set inside the key blob.
	tree, err := accessTree(access)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: sign: %w", err)
	}

	return runSigning(ctx, job, keyBlob, tree, req.Requests)
}

// sameSuite compares the suite the MATERIAL was sealed under against the one
// the account manifest declares.
//
// Both values are protocol constants, so both are echoed: an operator needs to
// know which two disagree. Neither comes from the blob header -- see
// SignDigests on where each does come from and why that is the stronger
// arrangement.
//
// It runs before the material is decoded at all. A share generated by one
// protocol and used under another either dies deep inside cb-mpc with no
// diagnosable cause or -- worse, for two suites on one curve -- succeeds and
// produces a signature no verifier of the account's DECLARED suite can check.
func sameSuite(material, declared protocol.Suite) error {
	if material == declared {
		return nil
	}

	return fmt.Errorf(
		"%w: the key material was sealed under suite %q and this ceremony runs suite %q",
		mpc.ErrManifestMismatch, material, declared)
}

// sameCeremony compares what the material's header claims about the access
// structure against what the signed vault manifest says.
//
// It is mpc.ErrManifestMismatch, which is attempt-terminal and never retried:
// material generated for a different party set is not material this ceremony
// may use, and nothing about that repairs itself.
func sameCeremony(header, want accessStructure) error {
	if sameAccess(header, want) {
		return nil
	}

	// Neither structure's NAMES are printed, and that is not squeamishness
	// about a party name: the header is attacker-writable, so its strings are
	// unbounded input, and an error message is a channel out of this process.
	// The shape of the disagreement is enough for an operator to act on and is
	// composed of numbers this adapter computed.
	return fmt.Errorf(
		"%w: the key material's access header does not name the access rule this ceremony was given: "+
			"the header has %d required and %d optional parties at threshold %d, "+
			"the rule has %d and %d at threshold %d",
		mpc.ErrManifestMismatch, len(header.required), len(header.optional), header.threshold,
		len(want.required), len(want.optional), want.threshold)
}

// runSigning executes one protocol run per request over an already-built job.
//
// The request list is a list because Bitcoin signs each input separately,
// and cb-mpc signs one message per run -- so the loop is
// here rather than in a caller that would have to rebuild the job each time.
//
// Every signature is numbered by the INDEX its request carried, never by its
// position in this loop. On Bitcoin those two differ the moment a caller signs
// a subset of a plan's inputs, and a mis-numbered signature spends the wrong
// input perfectly correctly.
func runSigning(
	ctx context.Context,
	job cbmpc.JobMP,
	keyBlob []byte,
	tree *cbmpc.AccessStructure,
	requests []chain.SigningRequest,
) ([]chain.Signature, error) {
	signatures := make([]chain.Signature, 0, len(requests))

	for _, request := range requests {
		sig, err := cbmpc.ECDSAMPSignAC(ctx, job, keyBlob, tree, request.Message, signatureReceiver)
		if err != nil {
			return nil, backendError(opSign, err)
		}

		if len(sig) == 0 {
			// This party is not the receiver. See SignDigests' own comment;
			// the two cases are told apart below rather than here, so a
			// receiver that got nothing cannot look like a non-receiver.
			continue
		}

		signatures = append(signatures, chain.Signature{Index: request.Index, Value: sig})
	}

	if job.Self == signatureReceiver && len(signatures) != len(requests) {
		return nil, fmt.Errorf("%w: the party the signatures are addressed to got %d of %d",
			ErrSignatureRouting, len(signatures), len(requests))
	}

	if job.Self != signatureReceiver && len(signatures) != 0 {
		return nil, fmt.Errorf("%w: quorum position %d got %d signatures and should have got none",
			ErrSignatureRouting, job.Self, len(signatures))
	}

	return signatures, nil
}

// PublicKey returns the account's public key in the encoding the suite's own
// key profile defines: an uncompressed SEC1 point for the secp256k1 suites.
// Every party's material yields the same key.
//
// The suite is a parameter rather than something read off the material,
// because the framing does not carry one (see the framing's own note): the
// caller passes what the account manifest declares. The key that comes back is
// checked against that suite's profile, so a build change that started
// emitting a different encoding fails here rather than in an address a manager
// reads.
//
// It is the ONE decode consumer with no access rule to compare against, and
// that is why the header's internal coherence is checked here rather than in
// decodeBlob. On the signing path a header that cannot describe any party set
// necessarily disagrees with the rule the manifest carries, so the useful fact
// is the DISAGREEMENT -- MANIFEST_MISMATCH -- and a coherence check running
// first would answer a bare INVALID_BLOB instead. Here there is no rule to
// disagree with: an incoherent header means the material is not what this
// adapter wrote, and INVALID_BLOB is the whole of the honest answer.
//
// The material is borrowed: it is neither zeroed nor retained here.
func (*Backend) PublicKey(_ context.Context, suite protocol.Suite, material Material) ([]byte, error) {
	_, err := descriptorFor(suite)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: public key: %w", err)
	}

	header, keyBlob, err := decodeBlob(material.Bytes())
	if err != nil {
		return nil, fmt.Errorf("cbmpc: public key: %w", err)
	}

	// The key blob would answer perfectly well without this, which is exactly
	// why it is here: material whose header cannot describe any party set is
	// material somebody rewrote, and a signer that read a public key out of it
	// would be deriving an address from a file it has just been shown not to
	// trust.
	err = validateThreshold(header)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: public key: %w: %w", ErrInvalidBlob, err)
	}

	return publicKeyOfSuite(suite, keyBlob)
}

// publicKeyOfSuite reads the account's public key out of cb-mpc's own key blob
// and checks it against the suite's profile.
//
// The profile call is not ceremony: it is what makes the encoding this
// function returns a statement about the SUITE rather than about whichever
// cb-mpc entry point happened to be called. A key that fails it is a key no
// verifier of this account could use, and returning it would put an
// underivable address in a signed attestation.
func publicKeyOfSuite(suite protocol.Suite, keyBlob []byte) ([]byte, error) {
	key, err := publicKeySEC1(keyBlob)
	if err != nil {
		return nil, err
	}

	profile, ok := keyprofile.For(suite)
	if !ok {
		// Unreachable through either caller -- both resolve the suite through
		// descriptorFor first -- and refused rather than skipped so that a
		// suite this build links but vks-core has no profile for cannot
		// silently produce an unchecked key.
		return nil, fmt.Errorf("cbmpc: public key: %w: suite %q has no key profile",
			mpc.ErrSuiteUnsupported, suite)
	}

	err = profile.ValidatePublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: public key: %w: not a well-formed key of suite %q: %w",
			ErrInvalidBlob, suite, err)
	}

	return key, nil
}

// publicKeySEC1 reads the account's public key out of cb-mpc's own key blob.
func publicKeySEC1(keyBlob []byte) ([]byte, error) {
	compressed, err := cbmpc.ECDSAMPGetPublicKeyCompressed(keyBlob)
	if err != nil {
		return nil, backendError(opPublicKey, err)
	}

	// cb-mpc only exposes the compressed encoding. Decompressing needs the
	// curve equation, so it goes through a secp256k1 implementation rather
	// than hand-rolled field arithmetic; ParsePubKey also rejects a point that
	// is not on the curve.
	point, err := secp256k1.ParsePubKey(compressed)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: public key: %w: not a point on secp256k1: %w", ErrInvalidBlob, err)
	}

	return point.SerializeUncompressed(), nil
}

// newJob maps a roster of signer ids onto cb-mpc's index-addressed job, and
// is where a signer id becomes a party name.
func newJob(
	self ids.SignerID, roster []ids.SignerID, transport Transport,
) (cbmpc.JobMP, error) {
	empty := cbmpc.JobMP{Self: 0, PartyNames: nil, Transport: nil}

	err := validateRoster(roster)
	if err != nil {
		return empty, err
	}

	selfIndex := slices.Index(roster, self)
	if selfIndex < 0 {
		return empty, fmt.Errorf("%w: signer %s is not one of the %d parties", ErrInvalidRoster, self, len(roster))
	}

	if transport == nil {
		return empty, fmt.Errorf("%w: no transport", ErrInvalidRoster)
	}

	names := make([]string, len(roster))
	for i, party := range roster {
		names[i] = ids.PartyName(party)
	}

	return cbmpc.JobMP{
		Self:       selfIndex,
		PartyNames: names,
		Transport:  &transportShim{roster: roster, inner: transport},
	}, nil
}

// validateRoster refuses a party list cb-mpc would take and misuse: it
// requires globally unique, stable names and forbids placeholders, so a
// duplicate or the nil id is caught here rather than inside the protocol.
func validateRoster(roster []ids.SignerID) error {
	if len(roster) == 0 {
		return fmt.Errorf("%w: no parties", ErrInvalidRoster)
	}

	seen := make(map[ids.SignerID]struct{}, len(roster))

	for _, party := range roster {
		if party.IsZero() {
			return fmt.Errorf("%w: the nil signer id is not a party", ErrInvalidRoster)
		}

		if _, duplicate := seen[party]; duplicate {
			return fmt.Errorf("%w: signer %s listed twice", ErrInvalidRoster, party)
		}

		seen[party] = struct{}{}
	}

	return nil
}

// validateQuorum checks membership in the rule's party set. Authorization to
// sign remains cb-mpc's cryptographic decision, not an adapter policy check.
func validateQuorum(quorum []ids.SignerID, rule accessrule.Rule) error {
	for _, party := range quorum {
		if !slices.Contains(rule.Required, party.UUID()) && !slices.Contains(rule.Optional, party.UUID()) {
			return fmt.Errorf("%w: signer %s", ErrNotAParty, party)
		}
	}

	return nil
}

// transportShim presents this repository's id-addressed Transport as the
// index-addressed one cb-mpc expects. Indices are positions in the roster of
// the running job.
type transportShim struct {
	roster []ids.SignerID
	inner  Transport
}

func (s *transportShim) Send(ctx context.Context, toParty int, msg []byte) error {
	id, err := s.id(toParty)
	if err != nil {
		return err
	}

	err = ctx.Err()
	if err != nil {
		return fmt.Errorf("cbmpc: send to %s: %w", id, err)
	}

	err = s.inner.Send(id, msg)
	if err != nil {
		return fmt.Errorf("cbmpc: send to %s: %w", id, err)
	}

	return nil
}

func (s *transportShim) Receive(ctx context.Context, fromParty int) ([]byte, error) {
	id, err := s.id(fromParty)
	if err != nil {
		return nil, err
	}

	err = ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("cbmpc: receive from %s: %w", id, err)
	}

	msg, err := s.inner.Receive(id)
	if err != nil {
		return nil, fmt.Errorf("cbmpc: receive from %s: %w", id, err)
	}

	return msg, nil
}

// ReceiveAll collects one message from each sender, in the order asked for.
func (s *transportShim) ReceiveAll(ctx context.Context, fromParties []int) ([][]byte, error) {
	msgs := make([][]byte, len(fromParties))

	for i, party := range fromParties {
		msg, err := s.Receive(ctx, party)
		if err != nil {
			return nil, err
		}

		msgs[i] = msg
	}

	return msgs, nil
}

// Close is a no-op: the Transport belongs to the caller, which opened it and
// closes it on its own terms.
func (*transportShim) Close() error {
	return nil
}

func (s *transportShim) id(index int) (ids.SignerID, error) {
	if index < 0 || index >= len(s.roster) {
		return ids.SignerID{}, fmt.Errorf("%w: party index %d outside [0, %d)", ErrInvalidRoster, index, len(s.roster))
	}

	return s.roster[index], nil
}

func coreSignerIDs(values []ids.SignerID) []accessrule.SignerID {
	result := make([]accessrule.SignerID, len(values))
	for index, value := range values {
		result[index] = value.UUID()
	}

	return result
}
