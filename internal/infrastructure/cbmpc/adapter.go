package cbmpc

import (
	"context"
	"errors"
	"slices"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// signatureReceiver is the index, within the signing quorum, of the party the
// backend hands the finished signature to.
const signatureReceiver = 0

// Backend runs this signer's ceremonies on cb-mpc's multi-party protocols in
// their access-structure variants, and the read of a share's own public part
// beside them.
//
// Its one piece of state is the library gate (gate.go): every call into cb-mpc
// takes it, so no two library calls run at once. A backend is therefore one
// process's library, and the worker holds exactly one. The parties of an
// in-process test ceremony may share one or have one each, because a ceremony
// holds the gate only while it computes. Everything else a run needs travels
// in its request -- the suite, the roster, the rule, the material and the
// transport.
type Backend struct {
	gate    gate
	observe observer
}

// New returns the cb-mpc backend with its own library gate.
func New() *Backend {
	return &Backend{
		gate:    newGate(),
		observe: observer{waiting: nil, held: nil, released: nil},
	}
}

// CreateShare runs distributed key generation for one party and returns that
// party's share of the account key, plus the account's public key.
//
// Every member of the roster must run it concurrently, and every member must
// pass the same roster IN THE SAME ORDER: cb-mpc addresses parties by their
// position in it. The name each party is told is the seat its signer holds in
// the vault version, and the access tree's leaves are those same seats,
// because cb-mpc requires the two to agree. The share is bound to the seat,
// which is what lets a later holder of the seat sign with it.
//
// The suite is checked FIRST, before the version, the roster or the
// transport: this build either implements the protocol the account manifest
// names or it does not, and a signer that discovered that after opening a job
// would have its peers waiting for messages that are never coming.
//
// The version is then validated before any seat is read from it, and its rule
// is checked twice more. mpc.ValidateSignable refuses a rule whose smallest
// authorized quorum is a single signer, which vks-core accepts and which would
// otherwise complete a DKG and fail at the first signature -- leaving an
// account key that exists and can never be used. After every roster member
// has been given its seat, vks-core checks the rule against the roster, so a
// roster that leaves out a party of the version fails here rather than inside
// the protocol.
//
// The Material it returns belongs to the caller, which seals it, stores it
// and zeroes it; this package keeps no reference (Material's ownership note).
//
// It takes the library gate after its own checks, just before the protocol
// starts, and gives it back on return; while it waits for a peer, its
// transport gives the gate up (gate.go), so no other library call runs beside
// one of its computing steps and none waits for its peers.
func (b *Backend) CreateShare(
	ctx context.Context, req CreateShareRequest, transport Transport,
) (CreateShareResult, error) {
	empty := CreateShareResult{Material: nil, PublicKey: nil, LibrarySessionID: nil}

	_, err := descriptorFor(req.Suite)
	if err != nil {
		return empty, werr.Wrapf(err, "keygen")
	}

	access, err := accessFrom(req.Version)
	if err != nil {
		return empty, werr.Wrapf(err, "keygen")
	}

	// The domain error comes FIRST and the sentinel second, because that is
	// what an errors.Is search visits first: errors.Join is traversed in
	// argument order, so
	// errors.Is(err, mpc.ErrAccessRuleInvalid) answers true for a rule that
	// really was supplied and refused -- the count that refused it is in that
	// error's own message. Written the other way round the pair still
	// satisfies errors.Is against both sentinels; only which one a search
	// visits first would change.
	err = mpc.ValidateSignable(req.Version.AccessRule)
	if err != nil {
		return empty, werr.Wrapf(errors.Join(err, ErrInvalidAccess), "keygen")
	}

	job, err := b.newJob(req.Self, req.Roster, req.Version, transport)
	if err != nil {
		return empty, werr.Wrapf(err, "keygen")
	}

	// The access rule's own vks-core classification is left to propagate
	// untouched: it is a genuine vks-core boundary (accessrule.Validate is
	// the library's own check), and nothing here relabels it.
	err = req.Version.AccessRule.Validate(coreSignerIDs(req.Roster))
	if err != nil {
		return empty, werr.Wrapf(err, "keygen: checking the access rule against the roster")
	}

	tree, err := accessTree(access)
	if err != nil {
		return empty, werr.Wrapf(err, "keygen")
	}

	// The gate is taken only now, after every check that needs no library: a
	// refused request answers with its refusal whatever the context says.
	release, err := b.hold(ctx)
	if err != nil {
		return empty, werr.Wrapf(ceremonyEnded(err), "keygen")
	}
	defer release()

	// The DKG quorum is the whole roster: every party contributes randomness to
	// the joint secret, so no proper subset of the parties ever knew it.
	keyBlob, sessionID, err := cbmpc.ECDSAMPDKGAC(ctx, job, cbmpc.CurveSecp256k1, nil, tree, job.PartyNames)
	if err != nil {
		return empty, backendError(opKeygen, err)
	}

	// cb-mpc's own buffer, zeroized however this returns: encodeBlob COPIES it
	// into the framed material, and the public key is derived from it before
	// that. What the caller ends up owning is the copy.
	defer cbmpc.Zeroize(keyBlob)

	return keyGenerated(req.Suite, access, keyBlob, sessionID)
}

// keyGenerated is what a finished key generation hands the caller: the framed
// copy of the library's key blob, the account's public key in the encoding of
// suite's profile, and a copy of the session id the library returned. The key
// blob stays the caller's to zeroize.
func keyGenerated(
	suite protocol.Suite, access accessStructure, keyBlob, sessionID []byte,
) (CreateShareResult, error) {
	session, err := librarySessionID(sessionID)
	if err != nil {
		return CreateShareResult{Material: nil, PublicKey: nil, LibrarySessionID: nil}, err
	}

	key, err := publicKeyOfSuite(suite, keyBlob)
	if err != nil {
		return CreateShareResult{Material: nil, PublicKey: nil, LibrarySessionID: nil}, err
	}

	return CreateShareResult{
		Material:         secret.WrapBuf(encodeBlob(access, keyBlob)),
		PublicKey:        key,
		LibrarySessionID: session,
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
//   - The framing's untrusted access header must match the seat rule of
//     req.Version, the signed vault version the account's key belongs to.
//   - req.MaterialSuite, authenticated in the sealed material's AAD, must match
//     req.Suite from the account manifest. Framing carries no suite field.
//
// Either mismatch returns MANIFEST_MISMATCH. The access rule was validated
// against the roster at key generation; decodeBlob still validates its numeric
// header field. Material is borrowed, never retained or zeroed here.
//
// The quorum is used in the order given, not sorted: every member is handed
// the same list by the Hub, and each party's position in it is its index in
// the protocol. Each member is named by the seat it holds in req.Version.
//
// It holds the library gate as CreateShare does: while it computes, not
// while it waits for a peer.
func (b *Backend) SignDigests(
	ctx context.Context,
	req SignDigestsRequest,
	material Material,
	transport Transport,
) ([]chain.Signature, error) {
	descriptor, err := descriptorFor(req.Suite)
	if err != nil {
		return nil, werr.Wrapf(err, "sign")
	}

	err = sameSuite(req.MaterialSuite, req.Suite)
	if err != nil {
		return nil, err
	}

	access, keyBlob, err := ceremonyOf(material, req.Version)
	if err != nil {
		return nil, werr.Wrapf(err, "sign")
	}

	if len(req.Requests) == 0 {
		return nil, werr.Wrapf(ErrNoRequests, "signer %s was asked to sign nothing", req.Self)
	}

	err = checkSigningRequests(descriptor, req.Requests)
	if err != nil {
		return nil, werr.Wrapf(err, "sign")
	}

	err = validateQuorum(req.Quorum, req.Version)
	if err != nil {
		return nil, werr.Wrapf(err, "sign")
	}

	job, err := b.newJob(req.Self, req.Quorum, req.Version, transport)
	if err != nil {
		return nil, werr.Wrapf(err, "sign")
	}

	// The tree still names every party, not just the online quorum: the
	// backend matches its leaves against the party set inside the key blob.
	tree, err := accessTree(access)
	if err != nil {
		return nil, werr.Wrapf(err, "sign")
	}

	// Taken after every check that needs no library, as in CreateShare.
	release, err := b.hold(ctx)
	if err != nil {
		return nil, werr.Wrapf(ceremonyEnded(err), "sign")
	}
	defer release()

	return runSigning(ctx, job, keyBlob, tree, req.Requests)
}

// ceremonyEnded classifies a ceremony whose context ended while it waited for
// the library gate. It is the outcome of a context ending inside the protocol,
// ErrTransport with the context's error kept in the chain (ErrTransport's
// note), so a caller cannot tell where in the run the lease ran out.
func ceremonyEnded(err error) error { return werr.Wrap(errors.Join(ErrTransport, err)) }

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

	return werr.Wrapf(
		mpc.ErrManifestMismatch,
		"the key material was sealed under suite %q and this ceremony runs suite %q",
		material,
		declared,
	)
}

// ceremonyOf reads borrowed material and checks it belongs to version: its
// header must name the version's seat rule. It returns that access structure
// and the key blob, which aliases the material (decodeBlob's note). Its errors
// carry no operation label: the caller names its own.
func ceremonyOf(material Material, version artifacts.VaultManifest) (accessStructure, []byte, error) {
	none := accessStructure{required: nil, optional: nil, threshold: 0}

	header, keyBlob, err := decodeBlob(material.Bytes())
	if err != nil {
		return none, nil, err
	}

	access, err := accessFrom(version)
	if err != nil {
		return none, nil, err
	}

	err = sameCeremony(header, access)
	if err != nil {
		return none, nil, err
	}

	return access, keyBlob, nil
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
	return werr.Wrapf(
		mpc.ErrManifestMismatch,
		"the key material's access header does not name the access rule this ceremony was given: "+
			"the header has %d required and %d optional parties at threshold %d, the rule has %d and %d at threshold %d",
		len(header.required),
		len(header.optional),
		header.threshold,
		len(want.required),
		len(want.optional),
		want.threshold,
	)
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
		return nil, werr.Wrapf(
			ErrSignatureRouting,
			"the party the signatures are addressed to got %d of %d",
			len(signatures),
			len(requests),
		)
	}

	if job.Self != signatureReceiver && len(signatures) != 0 {
		return nil, werr.Wrapf(
			ErrSignatureRouting,
			"quorum position %d got %d signatures and should have got none",
			job.Self,
			len(signatures),
		)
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
// The material is borrowed: it is neither zeroed nor retained here. It holds
// the library gate for the library calls, after its own checks.
func (b *Backend) PublicKey(ctx context.Context, suite protocol.Suite, material Material) ([]byte, error) {
	_, err := descriptorFor(suite)
	if err != nil {
		return nil, werr.Wrapf(err, "public key")
	}

	header, keyBlob, err := decodeBlob(material.Bytes())
	if err != nil {
		return nil, werr.Wrapf(err, "public key")
	}

	// The key blob would answer perfectly well without this, which is exactly
	// why it is here: material whose header cannot describe any party set is
	// material somebody rewrote, and a signer that read a public key out of it
	// would be deriving an address from a file it has just been shown not to
	// trust.
	err = validateThreshold(header)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(ErrInvalidBlob, err), "public key")
	}

	release, err := b.hold(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "public key")
	}
	defer release()

	return publicKeyOfSuite(suite, keyBlob)
}

// ownPublicShareLen is the length of a share's own public part: a SEC1
// compressed secp256k1 point.
const ownPublicShareLen = 33

// librarySessionIDLen is the length of the session id the library returns for
// a key generation: a SHA-256 value.
const librarySessionIDLen = 32

// librarySessionID checks the session id a key generation returned and copies
// it. The id is the library's output, the same at every party of the run; a
// key attestation carries it, and one of another length names no run a
// verifier accepts.
func librarySessionID(sessionID []byte) ([]byte, error) {
	if len(sessionID) != librarySessionIDLen {
		return nil, werr.Wrapf(ErrBackendUnclassified,
			"keygen: the library returned a session id of %d bytes, want %d", len(sessionID), librarySessionIDLen)
	}

	return slices.Clone(sessionID), nil
}

// OwnPublicShare returns the public part of this signer's own share: a
// 33-byte compressed point. The material is borrowed, never zeroed.
func (b *Backend) OwnPublicShare(ctx context.Context, material Material) ([]byte, error) {
	_, keyBlob, err := decodeBlob(material.Bytes())
	if err != nil {
		return nil, werr.Wrapf(err, "own public share")
	}

	share, err := heldCall(ctx, b, func() ([]byte, error) {
		share, callErr := cbmpc.ECDSAMPGetPublicShareCompressed(keyBlob)
		if callErr != nil {
			return nil, backendError(opOwnPublicShare, callErr)
		}

		return share, nil
	})
	if err != nil {
		return nil, werr.Wrapf(err, "own public share")
	}

	if len(share) != ownPublicShareLen {
		return nil, werr.Wrapf(ErrBackendUnclassified,
			"own public share: the library returned %d bytes, want %d", len(share), ownPublicShareLen)
	}

	return share, nil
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
		return nil, werr.Wrapf(mpc.ErrSuiteUnsupported, "public key: suite %q has no key profile", suite)
	}

	err = profile.ValidatePublicKey(key)
	if err != nil {
		return nil, werr.Wrapf(
			errors.Join(ErrInvalidBlob, err),
			"public key: not a well-formed key of suite %q",
			suite,
		)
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
		return nil, werr.Wrapf(errors.Join(ErrInvalidBlob, err), "public key: not a point on secp256k1")
	}

	return point.SerializeUncompressed(), nil
}

// newJob maps a roster of signer ids onto cb-mpc's index-addressed job, and
// is where a signer id becomes a party name: the seat it holds in version.
//
// The version is validated before a seat is read from it, and a roster member
// the version does not seat is refused rather than given a name of its own:
// the shares of this vault are bound to its seats, and a party called
// anything else is a party no share belongs to.
func (b *Backend) newJob(
	self ids.SignerID, roster []ids.SignerID, version artifacts.VaultManifest, transport Transport,
) (cbmpc.JobMP, error) {
	empty := cbmpc.JobMP{Self: 0, PartyNames: nil, Transport: nil}

	err := validVersion(version)
	if err != nil {
		return empty, err
	}

	err = validateRoster(roster)
	if err != nil {
		return empty, err
	}

	selfIndex := slices.Index(roster, self)
	if selfIndex < 0 {
		return empty, werr.Wrapf(ErrInvalidRoster, "signer %s is not one of the %d parties", self, len(roster))
	}

	if transport == nil {
		return empty, werr.Wrapf(ErrInvalidRoster, "no transport")
	}

	names := make([]string, len(roster))

	for i, party := range roster {
		seat, seated := version.SeatOf(party.UUID())
		if !seated {
			return empty, werr.Wrapf(ErrInvalidRoster, "signer %s holds no seat in this vault version", party)
		}

		names[i] = seat
	}

	return cbmpc.JobMP{
		Self:       selfIndex,
		PartyNames: names,
		Transport:  &transportShim{roster: roster, inner: transport, backend: b},
	}, nil
}

// validateRoster refuses a party list cb-mpc would take and misuse: it
// requires globally unique, stable names and forbids placeholders, so a
// duplicate or the nil id is caught here rather than inside the protocol.
func validateRoster(roster []ids.SignerID) error {
	if len(roster) == 0 {
		return werr.Wrapf(ErrInvalidRoster, "no parties")
	}

	seen := make(map[ids.SignerID]struct{}, len(roster))

	for _, party := range roster {
		if party.IsZero() {
			return werr.Wrapf(ErrInvalidRoster, "the nil signer id is not a party")
		}

		if _, duplicate := seen[party]; duplicate {
			return werr.Wrapf(ErrInvalidRoster, "signer %s listed twice", party)
		}

		seen[party] = struct{}{}
	}

	return nil
}

// validateQuorum checks that every quorum member is a participant of the
// vault version, and so holds one of its seats: a valid version covers every
// participant by its rule and seats every one of them. Authorization to sign
// remains cb-mpc's cryptographic decision, not an adapter policy check.
func validateQuorum(quorum []ids.SignerID, version artifacts.VaultManifest) error {
	participants := version.ParticipantIDs()

	for _, party := range quorum {
		if !slices.Contains(participants, party.UUID()) {
			return werr.Wrapf(ErrNotAParty, "signer %s is not a participant of this vault version", party)
		}
	}

	return nil
}

// transportShim presents this repository's id-addressed Transport as the
// index-addressed one cb-mpc expects. Indices are positions in the roster of
// the running job.
//
// It is also where a ceremony lets go of the library gate: the library calls
// Send and Receive from inside a ceremony that holds the gate, and both give
// it up around the inner transport call and take it again before returning
// (gate.go). The checks before the inner call run under the gate.
type transportShim struct {
	roster  []ids.SignerID
	inner   Transport
	backend *Backend
}

func (s *transportShim) Send(ctx context.Context, toParty int, msg []byte) error {
	id, err := s.id(toParty)
	if err != nil {
		return err
	}

	err = ctx.Err()
	if err != nil {
		return werr.Wrapf(err, "send to %s", id)
	}

	s.released(ctx, func() { err = s.inner.Send(id, msg) })

	if err != nil {
		return werr.Wrapf(err, "send to %s", id)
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
		return nil, werr.Wrapf(err, "receive from %s", id)
	}

	var msg []byte

	s.released(ctx, func() { msg, err = s.inner.Receive(id) })

	if err != nil {
		return nil, werr.Wrapf(err, "receive from %s", id)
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

// released runs one inner transport call without the library gate. The gate
// is taken again in a deferred call, so that it is held again before anything
// else happens -- a panic in the inner transport included, which the library
// recovers into a network error and goes on computing after.
func (s *transportShim) released(ctx context.Context, call func()) {
	s.backend.yield(ctx)
	defer s.backend.resume(ctx)

	call()
}

func (s *transportShim) id(index int) (ids.SignerID, error) {
	if index < 0 || index >= len(s.roster) {
		return ids.SignerID{}, werr.Wrapf(ErrInvalidRoster, "party index %d outside [0, %d)", index, len(s.roster))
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
