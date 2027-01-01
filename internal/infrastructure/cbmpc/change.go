package cbmpc

import (
	"context"
	"errors"
	"slices"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// ChangeAccess runs one party's side of a change of access: the account key's
// shares move from the parties of req.OldVersion to those of req.NewVersion
// and the public key stays the same.
//
// Every participant of the new version runs it, each with the same request
// but Self: the members of req.Quorum re-share their old shares, every other
// holder of the old version that stays passes its old share for the library's
// checks, and a holder new to the account passes nil. What the node relies
// on, and does not check, is that only the members of the quorum need to run
// at overlapping times, the others reading the messages addressed to them
// and sending nothing.
//
// Its own checks come first, in this order, and none of them needs the
// library: the suite is one this build links; both versions validate; the
// roster is the new version's participants ascending by id bytes; the quorum
// is strictly ascending, made of participants of both versions, and authorised
// by the old version's rule; Self is in the roster; old is present exactly
// when Self is a participant of the old version, and then its header names the
// old version's rule. A wrong share is mpc.ErrManifestMismatch.
//
// Every party is named artifacts.PartyName of its id, in the job and in both
// trees. After the run the library's session id must be 32 bytes and the new
// share present -- every job party is a holder of the new version, since the
// quorum is part of it -- and the public key and the share's own public part
// are read from the new share and checked against the suite's key profile.
// The library's buffer of the new share is zeroed once the material copies
// it.
//
// The old material is borrowed: it is neither zeroed nor retained here. The
// Material the result carries belongs to the caller, framed under the new
// version's rule. The library gate is held as CreateShare holds it.
func (b *Backend) ChangeAccess(
	ctx context.Context, req ChangeAccessRequest, old Material, transport Transport,
) (ChangeAccessResult, error) {
	empty := ChangeAccessResult{Material: nil, PublicKey: nil, OwnPublicShare: nil, LibrarySessionID: nil}

	_, scheme, err := descriptorFor(req.Suite)
	if err != nil {
		return empty, werr.Wrapf(err, "change of access")
	}

	shape, err := changeShapeOf(req)
	if err != nil {
		return empty, werr.Wrapf(err, "change of access")
	}

	job, err := b.newJob(req.Self, req.Roster, req.NewVersion, transport)
	if err != nil {
		return empty, werr.Wrapf(err, "change of access")
	}

	oldKeyBlob, err := oldShareOf(req, old, shape.oldAccess)
	if err != nil {
		return empty, werr.Wrapf(err, "change of access")
	}

	quorum := partyNames(coreSignerIDs(req.Quorum))

	release, err := b.hold(ctx)
	if err != nil {
		return empty, werr.Wrapf(ceremonyEnded(err), "change of access")
	}
	defer release()

	changed, err := scheme.changeAccess(ctx, job, oldKeyBlob, shape.oldTree, shape.newTree, quorum)
	if err != nil {
		return empty, backendError(opChangeAccess, err)
	}

	// The library's own buffer, zeroized however this returns: encodeBlob
	// COPIES it into the framed material.
	defer cbmpc.Zeroize(changed.keyBlob)

	return accessChanged(req, scheme, shape.newAccess, changed)
}

// changeShape is both versions of a change as the library takes them: the
// access structures the shares are framed under and the trees built of them.
type changeShape struct {
	oldAccess accessStructure
	newAccess accessStructure
	oldTree   *cbmpc.AccessStructure
	newTree   *cbmpc.AccessStructure
}

// changeShapeOf validates both versions of a change, checks the roster and
// the quorum against them, and translates them for the library.
func changeShapeOf(req ChangeAccessRequest) (changeShape, error) {
	var none changeShape

	oldAccess, err := accessFrom(req.OldVersion)
	if err != nil {
		return none, werr.Wrapf(err, "the old version")
	}

	newAccess, err := accessFrom(req.NewVersion)
	if err != nil {
		return none, werr.Wrapf(err, "the new version")
	}

	err = changeParties(req)
	if err != nil {
		return none, err
	}

	oldTree, err := accessTree(oldAccess)
	if err != nil {
		return none, werr.Wrapf(err, "the old version")
	}

	newTree, err := accessTree(newAccess)
	if err != nil {
		return none, werr.Wrapf(err, "the new version")
	}

	return changeShape{oldAccess: oldAccess, newAccess: newAccess, oldTree: oldTree, newTree: newTree}, nil
}

// changeParties checks the roster and the quorum of a change against both
// versions, which accessFrom has validated.
func changeParties(req ChangeAccessRequest) error {
	participants := req.NewVersion.ParticipantIDs()

	if !slices.Equal(coreSignerIDs(req.Roster), participants) {
		return werr.Wrapf(ErrInvalidRoster,
			"the roster of %d parties is not the new version's %d participants in ascending order",
			len(req.Roster), len(participants))
	}

	if len(req.Quorum) == 0 || !ids.StrictlyAscending(req.Quorum) {
		return werr.Wrapf(ErrInvalidRoster, "the quorum of %d signers is empty or not strictly ascending",
			len(req.Quorum))
	}

	previous := req.OldVersion.ParticipantIDs()

	for _, member := range req.Quorum {
		if !slices.Contains(previous, member.UUID()) || !slices.Contains(participants, member.UUID()) {
			return werr.Wrapf(ErrNotAParty, "quorum member %s is not a participant of both versions", member)
		}
	}

	if !req.OldVersion.AccessRule.Authorizes(coreSignerIDs(req.Quorum)) {
		return werr.Wrapf(ErrInvalidAccess, "the quorum of %d signers is not authorised by the old version's rule",
			len(req.Quorum))
	}

	return nil
}

// oldShareOf is the library's key blob of the old share this party passes:
// nil for a holder new to the account, the blob aliasing old for a holder of
// the old version, whose header must name that version's rule.
func oldShareOf(req ChangeAccessRequest, old Material, oldAccess accessStructure) ([]byte, error) {
	holds := slices.Contains(req.OldVersion.ParticipantIDs(), req.Self.UUID())

	if !holds {
		if old != nil {
			return nil, werr.Wrapf(mpc.ErrManifestMismatch,
				"signer %s is no holder of the old version and was handed a share of it", req.Self)
		}

		return nil, nil
	}

	if old == nil {
		return nil, werr.Wrapf(mpc.ErrManifestMismatch,
			"signer %s holds a share under the old version and was handed none", req.Self)
	}

	header, keyBlob, err := decodeBlob(old.Bytes())
	if err != nil {
		return nil, err
	}

	err = sameCeremony(header, oldAccess)
	if err != nil {
		return nil, err
	}

	return keyBlob, nil
}

// accessChanged is what a finished change of access hands the caller: the
// framed copy of the library's new key blob, the account's public key and the
// share's own public part, each checked against the suite's key profile, and
// a copy of the session id. The key blob stays the caller's to zeroize.
//
// A result that fails these checks is the library failing the run, and its
// error carries mpc.ErrLibraryFailed as the library's own failures do.
func accessChanged(
	req ChangeAccessRequest, scheme scheme, newAccess accessStructure, changed sessionShare,
) (ChangeAccessResult, error) {
	result, err := checkedChange(req, scheme, newAccess, changed)
	if err != nil {
		return result, werr.Wrap(errors.Join(mpc.ErrLibraryFailed, err))
	}

	return result, nil
}

// checkedChange is accessChanged's checks and copies.
func checkedChange(
	req ChangeAccessRequest, scheme scheme, newAccess accessStructure, changed sessionShare,
) (ChangeAccessResult, error) {
	empty := ChangeAccessResult{Material: nil, PublicKey: nil, OwnPublicShare: nil, LibrarySessionID: nil}
	keyBlob := changed.keyBlob

	session, err := librarySessionID(opChangeAccess, changed.sessionID)
	if err != nil {
		return empty, err
	}

	if len(keyBlob) == 0 {
		// Unreachable for a request that passed changeParties: every party
		// of the job is a leaf of the new tree, and the library hands an
		// empty blob only to a party that is not.
		return empty, werr.Wrapf(ErrBackendUnclassified,
			"change of access: the library returned no share to signer %s", req.Self)
	}

	key, err := publicKeyOfSuite(req.Suite, scheme, keyBlob)
	if err != nil {
		return empty, werr.Wrapf(err, "change of access")
	}

	own, err := ownPublicShareOfSuite(req.Suite, scheme, keyBlob)
	if err != nil {
		return empty, werr.Wrapf(err, "change of access")
	}

	return ChangeAccessResult{
		Material:         secret.WrapBuf(encodeBlob(newAccess, keyBlob)),
		PublicKey:        key,
		OwnPublicShare:   own,
		LibrarySessionID: session,
	}, nil
}

// ownPublicShareOfSuite reads the public part of this party's own share out of
// cb-mpc's key blob and checks it against the suite's profile.
func ownPublicShareOfSuite(suite protocol.Suite, scheme scheme, keyBlob []byte) ([]byte, error) {
	share, err := scheme.ownPublicShare(keyBlob)
	if err != nil {
		return nil, err
	}

	profile, err := profileOf(suite)
	if err != nil {
		return nil, werr.Wrapf(err, "own public share")
	}

	err = profile.ValidatePublicShare(share)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(ErrInvalidBlob, err),
			"own public share: not a well-formed share of suite %q", suite)
	}

	return share, nil
}
