package cbmpc

import (
	"context"
	"errors"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gokern/werr/v2"
)

// scheme is the set of library calls the adapter makes for one suite: key
// generation, signing, change of access and the two reads of a key blob's
// public parts. descriptorFor resolves a suite to its scheme, so an entry
// point names the calls of the suite it was asked to run and never a
// library function of its own choosing.
//
// The library's errors are returned as they come; the adapter maps them with
// backendError, which needs to know which call reported them.
type scheme interface {
	// dkg generates a key under tree with every party of job contributing.
	dkg(ctx context.Context, job cbmpc.JobMP, tree *cbmpc.AccessStructure, names []string) (sessionShare, error)
	// sign signs one message with keyBlob under tree; only the receiver gets
	// the signature.
	sign(ctx context.Context, job cbmpc.JobMP, keyBlob []byte, tree *cbmpc.AccessStructure, msg []byte) ([]byte, error)
	// changeAccess moves a key from oldTree to newTree: the parties named in
	// quorum re-share their old key blobs, every leaf of newTree receives a
	// new one. old is nil for a party that is no leaf of oldTree.
	changeAccess(
		ctx context.Context, job cbmpc.JobMP, old []byte, oldTree, newTree *cbmpc.AccessStructure, quorum []string,
	) (sessionShare, error)
	// publicKey reads the account's public key out of a key blob, in the
	// encoding of the suite's key profile.
	publicKey(keyBlob []byte) ([]byte, error)
	// ownPublicShare reads the public part of this party's own share out of
	// a key blob, in the share encoding of the suite's key profile.
	ownPublicShare(keyBlob []byte) ([]byte, error)
}

// sessionShare is what a run that makes a share leaves this party: the
// library's key blob, which the caller zeroizes, and the session id the
// library returned, the same at every party of the run.
//
// Its fields are unexported and it is never printed: fmt would render the key
// blob's bytes (Blob's note).
type sessionShare struct {
	keyBlob   []byte
	sessionID []byte
}

// ecdsaSecp256k1 is cb-mpc's multi-party ECDSA in its access-structure
// variant on secp256k1: the one scheme this build links, and the one the
// library binds a change of access for.
type ecdsaSecp256k1 struct{}

func (ecdsaSecp256k1) dkg(
	ctx context.Context, job cbmpc.JobMP, tree *cbmpc.AccessStructure, names []string,
) (sessionShare, error) {
	// The session id is the library's output only: it takes none in.
	keyBlob, sessionID, err := cbmpc.ECDSAMPDKGAC(ctx, job, cbmpc.CurveSecp256k1, nil, tree, names)

	//nolint:wrapcheck // mapped by backendError.
	return sessionShare{keyBlob: keyBlob, sessionID: sessionID}, err
}

func (ecdsaSecp256k1) sign(
	ctx context.Context, job cbmpc.JobMP, keyBlob []byte, tree *cbmpc.AccessStructure, msg []byte,
) ([]byte, error) {
	//nolint:wrapcheck // mapped by backendError.
	return cbmpc.ECDSAMPSignAC(ctx, job, keyBlob, tree, msg, signatureReceiver)
}

func (ecdsaSecp256k1) changeAccess(
	ctx context.Context, job cbmpc.JobMP, old []byte, oldTree, newTree *cbmpc.AccessStructure, quorum []string,
) (sessionShare, error) {
	keyBlob, sessionID, err := cbmpc.ECDSAMPChangeAC(ctx, job, cbmpc.CurveSecp256k1, old, oldTree, newTree, quorum)

	//nolint:wrapcheck // mapped by backendError.
	return sessionShare{keyBlob: keyBlob, sessionID: sessionID}, err
}

// publicKey returns the uncompressed SEC1 point the secp256k1 profile
// encodes an account key in.
func (ecdsaSecp256k1) publicKey(keyBlob []byte) ([]byte, error) {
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

// ownPublicShare returns the compressed SEC1 point the secp256k1 profile
// encodes a share's public part in, as the library returns it.
func (ecdsaSecp256k1) ownPublicShare(keyBlob []byte) ([]byte, error) {
	share, err := cbmpc.ECDSAMPGetPublicShareCompressed(keyBlob)
	if err != nil {
		return nil, backendError(opOwnPublicShare, err)
	}

	return share, nil
}
