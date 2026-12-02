package hubclient

import (
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// decodeSignerNameStatus reads the Hub's verdict on the name this signer
// announced, folding a value outside the closed set into the unspecified one.
//
// One direction only, which is where this file differs from its sibling
// errorcode.go: the Hub judges a name and this signer never does, so there is
// no product value to encode and no table to keep honest in both directions.
// The completeness of the direction that does exist is held by the adapter's
// own test against pairing.SignerNameStatuses().
//
// Folding an unrecognized value is the deliberate opposite of decodeErrorCode,
// which refuses one. The difference is what the two vocabularies are for: a
// peer-error code names the ACTION its receiver must take, so a code with no
// action is a frame this signer cannot act on; a name status names nothing to
// do at all, and the plan fixes that no answer about a name may end a session.
// A Hub speaking a later contract must therefore be able to
// answer with a status this build has never heard of and still be understood
// as "nothing known about the name".
func decodeSignerNameStatus(wire relayv1.SignerNameStatus) pairing.SignerNameStatus {
	switch wire {
	case relayv1.SignerNameStatus_SIGNER_NAME_STATUS_ACCEPTED:
		return pairing.SignerNameAccepted
	case relayv1.SignerNameStatus_SIGNER_NAME_STATUS_CONFLICT:
		return pairing.SignerNameConflict
	case relayv1.SignerNameStatus_SIGNER_NAME_STATUS_UNSPECIFIED:
		return pairing.SignerNameUnspecified
	}

	return pairing.SignerNameUnspecified
}
