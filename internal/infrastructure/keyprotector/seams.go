package keyprotector

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// SignDKGAttestationForTest is exposed to tests in other packages and to
// nothing else.
//
// A node reports a generated key with a KeyAttestation and signs no
// DKGAttestation. Accounts whose certificate carries DKGAttestations are
// still read, so a test that builds such an account for an existing-data
// path needs each participant's DKGAttestation signed with its custodian's
// identity key. It is a function rather than a method so that no
// consumer-owned interface can name it: a production caller holds an
// Attestor, never this.
//
// The signer id and the identity key the attestation carries are this
// custodian's own; the other fields are value's.
func SignDKGAttestationForTest(
	ctx context.Context, custodian *SignerCustodian, value artifacts.DKGAttestation,
) (*artifacts.DKGAttestation, error) {
	if custodian == nil || custodian.keys == nil {
		return nil, closedError()
	}

	value.SignerID = custodian.metadata.SignerID.UUID()

	var signed *artifacts.DKGAttestation

	err := custodian.keys.withIdentity(ctx, func(private identity.PrivateKey) error {
		attestation, err := artifacts.NewDKGAttestation(private, value)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.BackendFailure, err), "signing own DKG attestation")
		}

		signed = attestation

		return nil
	})
	if err != nil {
		return nil, err
	}

	return signed, nil
}
