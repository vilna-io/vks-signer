package transferservice

import (
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// verifyProofs verifies the frame's proofs of a spent key epoch under the
// node's own record of the manifest's version, the node's current final
// version: a proof verifies when its canonical decodes as a certificate
// acceptance of the manifest's account by a participant of that version and
// its signature verifies under the identity key the record holds for that
// signer (vault.HolderKeys). The keys are read here, when a judgement asked
// for the proofs, and not before. A record whose keys the node cannot read,
// or that holds no key of one of its participants, is the node's own
// failure and returns an error; it is never a proof the hub got wrong.
func verifyProofs(input transfer.ChangeInput, self domainsigner.Identity) (*transfer.VerifiedProofs, error) {
	if input.Current == nil || input.Frame.Decoded == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "the proofs were asked for without their vault version")
	}

	keys, err := vault.HolderKeys(*input.Current, input.Base, self.SignerID, self.IdentityPublicKey)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the identity keys of the change's vault version")
	}

	checker := proofChecker{version: *input.Current, manifest: *input.Frame.Decoded, keys: keys, unread: nil}

	verified := transfer.VerifyProofs(input.Frame.Proofs, checker.check)
	if checker.unread != nil {
		return nil, checker.unread
	}

	return verified, nil
}

// proofChecker verifies one proof at a time under the keys of the version,
// and keeps the node's own failure to find a participant's key.
type proofChecker struct {
	version  vault.Version
	manifest artifacts.AccountManifest
	keys     map[accessrule.SignerID]identity.PublicKey
	unread   error
}

// check is the node's verification of one proof (transfer.ProofCheck).
func (c *proofChecker) check(proof pairing.SignedArtifact) (transfer.SpentEpoch, bool) {
	var none transfer.SpentEpoch

	acceptance, err := artifacts.DecodeCertificateAcceptance(proof.Canonical)
	if err != nil || acceptance.AccountID != c.manifest.AccountID {
		return none, false
	}

	if _, seated := c.version.Manifest.SeatOf(acceptance.SignerID); !seated {
		return none, false
	}

	key, known := c.keys[acceptance.SignerID]
	if !known {
		c.unread = werr.Wrapf(errorz.StorageFailure, "the change's vault version records no key of a participant")

		return none, false
	}

	acceptance.IdentitySignature = proof.IdentitySignature
	if acceptance.Verify(key) != nil {
		return none, false
	}

	return transfer.SpentEpoch{Signer: ids.SignerID(acceptance.SignerID), KeyEpoch: acceptance.KeyEpoch}, true
}
