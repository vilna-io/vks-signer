package transferservice

import (
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// spentEpochs are the proofs of a spent key epoch a frame names, each as the
// floor rule reads it, once every one of them is valid. A proof is valid
// when its canonical decodes as a certificate acceptance of the manifest's
// account by a participant of target, no earlier proof of the frame is by
// the same signer, and its signature verifies under the identity key the
// node holds for that signer in its own record of target
// (vault.HolderKeys). The hub chose the proofs, so nothing of them but what
// the node can place under that record counts: the first proof that fails
// is proof_invalid, and the frame is refused. A valid proof that raises no
// floor is no fault, and the node's own acceptance is a proof like any
// other.
//
// The signer's participation is judged on target's participants rather than
// on the key map, which holds the node's own key whatever its seat. The
// keys are read once, on the first proof that reaches its signature: a
// frame of proofs that do not decode, or name another account or signer,
// costs no signature check. A key the node cannot read is its own storage's
// failure, returned as an error and never answered as the hub's.
func spentEpochs(
	manifest artifacts.AccountManifest,
	target vault.Version,
	base *artifacts.AccountCertificate,
	proofs []pairing.SignedArtifact,
	self domainsigner.Identity,
) ([]account.SpentEpoch, transfer.Reason, error) {
	if len(proofs) == 0 {
		return nil, "", nil
	}

	keys := holderKeys{target: target, base: base, self: self, read: nil}
	read := make([]account.SpentEpoch, 0, len(proofs))
	seen := make(map[accessrule.SignerID]struct{}, len(proofs))

	for _, proof := range proofs {
		acceptance, placed := placedProof(proof, manifest, target, seen)
		if !placed {
			return nil, transfer.ReasonProofInvalid, nil
		}

		key, err := keys.of(acceptance.SignerID)
		if err != nil {
			return nil, "", err
		}

		verifyErr := acceptance.Verify(key)
		if verifyErr != nil {
			//nolint:nilerr // a proof whose signature fails is the hub's, refused.
			return nil, transfer.ReasonProofInvalid, nil
		}

		read = append(
			read,
			account.SpentEpoch{Signer: ids.SignerID(acceptance.SignerID), KeyEpoch: acceptance.KeyEpoch},
		)
	}

	return read, "", nil
}

// holderKeys are the identity keys of target's holders as the node records
// them, read on the first ask and kept for the rest of one judgement.
type holderKeys struct {
	target vault.Version
	base   *artifacts.AccountCertificate
	self   domainsigner.Identity
	read   map[accessrule.SignerID]identity.PublicKey
}

// of is signer's identity key. A participant the record holds no key of,
// and a record the node cannot read, are the node's own storage's failure.
func (k *holderKeys) of(signer accessrule.SignerID) (identity.PublicKey, error) {
	if k.read == nil {
		keys, err := vault.HolderKeys(k.target, k.base, k.self.SignerID, k.self.IdentityPublicKey)
		if err != nil {
			return nil, werr.Wrapf(err, "reading the identity keys of the target version")
		}

		k.read = keys
	}

	key, known := k.read[signer]
	if !known {
		return nil, werr.Wrapf(errorz.StorageFailure, "the target version records no key of a participant")
	}

	return key, nil
}

// placedProof is proof decoded, with its signature attached, when it is an
// acceptance of the manifest's account by a participant of target that no
// proof in seen is by; it adds the signer to seen. False for any other
// proof: the signature is not checked for it.
func placedProof(
	proof pairing.SignedArtifact,
	manifest artifacts.AccountManifest,
	target vault.Version,
	seen map[accessrule.SignerID]struct{},
) (*artifacts.CertificateAcceptance, bool) {
	acceptance, err := artifacts.DecodeCertificateAcceptance(proof.Canonical)
	if err != nil || acceptance.AccountID != manifest.AccountID {
		return nil, false
	}

	signer := acceptance.SignerID
	if _, seated := target.Manifest.SeatOf(signer); !seated {
		return nil, false
	}

	if _, repeated := seen[signer]; repeated {
		return nil, false
	}

	seen[signer] = struct{}{}
	acceptance.IdentitySignature = proof.IdentitySignature

	return acceptance, true
}

// authorizedBy reports, by target's access rule as the node stores it,
// whether a set of signers may sign for the account: the rule a signing set
// of proofs is judged by.
func authorizedBy(target vault.Version) func(signers []ids.SignerID) bool {
	return func(signers []ids.SignerID) bool {
		set := make([]accessrule.SignerID, 0, len(signers))
		for _, signer := range signers {
			set = append(set, signer.UUID())
		}

		return target.Manifest.AccessRule.Authorizes(set)
	}
}
