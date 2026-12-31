package transfer

import (
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// VerifiedProofs are a change frame's proofs of a spent key epoch as the node
// verified them under its own record of the manifest's version: the key
// epoch each signer's valid proof names, one per signer, and whether every
// proof listed verified. Only VerifyProofs makes one, so a judgement never
// reads a proof's claim the node did not verify.
type VerifiedProofs struct {
	listed  int
	invalid bool
	epochs  map[ids.SignerID]uint64
}

// ProofCheck is the node's verification of one proof: the signer and the key
// epoch a proof proves, and false for one that does not verify under the
// identity key the node's record of the manifest's version gives its signer,
// or is not an acceptance of the frame's account.
type ProofCheck func(proof pairing.SignedArtifact) (SpentEpoch, bool)

// VerifyProofs runs check over every proof the frame lists. A proof that
// does not verify, and a second proof of one signer, leave the proofs invalid;
// the valid ones still name their key epochs.
func VerifyProofs(listed []pairing.SignedArtifact, check ProofCheck) *VerifiedProofs {
	proofs := &VerifiedProofs{listed: len(listed), invalid: false, epochs: make(map[ids.SignerID]uint64, len(listed))}

	for _, proof := range listed {
		spent, valid := check(proof)
		if !valid {
			proofs.invalid = true

			continue
		}

		if _, seen := proofs.epochs[spent.Signer]; seen {
			proofs.invalid = true

			continue
		}

		proofs.epochs[spent.Signer] = spent.KeyEpoch
	}

	return proofs
}

// allValid reports whether every one of the listed proofs verified, one per
// signer, for proofs verified over that many.
func (p *VerifiedProofs) allValid(listed int) bool {
	return !p.invalid && p.listed == listed
}

// spent is the valid proofs as the floor rule reads them; none for nil.
func (p *VerifiedProofs) spent() []SpentEpoch {
	if p == nil {
		return nil
	}

	spent := make([]SpentEpoch, 0, len(p.epochs))
	for signer, keyEpoch := range p.epochs {
		spent = append(spent, SpentEpoch{Signer: signer, KeyEpoch: keyEpoch})
	}

	return spent
}
