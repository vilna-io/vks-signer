package mpc

import (
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
)

// MinSigningQuorum is the smallest quorum an account may be created under.
//
// Two, and not a number this repository is free to tune. cb-mpc-go's
// validateJobMP (pkg/mpc/types.go) refuses a job whose PartyNames holds fewer
// than two entries, and the signing job's party list is built from the quorum
// alone by cbmpc.newJob, so nothing between the two can pad it.
const MinSigningQuorum = 2

// ValidateSignable refuses an access rule whose smallest authorized quorum is
// a single signer.
//
// A rule authorizes ALL(Required) AND Threshold-of(Optional), so its smallest
// authorized set holds len(Required) + Threshold signers, and every rule whose
// count falls below MinSigningQuorum is refused here. That is both arithmetic
// shapes: Required empty with Threshold one, and a single required signer with
// no optional ones. Only the first can reach a manifest -- accessrule.Validate
// lets it through, while the second covers one participant and a manifest
// needs at least two -- and this function does not lean on that, because it is
// given a rule and not a participant set.
//
// An account created under the shape that does get through is born unusable:
// the DKG runs over the whole roster and succeeds, and then the first signing
// session dies inside cb-mpc-go's validateJobMP with an invalid parameter
// about job.PartyNames. The key exists, every signer holds a share of it, and
// no quorum can ever sign with it.
//
// The shape says something worse about the key than the backend says about the
// job. A vault whose smallest authorized quorum is one signer is one node can
// act for alone, which is the arrangement threshold MPC exists to prevent --
// so this is a rule about what this product may build, not a workaround for a
// particular cb-mpc build.
//
// It answers that one question. Duplicate membership, overlap between the two
// lists, coverage of the participant set and the range of the threshold are
// accessrule.Validate's, which is where they stay; a caller runs both.
func ValidateSignable(rule accessrule.Rule) error {
	quorum := len(rule.Required) + rule.Threshold
	if quorum < MinSigningQuorum {
		return werr.Wrapf(
			ErrAccessRuleInvalid,
			"the rule authorizes a quorum of %d, and a signing quorum needs at least %d signers",
			quorum,
			MinSigningQuorum,
		)
	}

	return nil
}
