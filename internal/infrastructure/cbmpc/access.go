package cbmpc

import (
	"fmt"
	"slices"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// accessStructure is an access rule in the vocabulary cb-mpc speaks: party
// NAMES rather than signer ids, because the library binds protocol
// authorization state to the name and requires the access tree's leaves to be
// the job's party names exactly.
//
// It is unexported and it stays that way. accessrule.Rule is what this
// signer's ceremonies are described in -- it is what a manifest carries, what
// vks-core validates and what the whole repository can spell; this type is the
// translation of one, and a second spelling of an access structure crossing a
// package boundary is how two of them start to disagree.
type accessStructure struct {
	required  []string
	optional  []string
	threshold int
}

// accessFrom translates a manifest rule into canonical cb-mpc access entries.
// Party names are derived from signer identifiers, matching manifest validation
// without a separate name-mapping table.
func accessFrom(rule accessrule.Rule) accessStructure {
	return canonicalAccess(accessStructure{
		required:  partyNames(rule.Required),
		optional:  partyNames(rule.Optional),
		threshold: rule.Threshold,
	})
}

func partyNames(signers []accessrule.SignerID) []string {
	names := make([]string, len(signers))
	for i, id := range signers {
		names[i] = ids.PartyName(ids.SignerIDFromUUID(id))
	}

	return names
}

// canonicalAccess sorts both lists so that every party builds the same tree
// out of the same membership, whatever order the caller listed them in. The
// backend names its internal nodes by traversal order, and those names have to
// agree across parties and between the DKG and every later signature.
//
// It is also what makes the comparison in Backend.SignDigests a comparison of
// STRUCTURES rather than of orderings.
func canonicalAccess(access accessStructure) accessStructure {
	required := slices.Clone(access.required)
	optional := slices.Clone(access.optional)
	slices.Sort(required)
	slices.Sort(optional)

	return accessStructure{required: required, optional: optional, threshold: access.threshold}
}

// sameAccess reports whether two canonicalised structures describe the same
// party set under the same threshold.
func sameAccess(a, b accessStructure) bool {
	return a.threshold == b.threshold &&
		slices.Equal(a.required, b.required) &&
		slices.Equal(a.optional, b.optional)
}

// accessTree translates two lists and a threshold into cb-mpc's node tree: an
// AND over every required party plus, when there are optional parties, one
// threshold node over them.
func accessTree(access accessStructure) (*cbmpc.AccessStructure, error) {
	// One leaf per party, plus the threshold node over the optional ones and
	// the AND node at the root.
	const internalNodes = 2

	nodes := make([]cbmpc.AccessStructureNode, 0, len(access.required)+len(access.optional)+internalNodes)
	required := make([]int, 0, len(access.required)+1)

	for _, party := range access.required {
		nodes = append(nodes, leafNode(party))
		required = append(required, len(nodes)-1)
	}

	if len(access.optional) > 0 {
		optional := make([]int, 0, len(access.optional))

		for _, party := range access.optional {
			nodes = append(nodes, leafNode(party))
			optional = append(optional, len(nodes)-1)
		}

		nodes = append(nodes, cbmpc.AccessStructureNode{
			Type:       cbmpc.AccessNodeThreshold,
			LeafName:   "",
			ThresholdK: access.threshold,
			Children:   optional,
		})
		required = append(required, len(nodes)-1)
	}

	if len(required) == 0 {
		return nil, fmt.Errorf("%w: no parties", ErrInvalidAccess)
	}

	nodes = append(nodes, cbmpc.AccessStructureNode{
		Type:       cbmpc.AccessNodeAnd,
		LeafName:   "",
		ThresholdK: 0,
		Children:   required,
	})

	return &cbmpc.AccessStructure{Nodes: nodes, Root: len(nodes) - 1}, nil
}

func leafNode(party string) cbmpc.AccessStructureNode {
	return cbmpc.AccessStructureNode{
		Type:       cbmpc.AccessNodeLeaf,
		LeafName:   party,
		ThresholdK: 0,
		Children:   nil,
	}
}

// validateThreshold checks untrusted framing read by PublicKey. Manifest rules
// are already validated by vks-core. Signing instead compares the framing with
// the accepted manifest, reporting a mismatch before running the protocol.
func validateThreshold(access accessStructure) error {
	if len(access.optional) == 0 {
		if access.threshold != 0 {
			return fmt.Errorf("%w: threshold %d with no optional parties", ErrInvalidAccess, access.threshold)
		}

		return nil
	}

	if access.threshold < 1 || access.threshold > len(access.optional) {
		return fmt.Errorf("%w: threshold %d outside [1, %d]",
			ErrInvalidAccess, access.threshold, len(access.optional))
	}

	return nil
}
