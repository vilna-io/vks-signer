package cbmpc

import (
	"errors"
	"slices"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
)

// accessStructure is an access rule in the vocabulary cb-mpc speaks: party
// NAMES rather than signer ids, because the library binds protocol
// authorization state to the name and requires the access tree's leaves to be
// the job's party names exactly.
//
// The names are vault seats. A seat is the position a share of the key is
// bound to, and it outlives the signer holding it: when a vault version hands
// a seat to a new signer, the share made for that seat is still named by it.
// In a layout-1 vault the seat of a signer is "urn:vks:signer:" followed by
// its id, which is the name every party of such a vault has always had.
//
// It is unexported and it stays that way. The vault manifest is what this
// signer's ceremonies are described in -- it is what managers accept, what
// vks-core validates and what the whole repository can spell; this type is the
// translation of one, and a second spelling of an access structure crossing a
// package boundary is how two of them start to disagree.
type accessStructure struct {
	required  []string
	optional  []string
	threshold int
}

// accessFrom translates a vault version's access rule into canonical cb-mpc
// access entries named by seat.
//
// The version is validated first, and nothing is read from it before that
// succeeds: a seat is only meaningful in a version that passed Validate, and
// an invalid one can give two parties one seat or carry a seat its hash does
// not cover.
func accessFrom(version artifacts.VaultManifest) (accessStructure, error) {
	err := validVersion(version)
	if err != nil {
		return accessStructure{required: nil, optional: nil, threshold: 0}, err
	}

	rule, err := version.SeatRule()
	if err != nil {
		return accessStructure{required: nil, optional: nil, threshold: 0},
			werr.Wrapf(errors.Join(ErrInvalidAccess, err), "translating the vault version's rule to seats")
	}

	return canonicalAccess(accessStructure{
		required:  rule.Required,
		optional:  rule.Optional,
		threshold: rule.Threshold,
	}), nil
}

// validVersion refuses a vault version that does not pass vks-core's own
// validation, keeping vks-core's error beside this package's sentinel.
func validVersion(version artifacts.VaultManifest) error {
	err := version.Validate()
	if err != nil {
		return werr.Wrapf(errors.Join(ErrInvalidAccess, err), "the vault version is invalid")
	}

	return nil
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
		return nil, werr.Wrapf(ErrInvalidAccess, "no parties")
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

// validateThreshold checks untrusted framing read by PublicKey. Vault versions
// are validated by vks-core (accessFrom). Signing instead compares the framing with
// the accepted manifest, reporting a mismatch before running the protocol.
func validateThreshold(access accessStructure) error {
	if len(access.optional) == 0 {
		if access.threshold != 0 {
			return werr.Wrapf(ErrInvalidAccess, "threshold %d with no optional parties", access.threshold)
		}

		return nil
	}

	if access.threshold < 1 || access.threshold > len(access.optional) {
		return werr.Wrapf(ErrInvalidAccess, "threshold %d outside [1, %d]", access.threshold, len(access.optional))
	}

	return nil
}
