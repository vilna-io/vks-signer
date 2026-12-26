package account

import (
	"cmp"
	"slices"

	"github.com/gokern/werr/v2"
)

// CertifiedState is one final certificate of an account as the version rule
// judges it: its hash, its key epoch and where its version lies on the node's
// chain.
type CertifiedState struct {
	CertificateHash string
	KeyEpoch        uint64
	// ChainIndex is the index of the certificate's version on the node's chain.
	ChainIndex int
}

// Supersedes reports whether next replaces current as the account's
// certificate: its key epoch is higher and its version is not earlier on the
// node's chain. A certificate of an earlier version never becomes current,
// whatever its key epoch.
func Supersedes(current, next CertifiedState) bool {
	return next.KeyEpoch > current.KeyEpoch && next.ChainIndex >= current.ChainIndex
}

// CurrentOf is the certificate the node takes as current among states: it
// applies Supersedes in ascending key epoch, the order final certificates are
// delivered in, so the answer does not depend on the order of states. Two
// states at one key epoch that differ in any field are ErrCertificatesConflict,
// judged over the whole input before any is taken: two certificates at the
// epoch, or one certificate placed at two indexes of the chain. One acceptance
// per account and epoch, and one version per certificate, make either a defect
// of the node's own storage. No state is ErrNoCertifiedState.
func CurrentOf(states []CertifiedState) (CertifiedState, error) {
	if len(states) == 0 {
		return CertifiedState{}, werr.Wrap(ErrNoCertifiedState)
	}

	ordered := slices.Clone(states)
	slices.SortFunc(ordered, func(a, b CertifiedState) int { return cmp.Compare(a.KeyEpoch, b.KeyEpoch) })

	for i := 1; i < len(ordered); i++ {
		if ordered[i].KeyEpoch == ordered[i-1].KeyEpoch && ordered[i] != ordered[i-1] {
			return CertifiedState{}, werr.Wrapf(ErrCertificatesConflict,
				"key epoch %d carries certificate %s at chain index %d and certificate %s at chain index %d",
				ordered[i].KeyEpoch, ordered[i-1].CertificateHash, ordered[i-1].ChainIndex,
				ordered[i].CertificateHash, ordered[i].ChainIndex)
		}
	}

	current := ordered[0]
	for _, next := range ordered[1:] {
		if Supersedes(current, next) {
			current = next
		}
	}

	return current, nil
}
