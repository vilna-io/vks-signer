package chain

import (
	"fmt"

	"github.com/vilna-io/vks-core/protocol"
)

// Set maps supported chain families to their implementations.
// Registration is explicit: importing a family does not add it to a set.
// Each key must match its implementation's ID.
type Set map[protocol.Family]Family

// ForFormat resolves the family an address format belongs to, through the
// format's own row in the protocol table. ErrUnsupportedAddressFormat means
// the string is not a declared format at all; ErrFamilyAbsent means it is
// declared, and this set does not carry its family.
//
// ForFormat panics if an implementation's ID does not match its map key.
func (s Set) ForFormat(format protocol.AddressFormat) (Family, error) {
	id, ok := protocol.FamilyOf(format)
	if !ok {
		return nil, fmt.Errorf("%w: %q is not a declared address format", ErrUnsupportedAddressFormat, format)
	}

	fam, ok := s[id]
	if !ok {
		return nil, fmt.Errorf("%w: no family for format %q", ErrFamilyAbsent, format)
	}

	if fam.ID() != id {
		panic(fmt.Sprintf(
			"chain: set entry keyed %q reports family id %q: the Set literal's key and the family's own ID disagree",
			id,
			fam.ID(),
		))
	}

	return fam, nil
}

// Resolve selects a family by account format and checks its network admission.
// It returns ErrChainGIDUnsupported for disallowed networks.
// It does not validate the account key; callers must validate it separately.
func (s Set) Resolve(acc Account, chainGID string) (Family, error) {
	fam, err := s.ForFormat(acc.Format)
	if err != nil {
		return nil, err
	}

	err = AdmitAccount(fam, acc, chainGID)
	if err != nil {
		return nil, err
	}

	return fam, nil
}
