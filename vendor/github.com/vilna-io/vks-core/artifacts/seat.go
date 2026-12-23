package artifacts

import (
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// A seat is the name a share of a vault's key is bound to: the cb-mpc party
// name of one position in the vault. A seat outlives the signer holding it,
// so the signer on a seat can change while every account's shares stay
// bound to the same names.
//
// Every seat is one of two prefixes followed by a canonical lowercase,
// non-nil UUID:
//
//   - SeatPrefix ("urn:vks:seat:") names a seat created in its own right;
//   - "urn:vks:signer:" is the seat of a layout-1 participant, derived from
//     its signer id (PartyName), and a later version of such a vault keeps
//     those seats.
//
// Neither form can be confused with the party names cb-mpc treats
// specially: a seat is never "party<number>", an IP address or host:port.
const (
	SeatPrefix       = "urn:vks:seat:"
	signerSeatPrefix = partyNamePrefix
)

// NewSeat returns the seat named by id: SeatPrefix followed by the id.
func NewSeat(id uuid.UUID) string { return SeatPrefix + id.String() }

// ValidateSeat reports whether seat is SeatPrefix or "urn:vks:signer:"
// followed by exactly the canonical lowercase form of a non-nil UUID. Any
// other spelling of the same UUID is refused, so one seat has one name.
func ValidateSeat(seat string) error {
	var rest string

	switch {
	case strings.HasPrefix(seat, SeatPrefix):
		rest = seat[len(SeatPrefix):]
	case strings.HasPrefix(seat, signerSeatPrefix):
		rest = seat[len(signerSeatPrefix):]
	default:
		return fmt.Errorf("%w: seat %q has no seat prefix", ErrInvalid, seat)
	}

	id, err := uuid.Parse(rest)
	if err != nil || id.String() != rest {
		return fmt.Errorf("%w: seat %q does not end in a canonical lowercase UUID", ErrInvalid, seat)
	}

	if id == uuid.Nil {
		return fmt.Errorf("%w: seat %q names the nil UUID", ErrInvalid, seat)
	}

	return nil
}

// SeatRule is a vault's access rule expressed by seats instead of signer
// ids: every Required seat and at least Threshold of the Optional seats must
// take part. Two versions of one vault that differ only in who holds which
// seat have equal seat rules; a version that moves a seat between Required
// and Optional, or changes the threshold, does not.
type SeatRule struct {
	// Required lists the required seats in ascending byte order.
	Required []string
	// Optional lists the optional seats in ascending byte order.
	Optional []string
	// Threshold is how many Optional seats an authorized set needs.
	Threshold int
}

// SeatRule translates the manifest's access rule from signer ids to seats.
//
// It refuses, with ErrInvalid, a manifest in which signer ids and seats are
// not one-to-one (a participant without a seat, a signer listed twice, two
// participants on one seat), and a rule that names a signer who is not a
// participant or names one signer more than once. It refuses an unknown
// layout with ErrUnsupported. It does not check the rest of the manifest:
// that is Validate.
func (m VaultManifest) SeatRule() (SeatRule, error) {
	var none SeatRule

	if !slices.Contains(vaultManifestLayouts, m.Version) {
		return none, fmt.Errorf("%w: vault manifest version %d", ErrUnsupported, m.Version)
	}

	seats, err := m.seatsBySigner()
	if err != nil {
		return none, err
	}

	named := make(map[uuid.UUID]struct{}, len(seats))

	required, err := translateToSeats(m.AccessRule.Required, seats, named)
	if err != nil {
		return none, err
	}

	optional, err := translateToSeats(m.AccessRule.Optional, seats, named)
	if err != nil {
		return none, err
	}

	return SeatRule{Required: required, Optional: optional, Threshold: m.AccessRule.Threshold}, nil
}

// seatsBySigner maps every participant's signer id to its seat, refusing a
// participant without a seat, a repeated signer id and a repeated seat.
func (m VaultManifest) seatsBySigner() (map[uuid.UUID]string, error) {
	seats := make(map[uuid.UUID]string, len(m.Participants))
	holders := make(map[string]struct{}, len(m.Participants))

	for _, participant := range m.Participants {
		if _, ok := seats[participant.SignerID]; ok {
			return nil, fmt.Errorf("%w: signer %s appears more than once", ErrInvalid, participant.SignerID)
		}

		seat, ok := m.SeatOf(participant.SignerID)
		if !ok {
			return nil, fmt.Errorf("%w: participant %s holds no seat", ErrInvalid, participant.SignerID)
		}

		if _, taken := holders[seat]; taken {
			return nil, fmt.Errorf("%w: seat %q is held more than once", ErrInvalid, seat)
		}

		seats[participant.SignerID] = seat
		holders[seat] = struct{}{}
	}

	return seats, nil
}

// translateToSeats returns the seats of ids in ascending byte order. It
// refuses an id that holds no seat and an id already in named, and adds
// every id it translates to named.
func translateToSeats(
	ids []uuid.UUID, seats map[uuid.UUID]string, named map[uuid.UUID]struct{},
) ([]string, error) {
	out := make([]string, 0, len(ids))

	for _, id := range ids {
		seat, ok := seats[id]
		if !ok {
			return nil, fmt.Errorf("%w: access rule names %s, who is not a participant", ErrInvalid, id)
		}

		if _, repeated := named[id]; repeated {
			return nil, fmt.Errorf("%w: access rule names %s more than once", ErrInvalid, id)
		}

		named[id] = struct{}{}
		out = append(out, seat)
	}

	slices.Sort(out)

	return out, nil
}

// Equal reports whether r and o are the same rule: the same required seats,
// the same optional seats and the same threshold.
func (r SeatRule) Equal(o SeatRule) bool {
	return r.Threshold == o.Threshold && slices.Equal(r.Required, o.Required) && slices.Equal(r.Optional, o.Optional)
}

// Authorizes reports whether seats is an authorized set under r: it contains
// every Required seat and at least Threshold distinct Optional seats. A seat
// listed twice, in seats or in r.Optional, counts once. A rule that would
// authorize the empty set (no required seat and a threshold of zero)
// authorizes nothing, so a zero SeatRule never stands in for a real one.
func (r SeatRule) Authorizes(seats []string) bool {
	if len(r.Required) == 0 && r.Threshold <= 0 {
		return false
	}

	present := make(map[string]struct{}, len(seats))
	for _, seat := range seats {
		present[seat] = struct{}{}
	}

	for _, seat := range r.Required {
		if _, ok := present[seat]; !ok {
			return false
		}
	}

	matched := make(map[string]struct{}, len(r.Optional))

	for _, seat := range r.Optional {
		if _, ok := present[seat]; ok {
			matched[seat] = struct{}{}
		}
	}

	return len(matched) >= r.Threshold
}
