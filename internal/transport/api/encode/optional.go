package encode

import (
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-openapi/signer/oas"
)

// ── the contract's optional wrappers ──────────────────────────────────────
//
// The empty string and the zero time are how a view spells "this has not
// happened"; the contract spells it by leaving the field out. Every optional
// field goes through one of these, so the two spellings meet in one place.

func optHash(value string) oas.OptHash {
	if value == "" {
		return oas.OptHash{Value: "", Set: false}
	}

	return oas.NewOptHash(oas.Hash(value))
}

func optHashNull(value null.Null[string]) oas.OptHash {
	if !value.Valid {
		return oas.OptHash{Value: "", Set: false}
	}

	return oas.NewOptHash(oas.Hash(value.Val))
}

func optStringNull(value null.Null[string]) oas.OptString {
	if !value.Valid {
		return oas.OptString{Value: "", Set: false}
	}

	return oas.NewOptString(value.Val)
}

func optDateTime(value time.Time) oas.OptDateTime {
	if value.IsZero() {
		return oas.OptDateTime{Value: time.Time{}, Set: false}
	}

	return oas.NewOptDateTime(value)
}

func optReleaseVersion(value string) oas.OptReleaseVersion {
	if value == "" {
		return oas.OptReleaseVersion{Value: "", Set: false}
	}

	return oas.NewOptReleaseVersion(oas.ReleaseVersion(value))
}

// optPositiveInt leaves out a count whose zero means "none".
func optPositiveInt(value int) oas.OptInt {
	if value <= 0 {
		return oas.OptInt{Value: 0, Set: false}
	}

	return oas.NewOptInt(value)
}

func optDecisionSource(value string) oas.OptDecisionSource {
	if value == "" {
		return oas.OptDecisionSource{Value: "", Set: false}
	}

	return oas.NewOptDecisionSource(oas.DecisionSource(value))
}

func optTransactionDecision(value string) oas.OptTransactionDecision {
	if value == "" {
		return oas.OptTransactionDecision{Value: "", Set: false}
	}

	return oas.NewOptTransactionDecision(oas.TransactionDecision(value))
}

func optTransactionHash(value string) oas.OptTransactionHash {
	if value == "" {
		return oas.OptTransactionHash{Value: "", Set: false}
	}

	return oas.NewOptTransactionHash(oas.TransactionHash(value))
}

func optUUID(value null.Null[uuid.UUID]) oas.OptUUID {
	if !value.Valid {
		return oas.OptUUID{Value: uuid.Nil, Set: false}
	}

	return oas.NewOptUUID(value.Val)
}

// uuidsFrom copies an id slice so a projection never aliases the view's own
// backing array into a response.
func uuidsFrom(values []uuid.UUID) []uuid.UUID {
	if len(values) == 0 {
		return nil
	}

	result := make([]uuid.UUID, len(values))
	copy(result, values)

	return result
}
