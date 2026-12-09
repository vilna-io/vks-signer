package encode

import (
	"fmt"

	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ToTransactionContext renders what the signer observed about each input of a
// transaction. The result is one of three sealed variants; a fourth is a bug in
// this process, not a value to guess a spelling for, so the switch panics on
// it rather than answering something the contract does not declare.
func ToTransactionContext(found view.TransactionContextView) *oas.TransactionContext {
	out := &oas.TransactionContext{
		IntentHash: oas.Hash(found.IntentHash),
		Items:      make([]oas.TransactionContextItem, len(found.Items)),
	}

	for i, item := range found.Items {
		var source oas.NilUUID

		source.Null = true
		if item.SourceID.Valid {
			source = oas.NewNilUUID(item.SourceID.Val)
		}

		var result oas.BitcoinPrevoutResult

		switch value := item.Result.(type) {
		case view.PrevoutAvailableView:
			result.SetBitcoinPrevoutAvailable(
				oas.BitcoinPrevoutAvailable{
					Status:        oas.BitcoinPrevoutAvailableStatusAvailable,
					Amount:        value.Amount,
					ScriptPubkey:  value.ScriptPubKey,
					BestBlockHash: value.BestBlockHash,
				},
			)
		case view.PrevoutNotFoundView:
			result.SetBitcoinPrevoutNotFound(
				oas.BitcoinPrevoutNotFound{Status: oas.BitcoinPrevoutNotFoundStatusNotFound},
			)
		case view.PrevoutUnavailableView:
			result.SetBitcoinPrevoutUnavailable(
				oas.BitcoinPrevoutUnavailable{
					Status: oas.BitcoinPrevoutUnavailableStatusUnavailable,
					Reason: oas.BitcoinPrevoutUnavailableReason(value.Reason),
				},
			)
		default:
			panic(fmt.Sprintf("encode: unhandled view.PrevoutResultView variant %T", item.Result))
		}

		out.Items[i] = oas.NewBitcoinPrevoutContextTransactionContextItem(
			oas.BitcoinPrevoutContext{
				Kind:       oas.BitcoinPrevoutContextKindBitcoinPrevout,
				InputIndex: int64(item.InputIndex),
				SourceID:   source,
				ObservedAt: item.ObservedAt,
				Result:     result,
			},
		)
	}

	return out
}
