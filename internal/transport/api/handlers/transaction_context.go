package handlers

import (
	"context"
	"errors"
	"fmt"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
	"github.com/vilna-io/vks-signer/internal/view"
)

func (h *Handler) GetTransactionContext(
	ctx context.Context,
	p oas.GetTransactionContextParams,
) (oas.GetTransactionContextRes, error) {
	found, err := h.transactionContext.Get(ctx, decode.Principal(ctx), ids.IntentID(p.TransactionID))
	if errors.Is(err, errorz.TransactionNotFound) {
		return problem.NotFound(), nil
	}
	if err != nil {
		return nil, werr.Wrapf(err, "reading transaction context")
	}
	out := &oas.TransactionContext{
		IntentHash: oas.Hash(found.Item.IntentHash),
		Items:      make([]oas.TransactionContextItem, len(found.Item.Items)),
	}
	for i, item := range found.Item.Items {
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
			panic(fmt.Sprintf("handlers: unhandled view.PrevoutResultView variant %T", item.Result))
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

	return out, nil
}
