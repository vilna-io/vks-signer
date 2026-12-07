package handlers

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

func (h *Handler) GetTransactionContext(
	ctx context.Context,
	p oas.GetTransactionContextParams,
) (oas.GetTransactionContextRes, error) {
	found, err := h.transactionContext.Get(ctx, principal(ctx), ids.IntentID(p.TransactionID))
	if errors.Is(err, errorz.TransactionNotFound) {
		return problem.NotFound(), nil
	}
	if err != nil {
		return nil, werr.Wrapf(err, "reading transaction context")
	}
	out := &oas.TransactionContext{
		IntentHash: oas.Hash(found.IntentHash),
		Items:      make([]oas.TransactionContextItem, len(found.Items)),
	}
	for i, item := range found.Items {
		var source oas.NilUUID
		source.Null = true
		if item.SourceID.Valid {
			source = oas.NewNilUUID(item.SourceID.Val.UUID())
		}
		var result oas.BitcoinPrevoutResult
		switch item.Result.Status {
		case "available":
			result.SetBitcoinPrevoutAvailable(
				oas.BitcoinPrevoutAvailable{
					Status:        oas.BitcoinPrevoutAvailableStatusAvailable,
					Amount:        item.Result.Amount,
					ScriptPubkey:  item.Result.ScriptPubKey,
					BestBlockHash: item.Result.BestBlockHash,
				},
			)
		case "not_found":
			result.SetBitcoinPrevoutNotFound(
				oas.BitcoinPrevoutNotFound{Status: oas.BitcoinPrevoutNotFoundStatusNotFound},
			)
		case "unavailable":
			result.SetBitcoinPrevoutUnavailable(
				oas.BitcoinPrevoutUnavailable{
					Status: oas.BitcoinPrevoutUnavailableStatusUnavailable,
					Reason: oas.BitcoinPrevoutUnavailableReason(item.Result.Reason),
				},
			)
		default:
			return nil, werr.Wrap(errorz.BackendFailure)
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
