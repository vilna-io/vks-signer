package tron

import (
	"fmt"
	"math/big"

	"github.com/vilna-io/vks-core/chain"
)

const transferCalldataSize = 68

// transferCalldata implements the sole supported contract call, transfer(address,uint256).
// Parse the complete checksummed address before dropping its Tron prefix.
func transferCalldata(to, amount string) ([]byte, error) {
	address, err := AddressBytes(to)
	if err != nil {
		return nil, err
	}
	if !validTokenAmount(amount) {
		return nil, fmt.Errorf("%w: noncanonical uint256", chain.ErrIntentInvalid)
	}
	value, _ := new(big.Int).SetString(amount, decimalBase)
	data := make([]byte, transferCalldataSize)
	copy(data, []byte{0xa9, 0x05, 0x9c, 0xbb})
	copy(data[16:36], address[1:])
	value.FillBytes(data[36:])

	return data, nil
}
