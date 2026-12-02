package evm

import (
	"encoding/binary"
	"fmt"

	"github.com/vilna-io/vks-core/chain"
)

// validatePackedUserOp checks the framing understood by the delegate, without
// interpreting the target, native value, selector or arguments of the inner call.
func validatePackedUserOp(userOps []byte) error {
	if len(userOps) < userOpHeaderLen {
		return fmt.Errorf(
			"%w: userOps has length %d, want at least %d",
			chain.ErrIntentInvalid,
			len(userOps),
			userOpHeaderLen,
		)
	}

	// The on-wire length is uint256. Reject high bits rather than truncating
	// them to the machine-sized count used for the actual byte slice.
	for _, b := range userOps[userOpHeaderLen-erc20WordLen : userOpHeaderLen-8] {
		if b != 0 {
			return fmt.Errorf("%w: userOps data length overflows uint64", chain.ErrIntentInvalid)
		}
	}
	if binary.BigEndian.Uint64(userOps[userOpHeaderLen-8:userOpHeaderLen]) != uint64(len(userOps)-userOpHeaderLen) {
		return fmt.Errorf("%w: userOps' own length word does not match its own data", chain.ErrIntentInvalid)
	}

	return nil
}
