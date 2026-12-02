package evm

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// The EIP-712 domain contains only chainId and verifyingContract, which names
// the sponsored account, not the delegate contract. Typehash preimages are
// byte-exact; adding spaces changes the digest.
const (
	domainTypehashString    = "EIP712Domain(uint256 chainId,address verifyingContract)"
	handleOpsTypehashString = "HandleOps(bytes32 data,uint256 nonce,address sponsor)"
)

// handleOpsCalldataOffset is the ABI head size, in bytes, of
// handleOps(bytes,uint256,uint256)'s three parameters: one word pointing at
// the dynamic "bytes" argument's tail, followed by the two static uint256
// words (r, vs): 3 * 32 = 96 = 0x60.
const handleOpsCalldataOffset = 3 * erc20WordLen

// handleOpsSelector is the first four bytes of
// keccak256("handleOps(bytes,uint256,uint256)").
func handleOpsSelector() [4]byte { return [4]byte{0x74, 0xfa, 0x41, 0x21} }

// userOpHeaderLen is the fixed head shared by PackUserOp and framing validation:
// 20 bytes of address, one value word and one calldata-length word.
const userOpHeaderLen = common.AddressLength + 2*erc20WordLen

// PackUserOp encodes a 20-byte target address, a 32-byte value, a 32-byte calldata
// length and unpadded calldata. Callers must validate arguments before packing.
func PackUserOp(to string, value *big.Int, data []byte) []byte {
	out := make([]byte, 0, userOpHeaderLen+len(data))
	out = append(out, common.HexToAddress(to).Bytes()...)
	out = append(out, common.LeftPadBytes(value.Bytes(), erc20WordLen)...)
	out = append(out, common.LeftPadBytes(big.NewInt(int64(len(data))).Bytes(), erc20WordLen)...)
	out = append(out, data...)

	return out
}

// HandleOpsDigest computes an EIP-712 digest bound to the chain, sponsored
// account, userOps, delegate storage nonce and sponsor. verifyingContract is the
// sponsored account, not the delegate; delegateNonce is not the EVM account nonce.
func HandleOpsDigest(chainID uint64, account string, userOps []byte, delegateNonce uint64, sponsor string) [32]byte {
	domainTypehash := crypto.Keccak256([]byte(domainTypehashString))
	domain := crypto.Keccak256(
		domainTypehash,
		common.LeftPadBytes(new(big.Int).SetUint64(chainID).Bytes(), erc20WordLen),
		common.LeftPadBytes(common.HexToAddress(account).Bytes(), erc20WordLen),
	)

	handleOpsTypehash := crypto.Keccak256([]byte(handleOpsTypehashString))
	structHash := crypto.Keccak256(
		handleOpsTypehash,
		crypto.Keccak256(userOps),
		common.LeftPadBytes(new(big.Int).SetUint64(delegateNonce).Bytes(), erc20WordLen),
		common.LeftPadBytes(common.HexToAddress(sponsor).Bytes(), erc20WordLen),
	)

	digest := crypto.Keccak256([]byte{0x19, 0x01}, domain, structHash)

	return [32]byte(digest)
}

// HandleOpsCalldata encodes handleOps(bytes,uint256,uint256): selector, dynamic
// userOps offset, r, vs, then the length-prefixed, word-padded userOps bytes.
func HandleOpsCalldata(userOps []byte, sigR, sigVS [32]byte) []byte {
	selector := handleOpsSelector()
	padded := wordAligned(len(userOps))

	out := make([]byte, 0, len(selector)+3*erc20WordLen+erc20WordLen+padded)
	out = append(out, selector[:]...)
	out = append(out, common.LeftPadBytes(big.NewInt(handleOpsCalldataOffset).Bytes(), erc20WordLen)...)
	out = append(out, sigR[:]...)
	out = append(out, sigVS[:]...)
	out = append(out, common.LeftPadBytes(big.NewInt(int64(len(userOps))).Bytes(), erc20WordLen)...)
	out = append(out, common.RightPadBytes(userOps, padded)...)

	return out
}

// wordAligned rounds n up to the next multiple of erc20WordLen -- the ABI
// tail padding rule every dynamic "bytes" argument follows.
func wordAligned(n int) int {
	return (n + erc20WordLen - 1) / erc20WordLen * erc20WordLen
}
