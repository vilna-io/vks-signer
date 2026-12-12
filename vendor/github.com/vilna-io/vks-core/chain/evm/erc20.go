package evm

import (
	"math/big"

	"github.com/ethereum/go-ethereum/common"
)

// erc20TransferSelector and erc20ApproveSelector are the first four bytes of
// keccak256("transfer(address,uint256)") and
// keccak256("approve(address,uint256)") -- the two ERC-20 calls this family
// builds calldata for. Functions, not package-level vars: a [4]byte array
// literal is not a Go constant expression, and this repository's own rule
// is that mutable package state is a call site's job, never a global
// (lint-config.md).
func erc20TransferSelector() [4]byte { return [4]byte{0xa9, 0x05, 0x9c, 0xbb} }
func erc20ApproveSelector() [4]byte  { return [4]byte{0x09, 0x5e, 0xa7, 0xb3} }

// erc20WordLen is the width, in bytes, of one ABI-encoded word: every
// static argument to a Solidity call -- an address or a uint256 -- is
// left-padded to this width.
const erc20WordLen = 32

// ERC20TransferCalldata builds the calldata for an ERC-20
// transfer(address,uint256) call: the four-byte selector, the recipient
// left-padded to one word, and the amount left-padded to one word --
// 4 + 32 + 32 = 68 bytes.
//
// Callers hand this function already-validated arguments -- rebuildTransaction
// checks to with isHexAddress and amount with parseNonNegativeDecimal's
// 256-bit bound before either function in this file ever runs -- so it
// performs no validation itself and returns no error, matching the params
// map's signature (evm.ERC20TransferCalldata(to string, amount *big.Int) []byte).
func ERC20TransferCalldata(to string, amount *big.Int) []byte {
	return erc20Calldata(erc20TransferSelector(), to, amount)
}

// ERC20ApproveCalldata builds the calldata for an ERC-20
// approve(address,uint256) call: the same shape ERC20TransferCalldata
// builds, with the approve selector and the spender in the address word.
func ERC20ApproveCalldata(spender string, amount *big.Int) []byte {
	return erc20Calldata(erc20ApproveSelector(), spender, amount)
}

// erc20Calldata is the shape both ERC-20 calls this package builds share: a
// four-byte selector followed by two 32-byte words, an address and a
// uint256, both left-padded.
func erc20Calldata(selector [4]byte, addr string, amount *big.Int) []byte {
	out := make([]byte, 0, len(selector)+2*erc20WordLen)
	out = append(out, selector[:]...)
	out = append(out, common.LeftPadBytes(common.HexToAddress(addr).Bytes(), erc20WordLen)...)
	out = append(out, common.LeftPadBytes(amount.Bytes(), erc20WordLen)...)

	return out
}
