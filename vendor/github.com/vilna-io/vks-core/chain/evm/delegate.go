package evm

// DelegateEntry identifies a supported EIP-7702 delegate and its nonce storage
// slot. Reading the slot directly works after revocation clears the account's
// code, when calling getNonce() would no longer return a value.
type DelegateEntry struct {
	Address   string // "0x" + 40 hex, EIP-55 checksummed
	NonceSlot string // "0x" + 64 hex, the delegate's own nonce storage slot
}

// delegateTable restricts installation and sponsored actions to known delegate
// contracts. Revocation instead authorizes the zero address and needs no entry.
// The supported Dfns delegate uses handleOps(bytes,uint256,uint256). The same
// delegate bytecode is deployed at the same address on Ethereum mainnet, BNB
// Smart Chain, Ethereum Sepolia, Ethereum Hoodi and BNB Smart Chain Testnet,
// so every row shares one entry; the nonce slot is a constant of that code.
// A fresh map prevents mutation of shared policy.
func delegateTable() map[uint64]DelegateEntry {
	dfns := DelegateEntry{
		Address:   "0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3",
		NonceSlot: "0x10ee8db8a0021e326896fcf9b44ce61becefe5f52e3dfd0bb294aee9b73bc000",
	}

	return map[uint64]DelegateEntry{
		1:        dfns, // Ethereum mainnet
		56:       dfns, // BNB Smart Chain
		97:       dfns, // BNB Smart Chain Testnet
		560048:   dfns, // Ethereum Hoodi
		11155111: dfns, // Ethereum Sepolia
	}
}

// DelegateFor returns delegateTable's row for chainID, and whether one
// exists. A sponsored payment's installation path and a sponsor's own
// envelope tuple are what read it; Action.Delegation never calls it, because
// a revocation's tuple always names the zero address by construction.
func DelegateFor(chainID uint64) (DelegateEntry, bool) {
	entry, ok := delegateTable()[chainID]

	return entry, ok
}
