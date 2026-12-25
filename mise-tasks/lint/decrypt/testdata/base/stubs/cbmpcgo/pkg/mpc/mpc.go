// Package mpc stands in for the MPC binding: the check keys on its import
// path and its function names, so the bodies do nothing.
package mpc

func PVEACPartyDecryptRow() []byte { return nil }

func PVEACAggregateToRestoreRow() [][]byte { return nil }

func ECDSAMPAttachPrivateScalar() []byte { return nil }

func PVEACPartyDecryptRowECIESP256HSM() []byte { return nil }

func ECDSA2PAttachPrivateScalar() []byte { return nil }

func ECDSAMPDetachPrivateScalar() []byte { return nil }
