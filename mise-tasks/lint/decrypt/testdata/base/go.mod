module github.com/vilna-io/vks-signer

go 1.26

require (
	github.com/coinbase/cb-mpc-go v0.0.0
	github.com/vilna-io/vks-core v0.0.0
)

replace github.com/coinbase/cb-mpc-go => ./stubs/cbmpcgo

replace github.com/vilna-io/vks-core => ./stubs/vkscore
