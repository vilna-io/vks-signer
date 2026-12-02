// Package fake_transaction manufactures valid transaction values for tests:
// pure data constructors with no database, no testing.T and no dependency on
// any other factory. The intent payload is
// encoded by the EVM family itself over the same network the intent's CAIP-2
// label names, so the bytes the family's decoder reads back are what the
// intent carries; a panic here is a factory bug.
package fake_transaction
