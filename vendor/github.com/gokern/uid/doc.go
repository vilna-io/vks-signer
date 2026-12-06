// Package uid provides typed UUIDs: a UUID[T] is a [github.com/google/uuid]
// UUID that the compiler keeps apart from every UUID[U], so an invoice id
// cannot be passed where a customer id is expected.
//
// The type parameter is a tag that is never instantiated. Declare an empty
// type per kind of id and name the result once:
//
//	type invoiceTag struct{}
//
//	type InvoiceID = uid.UUID[invoiceTag]
//
// # Generation
//
// [New] mints a time-ordered UUIDv7, the right default for any id that is
// stored or indexed. [NewRandom] mints a UUIDv4 for opaque tokens whose
// creation time must not be inferable. [FromName] derives a UUIDv5 from a
// namespace and a name. None of them returns an error: the system random
// source does not fail on a supported Go version.
//
// # Parsing
//
// [Parse] accepts every spelling [github.com/google/uuid.Parse] accepts.
// [ParseCanonical] accepts only the 36-character lowercase hyphenated form,
// for protocols that fix the text form. Both reject malformed input with
// [ErrInvalid], which never contains the input.
//
// # Codecs
//
// A UUID[T] encodes as its canonical string through [encoding.TextMarshaler],
// so encoding/json writes a string rather than an array of 16 numbers. It
// implements [database/sql.Scanner] and [database/sql/driver.Valuer] on the
// same text form.
package uid
