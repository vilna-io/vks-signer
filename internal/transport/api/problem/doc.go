// Package problem resolves this service's failures into RFC 9457 Problem+JSON
// at the HTTP boundary: the typed responses an operation declares (NotFound,
// Conflict, Precondition, Unavailable, InvalidRequest), the field-less default
// behind Handler.NewError, and ErrorHandler for the one channel neither
// reaches — a request ogen refuses before any handler runs at all.
//
// Nothing a caller sent comes back out of here. Every detail is fixed per
// class, and the only thing a refusal carries from the request is the NAMES of
// the fields a validator named.
package problem
