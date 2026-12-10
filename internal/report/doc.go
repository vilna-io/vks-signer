// Package report is the one place an error that ends where it is handled is
// written down and handed on: it logs the error at Error level and forwards the
// original value to the reporter the process registered, if any.
//
// The signer logs through zerolog's global logger; this package adds what that
// logger lacks, the three things a report line and a report share: the trace the
// call was made under, the fields a caller attached to its context, and the call
// site's text.
package report
