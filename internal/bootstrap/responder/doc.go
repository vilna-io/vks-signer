// Package responder binds the application services to the ports the
// announcement responder declares. The responder owns its request and result
// types; the adapters here copy fields between its vocabulary and the
// application services' and decide nothing.
//
// It is a package of its own, beside bootstrap, because the API process
// composes bootstrap and must not link the responder.
package responder
