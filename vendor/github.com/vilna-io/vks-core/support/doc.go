// Package support holds what a coordination hub and a signer node both need
// to talk about software versions: release versions and minor lines,
// capability names, the signed support policy and the signed refusal.
//
// Version and capability data is a compatibility mechanism. It is never a
// source of trust and must not be used for authorization.
package support
