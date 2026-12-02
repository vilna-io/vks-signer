// Package tron implements chain.Family for Tron mainnet, Nile and Shasta.
// It supports native and TRC-20 transfers, normal account creation, Stake 2.0,
// unlocked delegation/reclamation, unstaking and matured-unstake withdrawal.
//
// Typed parameters own the bounded canonical codecs. DecodeParams reads
// structural historical data without an account, RPC or current-time check.
// Native transfer canonical bytes and signing bytes remain unchanged.
//
// Prepare, View and Assemble share one admitted rebuild. Owner derives only
// from the account SEC1 key. Every action creates one contract and one signing
// request over SHA-256 of deterministic raw_data. View renders the same signed
// facts as a nested action; resource estimates and execution claims are absent.
//
// This nested module owns SDK protobuf dependencies and requires the published
// root module without relative replacements.
package tron
