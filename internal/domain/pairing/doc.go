// Package pairing owns the paired-Hub projection, durable session generation
// and relay vocabulary: handshake, heartbeat, error codes and frame classes.
//
// Transport owns session cadence and dispatch; infrastructure maps this domain
// vocabulary to the gRPC channel. This package does not depend on protobuf.
package pairing
