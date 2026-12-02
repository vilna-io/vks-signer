// Package view holds safe API read projections with explicit protocol-ID
// mapping and public hashes instead of stored canonical artifacts.
// Application services return these types without importing generated HTTP
// models; the transport adapter owns that mapping.
package view
