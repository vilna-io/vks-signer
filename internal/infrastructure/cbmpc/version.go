package cbmpc

// BackendVersion is the compatibility identity bound into account manifests,
// attestations and sealed key material. Preserve these historical bytes across
// compatible build updates; change the identity only when protocol, persisted
// key representation or semantics no longer interoperate. Its spelling is opaque
// and does not describe the linked build. Exact build inputs and fingerprints
// belong to build/versions.env and native provenance.
const (
	BackendVersion = "cb-mpc/v0.2.2+cb-mpc-go/v0.0.0-20261010142050-68afc2069c5a-68afc2069c5af1b73e5f95cb04829a9e6c2fd4c6"
)
