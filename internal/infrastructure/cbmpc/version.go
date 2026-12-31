package cbmpc

// BuildDescription names the native library and wrapper this build links, as
// pinned in build/versions.env. It is build information for the operator,
// reported as the version of the hello's backend descriptor: it decides
// nothing and is bound into nothing, neither the account manifest nor the
// sealed key binding. Exact build inputs and fingerprints belong to
// build/versions.env and native provenance.
const BuildDescription = "cb-mpc/v0.3.0+cb-mpc-go/v0.0.0-20261231055615-bc89a8a2446c"
