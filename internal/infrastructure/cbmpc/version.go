package cbmpc

// BuildDescription names the native library and wrapper this build links, as
// pinned in build/versions.env. It is information for the operator, reported as
// the version of the hello's backend descriptor; exact build inputs and
// fingerprints belong to build/versions.env and native provenance. The account
// manifest and the sealed key binding still carry the descriptor's version, so
// a share stored under another build description is not run by this build.
const BuildDescription = "cb-mpc/v0.3.0+cb-mpc-go/v0.0.0-20261231055615-bc89a8a2446c"
