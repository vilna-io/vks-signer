// Package artifact owns the exact bytes a signed decision is stored as.
//
// Kind: value object.
//
// It exists because three things must agree byte for byte and none of them
// can import the others. A manager decision is signed once, by the API
// process, over a vks-core artifact's canonical bytes; it is persisted in one
// BYTEA column; and it is later put on the wire by the signer process as a
// relay frame carrying TWO fields — the canonical bytes and the signature
// standing over them. vks-core's own Canonical() deliberately excludes the
// signature (including it would be circular), so canonical bytes alone are
// not a storable artifact: a row holding only them would force a resend to
// re-sign, which the architecture forbids outright ("a retry loads committed
// bytes; it never reconstructs or re-signs them").
//
// The container is therefore the pair, and it is the SAME pair shape both of
// the other producers already use: vks-core writes
// (acceptance.Canonical(), acceptance.IdentitySignature) as two canonical
// fields inside AccountCertificate.EncodeFile, and vks-proto's relay V1 frames
// carry exactly those two fields. There is no third spelling here.
//
// It carries no version and no domain separator of its own, for the reason
// EncodeFile states for its own acceptance pairs: a container is a way of
// holding bytes, not a new claim about them. The artifact's own Version is
// already the first field of its canonical bytes, and every vks-core decoder
// refuses a foreign one before reading anything else.
//
// This lives in the domain rather than beside either user because the
// architecture's layering allows the application service that writes the row
// and the worker that later sends it to reach the domain, and nothing else
// they both may reach.
//
// It also judges an account certificate against what this signer holds.
// The doors of an account's first certificate (VerifyDraftCertificate,
// VerifyCertificate) refuse a certificate that continues an earlier one; a
// draft that continues one is judged by VerifySuccessorDraft, against the
// predecessor and the change run this signer holds. A final certificate
// that continues one the node stores is verified by VerifyContinuingFinal,
// against the predecessor and this signer's chain, and one whose
// predecessor it does not store by VerifyFinalCertificate, on its own
// against its chain; whether a final carries this signer's own acceptance
// is asked apart, by CarriesOwnAcceptance.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrManifestExpired, ErrLocalIncomplete.
// Class 3 here: ErrManifestMismatch, ErrCertificateInvalid.
// ErrKeyEpochUnsupported is no class of its own: it is only ever joined with
// ErrManifestMismatch, whose class the refusal has, and names which defect of
// the manifest it is.
package artifact
