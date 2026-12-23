package artifacts

import (
	"bytes"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// DecodeAccountCertificate reverses AccountCertificate.Canonical: it
// rebuilds a certificate from exact received or recorded bytes without a
// second reader of this field order existing anywhere else.
//
// Acceptances always comes back nil, and that is not a limitation of this
// function: Canonical deliberately excludes Acceptances so a signer can
// compute the hash they are signed over before the first one exists (see
// AccountCertificate.Canonical's doc comment). Bytes that carry the
// acceptances too are the container encoding -- AccountCertificate.EncodeFile
// and DecodeAccountCertificateFile in certificate_file.go. A caller that
// verifies a certificate decoded here will fail checks 14 and 15, loudly and
// by name.
//
// It is the inverse of Canonical up to the ordering Canonical itself
// imposes. Canonical embeds a vault manifest that sorts its participants and
// its access rule, and each ActivationTest sorts its quorum -- so what comes
// back is sorted whatever order the encoder was handed. The property that
// holds for EVERY certificate is therefore the byte-level one,
// DecodeAccountCertificate(c.Canonical()).Canonical() equals c.Canonical(),
// and with it the hash: an acceptance signed over the original still
// verifies against what came back. Equality of the values themselves holds
// for a certificate already in canonical order, with one exception the
// encoder creates rather than the decoder: Canonical writes a nil
// *ActivationTest as the same four empty fields a zero-valued one produces,
// so a nil element comes back as &ActivationTest{}. Verify rejects both.
//
// Byte equality, rather than reflect.DeepEqual of slice nilness, is the
// canonical format invariant.
//
// An empty list -- of attestations, activation tests or quorum members --
// decodes to nil rather than to an empty slice, and so does an empty byte
// field, the convention accessrule.Decode and DecodeAccountManifest already
// set.
//
// It validates nothing beyond the shape of the encoding: a decoded
// certificate is untrusted input that has been parsed, not a certificate
// anyone has accepted. Verify is the caller's next call, and it is Verify's
// checks -- not this function -- that decide whether the thing is
// true.
//
// Version is the one exception, and it is not a validation. The field order
// read is chosen by the version: layout 1 or layout 2 (decodeCertificateV2).
// Continuing past a foreign version would decode later fields into the wrong
// Go fields and hand the caller a plausible-looking certificate that nobody
// ever wrote. It refuses any other version with ErrUnsupported, and so does
// every nested artifact that carries a version of its own. A layout-1
// certificate embeds only a layout-1 vault manifest; another is refused with
// ErrUnsupported.
//
// Input arrives from an untrusted hub, or from a file an operator was handed
// by somebody else, so nothing here panics: every malformed shape is an
// ErrInvalid error, every list is read from the bytes actually present
// rather than from the count the input declares, and every byte slice kept
// is copied out of the caller's buffer rather than aliased into it.
func DecodeAccountCertificate(canonicalBytes []byte) (*AccountCertificate, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding an account certificate: %w", ErrInvalid, err)
	}

	version, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the certificate version: %w", ErrInvalid, err)
	}

	switch version {
	case AccountCertificateVersion1:
		return decodeCertificateV1(dec)
	case AccountCertificateVersion2:
		return decodeCertificateV2(dec)
	}

	return nil, fmt.Errorf(
		"%w: certificate version %d, want one of %v", ErrUnsupported, version, accountCertificateLayouts)
}

// decodeCertificateV1 reads the fields of a layout-1 certificate after its
// version.
func decodeCertificateV1(dec *canonical.Decoder) (*AccountCertificate, error) {
	var cert AccountCertificate

	// The constant, not the value just read: what this field ends up
	// holding is this package's own value, and naming it says so.
	cert.Version = AccountCertificateVersion1

	err := decodeCertificateHeader(dec, &cert)
	if err != nil {
		return nil, err
	}

	err = decodeCertificateSummary(dec, &cert)
	if err != nil {
		return nil, err
	}

	err = decodeCertificateBody(dec, &cert)
	if err != nil {
		return nil, err
	}

	cert.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading created_at_unix_ms: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing the account certificate decode: %w", ErrInvalid, err)
	}

	return &cert, nil
}

// decodeCertificateHeader reads the account id and the two embedded
// manifests that follow the version of either layout. A layout-1
// certificate embeds only a layout-1 vault manifest.
func decodeCertificateHeader(dec *canonical.Decoder, cert *AccountCertificate) error {
	var err error

	cert.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}

	raw, err := dec.Nested()
	if err != nil {
		return fmt.Errorf("%w: reading the embedded vault manifest: %w", ErrInvalid, err)
	}
	vault, err := DecodeVaultManifest(raw)
	if err != nil {
		return fmt.Errorf("reading the embedded vault manifest: %w", err)
	}

	// A layout-1 certificate embeds only a layout-1 vault manifest.
	if cert.Version == AccountCertificateVersion1 && vault.Version != VaultManifestVersion1 {
		return fmt.Errorf(
			"%w: a layout-%d certificate embeds vault manifest layout %d, want %d", ErrUnsupported,
			cert.Version, vault.Version, VaultManifestVersion1)
	}
	cert.VaultManifest = *vault

	raw, err = dec.Nested()
	if err != nil {
		return fmt.Errorf("%w: reading the embedded account manifest: %w", ErrInvalid, err)
	}
	account, err := DecodeAccountManifest(raw)
	if err != nil {
		return fmt.Errorf("reading the embedded account manifest: %w", err)
	}
	cert.AccountManifest = *account

	return nil
}

// decodeCertificateSummary reads the two manifest hashes and the key epoch.
func decodeCertificateSummary(dec *canonical.Decoder, cert *AccountCertificate) error {
	var err error

	cert.VaultHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading vault_hash: %w", ErrInvalid, err)
	}

	cert.AccountManifestHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading account_manifest_hash: %w", ErrInvalid, err)
	}

	cert.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading key_epoch: %w", ErrInvalid, err)
	}

	return nil
}

// decodeCertificateBody reads the five fields between the key epoch and the
// timestamp of layout 1: the DKG attempt id, the account key and address,
// the DKG attestations and the activation tests.
func decodeCertificateBody(dec *canonical.Decoder, cert *AccountCertificate) error {
	err := decodeCertificateKey(dec, cert)
	if err != nil {
		return err
	}

	elems, err := dec.Repeated()
	if err != nil {
		return fmt.Errorf("%w: reading the DKG attestation list: %w", ErrInvalid, err)
	}

	cert.DKGAttestations, err = decodeDKGAttestations(elems)
	if err != nil {
		return err
	}

	return decodeCertificateActivationTests(dec, cert)
}

// decodeCertificateKey reads the attempt id, the account public key and the
// address, which both layouts write after the key epoch.
func decodeCertificateKey(dec *canonical.Decoder, cert *AccountCertificate) error {
	var err error

	cert.DKGAttemptID, err = decodeUUIDField(dec, "dkg_attempt_id")
	if err != nil {
		return err
	}

	raw, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading public_key: %w", ErrInvalid, err)
	}

	cert.PublicKey = cloneBytes(raw)

	cert.Address, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading address: %w", ErrInvalid, err)
	}

	return nil
}

// decodeCertificateActivationTests reads the activation test list of either
// layout.
func decodeCertificateActivationTests(dec *canonical.Decoder, cert *AccountCertificate) error {
	elems, err := dec.Repeated()
	if err != nil {
		return fmt.Errorf("%w: reading the activation test list: %w", ErrInvalid, err)
	}

	cert.ActivationTests, err = decodeActivationTests(elems)

	return err
}

// decodeDKGAttestations reads the (canonical, identity signature) pairs
// Canonical writes the DKG attestations as. An empty list decodes to nil,
// and a pair of two empty fields -- the shape Canonical writes a nil element
// as -- decodes back to a nil element.
func decodeDKGAttestations(elems [][]byte) ([]*DKGAttestation, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	attestations := make([]*DKGAttestation, len(elems))

	for i, raw := range elems {
		pair, err := decodeSignedPair(raw, "DKG attestation")
		if err != nil {
			return nil, fmt.Errorf("%w: reading DKG attestation %d: %w", ErrInvalid, i, err)
		}

		if pair.isNilElement() {
			continue
		}

		attestations[i], err = decodeOneDKGAttestation(pair.Canonical)
		if err != nil {
			return nil, fmt.Errorf("reading DKG attestation %d: %w", i, err)
		}

		attestations[i].IdentitySignature = cloneBytes(pair.Signature)
	}

	return attestations, nil
}

// decodeOneDKGAttestation reads the ten fields DKGAttestation.Canonical
// writes. IdentitySignature is not one of them -- Canonical excludes it,
// because the signature stands over these very bytes -- so it travels beside
// them in the pair and the caller sets it.
func decodeOneDKGAttestation(raw []byte) (*DKGAttestation, error) {
	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a DKG attestation: %w", ErrInvalid, err)
	}

	var att DKGAttestation

	err = decodeDKGAttestationHeader(dec, &att)
	if err != nil {
		return nil, err
	}

	err = decodeDKGAttestationResult(dec, &att)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing a DKG attestation decode: %w", ErrInvalid, err)
	}

	return &att, nil
}

// decodeDKGAttestationHeader reads the version, the account id, the account
// manifest hash, the key epoch and the attempt id.
func decodeDKGAttestationHeader(dec *canonical.Decoder, att *DKGAttestation) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the DKG attestation version: %w", ErrInvalid, err)
	}

	if version != DKGAttestationVersion {
		return fmt.Errorf(
			"%w: DKG attestation version %d, want %d", ErrUnsupported, version, DKGAttestationVersion)
	}

	att.Version = DKGAttestationVersion

	att.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}

	att.AccountManifestHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading account_manifest_hash: %w", ErrInvalid, err)
	}

	att.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading key_epoch: %w", ErrInvalid, err)
	}

	att.AttemptID, err = decodeUUIDField(dec, "attempt_id")

	return err
}

// decodeDKGAttestationResult reads what the ceremony produced: the account
// public key and address, the attesting signer with the identity key that
// lets a certificate be verified offline, and the timestamp.
func decodeDKGAttestationResult(dec *canonical.Decoder, att *DKGAttestation) error {
	raw, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading the DKG attestation public_key: %w", ErrInvalid, err)
	}

	att.PublicKey = cloneBytes(raw)

	att.Address, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the DKG attestation address: %w", ErrInvalid, err)
	}

	att.SignerID, err = decodeUUIDField(dec, "signer_id")
	if err != nil {
		return err
	}

	raw, err = dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading the DKG attestation identity public key: %w", ErrInvalid, err)
	}

	att.IdentityPublicKey = identity.PublicKey(cloneBytes(raw))

	att.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading the DKG attestation created_at_unix_ms: %w", ErrInvalid, err)
	}

	return nil
}

// decodeActivationTests reads one activation test out of each element of the
// Repeated field Canonical wrote them into. An empty list decodes to nil. A
// nil element cannot be recovered: Canonical writes one as the four empty
// fields a zero-valued ActivationTest produces, so it comes back non-nil.
func decodeActivationTests(elems [][]byte) ([]*ActivationTest, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	tests := make([]*ActivationTest, len(elems))

	for i, raw := range elems {
		var err error

		tests[i], err = decodeActivationTest(raw)
		if err != nil {
			return nil, fmt.Errorf("reading activation test %d: %w", i, err)
		}
	}

	return tests, nil
}

// decodeActivationTest reads the four fields ActivationTest.canonical writes.
func decodeActivationTest(raw []byte) (*ActivationTest, error) {
	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding an activation test: %w", ErrInvalid, err)
	}

	elems, err := dec.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the activation test quorum: %w", ErrInvalid, err)
	}

	var test ActivationTest

	test.QuorumSignerIDs, err = decodeSignerIDs(elems)
	if err != nil {
		return nil, err
	}

	test.ChallengeHash, err = dec.String()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the activation test challenge_hash: %w", ErrInvalid, err)
	}

	signature, err := dec.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the activation test signature: %w", ErrInvalid, err)
	}

	test.Signature = cloneBytes(signature)

	err = decodeActivationTestAttestations(dec, &test)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing an activation test decode: %w", ErrInvalid, err)
	}

	return &test, nil
}

// decodeActivationTestAttestations reads the per-signer attestations that
// close an activation test.
func decodeActivationTestAttestations(dec *canonical.Decoder, test *ActivationTest) error {
	elems, err := dec.Repeated()
	if err != nil {
		return fmt.Errorf("%w: reading the activation attestation list: %w", ErrInvalid, err)
	}

	test.Attestations, err = decodeActivationAttestations(elems)

	return err
}

// decodeActivationAttestations reads the (canonical, identity signature)
// pairs ActivationTest.canonical writes its attestations as, with the same
// empty-pair-is-a-nil-element convention decodeDKGAttestations uses.
func decodeActivationAttestations(elems [][]byte) ([]*ActivationAttestation, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	attestations := make([]*ActivationAttestation, len(elems))

	for i, raw := range elems {
		pair, err := decodeSignedPair(raw, "activation attestation")
		if err != nil {
			return nil, fmt.Errorf("%w: reading activation attestation %d: %w", ErrInvalid, i, err)
		}

		if pair.isNilElement() {
			continue
		}

		attestations[i], err = decodeOneActivationAttestation(pair.Canonical)
		if err != nil {
			return nil, fmt.Errorf("reading activation attestation %d: %w", i, err)
		}

		attestations[i].IdentitySignature = cloneBytes(pair.Signature)
	}

	return attestations, nil
}

// decodeOneActivationAttestation reads the nine fields
// ActivationAttestation.Canonical writes. IdentitySignature is not one of
// them, for the reason decodeOneDKGAttestation gives; it travels beside them.
func decodeOneActivationAttestation(raw []byte) (*ActivationAttestation, error) {
	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding an activation attestation: %w", ErrInvalid, err)
	}

	var att ActivationAttestation

	err = decodeActivationAttestationHeader(dec, &att)
	if err != nil {
		return nil, err
	}

	elems, err := dec.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the activation attestation quorum: %w", ErrInvalid, err)
	}

	att.QuorumSignerIDs, err = decodeSignerIDs(elems)
	if err != nil {
		return nil, err
	}

	att.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return nil, fmt.Errorf(
			"%w: reading the activation attestation created_at_unix_ms: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing an activation attestation decode: %w", ErrInvalid, err)
	}

	return &att, nil
}

// decodeActivationAttestationHeader reads the version, the three ids and the
// challenge hash that open an activation attestation.
func decodeActivationAttestationHeader(dec *canonical.Decoder, att *ActivationAttestation) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the activation attestation version: %w", ErrInvalid, err)
	}

	if version != ActivationAttestationVersion {
		return fmt.Errorf(
			"%w: activation attestation version %d, want %d", ErrUnsupported, version, ActivationAttestationVersion)
	}

	att.Version = ActivationAttestationVersion

	att.SignerID, err = decodeUUIDField(dec, "signer_id")
	if err != nil {
		return err
	}

	att.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}

	att.AccountManifestHash, err = dec.String()
	if err != nil {
		return fmt.Errorf(
			"%w: reading the activation attestation account_manifest_hash: %w", ErrInvalid, err)
	}

	att.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf(
			"%w: reading the activation attestation key_epoch: %w", ErrInvalid, err)
	}

	att.AttemptID, err = decodeUUIDField(dec, "attempt_id")
	if err != nil {
		return err
	}

	att.ChallengeHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the activation attestation challenge_hash: %w", ErrInvalid, err)
	}

	return nil
}

// decodeCertificateAcceptances reads the (canonical, identity signature)
// pairs the container encoding writes the acceptances as -- the only place
// they appear, since AccountCertificate.Canonical excludes them. Same
// conventions as the attestations above: an empty list decodes to nil, and a
// pair of two empty fields to a nil element.
func decodeCertificateAcceptances(elems [][]byte) ([]*CertificateAcceptance, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	acceptances := make([]*CertificateAcceptance, len(elems))

	for i, raw := range elems {
		pair, err := decodeSignedPair(raw, "certificate acceptance")
		if err != nil {
			return nil, fmt.Errorf("%w: reading certificate acceptance %d: %w", ErrInvalid, i, err)
		}

		if pair.isNilElement() {
			continue
		}

		acceptances[i], err = decodeOneCertificateAcceptance(pair.Canonical)
		if err != nil {
			return nil, fmt.Errorf("reading certificate acceptance %d: %w", i, err)
		}

		acceptances[i].IdentitySignature = cloneBytes(pair.Signature)
	}

	return acceptances, nil
}

// decodeOneCertificateAcceptance reads the seven fields
// CertificateAcceptance.Canonical writes. IdentitySignature is not one of
// them, for the reason decodeOneDKGAttestation gives; it travels beside them.
func decodeOneCertificateAcceptance(raw []byte) (*CertificateAcceptance, error) {
	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a certificate acceptance: %w", ErrInvalid, err)
	}

	version, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the certificate acceptance version: %w", ErrInvalid, err)
	}

	if version != CertificateAcceptanceVersion {
		return nil, fmt.Errorf(
			"%w: certificate acceptance version %d, want %d", ErrUnsupported, version, CertificateAcceptanceVersion)
	}

	acc := CertificateAcceptance{
		Version:             CertificateAcceptanceVersion,
		SignerID:            uuid.UUID{},
		AccountID:           uuid.UUID{},
		AccountManifestHash: "",
		KeyEpoch:            0,
		CertificateHash:     "",
		CreatedAtUnixMs:     0,
		IdentitySignature:   nil,
	}

	acc.SignerID, err = decodeUUIDField(dec, "signer_id")
	if err != nil {
		return nil, err
	}

	acc.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return nil, err
	}
	acc.AccountManifestHash, err = dec.String()
	if err != nil {
		return nil, fmt.Errorf(
			"%w: reading the certificate acceptance account_manifest_hash: %w", ErrInvalid, err)
	}
	acc.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf(
			"%w: reading the certificate acceptance key_epoch: %w", ErrInvalid, err)
	}

	err = decodeAcceptanceTail(dec, &acc)
	if err != nil {
		return nil, err
	}

	return &acc, nil
}

// decodeAcceptanceTail reads the certificate hash and the timestamp that
// close a certificate acceptance, and finishes the decode.
func decodeAcceptanceTail(dec *canonical.Decoder, acc *CertificateAcceptance) error {
	var err error

	acc.CertificateHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the certificate acceptance certificate_hash: %w", ErrInvalid, err)
	}

	acc.CreatedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading the certificate acceptance created_at_unix_ms: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return fmt.Errorf("%w: finishing a certificate acceptance decode: %w", ErrInvalid, err)
	}

	return nil
}

// signedPair is the two-field block an attestation or an acceptance travels
// in: its canonical bytes and the identity signature over them, the same pair
// relay V1's own frames (vks.relay.v1, module vks-proto/vks/relay) carry.
// Both fields empty is how AccountCertificate.Canonical writes a nil element.
type signedPair struct {
	Canonical []byte
	Signature []byte
}

// isNilElement reports whether the pair is the one Canonical writes for a nil
// element: two empty fields. No artifact encodes to zero bytes, so this
// cannot collide with a real one.
func (p signedPair) isNilElement() bool {
	return len(p.Canonical) == 0 && len(p.Signature) == 0
}

// decodeSignedPair reads one such block. A nil element is returned as it is,
// for the caller to recognise; anything else carrying an empty Canonical is
// rejected by the artifact decoder it is handed to.
//
// `what` names the block in the error, so a rejection says which list it came
// from without echoing anything the sender supplied.
func decodeSignedPair(raw []byte, what string) (signedPair, error) {
	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return signedPair{}, fmt.Errorf("%w: decoding a %s block: %w", ErrInvalid, what, err)
	}

	payload, err := dec.Bytes()
	if err != nil {
		return signedPair{}, fmt.Errorf("%w: reading the %s canonical bytes: %w", ErrInvalid, what, err)
	}

	signature, err := dec.Bytes()
	if err != nil {
		return signedPair{}, fmt.Errorf(
			"%w: reading the %s identity signature: %w", ErrInvalid, what, err)
	}

	err = dec.Finish()
	if err != nil {
		return signedPair{}, fmt.Errorf("%w: finishing a %s block decode: %w", ErrInvalid, what, err)
	}

	return signedPair{Canonical: payload, Signature: signature}, nil
}

// decodeSignerIDs reads a Repeated field of raw sixteen-byte signer ids --
// the shape both ActivationTest and ActivationAttestation write a quorum as.
// An empty list decodes to nil.
func decodeSignerIDs(elems [][]byte) ([]uuid.UUID, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	ids := make([]uuid.UUID, len(elems))

	for i, raw := range elems {
		var err error

		ids[i], err = uuid.FromBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: reading quorum signer %d: %w", ErrInvalid, i, err)
		}
	}

	return ids, nil
}

// decodeUUIDField reads one field as a sixteen-byte uuid. `name` names the
// field in the error, which is what tells a malformed account_id from a
// malformed attempt_id when both are the same width.
func decodeUUIDField(dec *canonical.Decoder, name string) (uuid.UUID, error) {
	raw, err := dec.Bytes()
	if err != nil {
		return uuid.UUID{}, fmt.Errorf("%w: reading %s: %w", ErrInvalid, name, err)
	}

	id, err := uuid.FromBytes(raw)
	if err != nil {
		return uuid.UUID{}, fmt.Errorf("%w: reading %s: %w", ErrInvalid, name, err)
	}

	return id, nil
}

// cloneBytes copies a decoded field out of the caller's buffer, mapping an
// empty field to nil. The copy is what keeps a decoded artifact from changing
// under a caller that reuses its read buffer; the nil is the same convention
// an empty list follows, so a certificate whose signature or public key was
// absent decodes to a value equal to the one encoded rather than to one
// differing only in nil-ness.
func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}

	return bytes.Clone(b)
}
