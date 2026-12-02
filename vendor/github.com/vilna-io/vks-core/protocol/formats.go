package protocol

import "fmt"

// formatSpec is one row of the address-format table: the family a format
// belongs to, the suite its signatures are nominally made under, and the
// CAIP-2 namespace its chain ids carry. An empty Suite marks a script
// format -- the format addresses a script rather than one public key, so
// no single-key suite derives it.
type formatSpec struct {
	Family    Family
	Suite     Suite
	Namespace string
}

// The CAIP-2 namespaces the vocabulary serves, named so that the tables
// below spell them once.
const (
	namespaceEIP155 = "eip155"
	namespaceBIP122 = "bip122"
	namespaceTron   = "tron"
	namespaceSolana = "solana"
)

// The one table the address-format lookups are derived from. FamilyOf,
// SuiteOf, NamespaceOf and FamilyOfChainGID all read it, so a format added
// to the ENUM block without a row here is refused by the exhaustive linter
// (map mode) before anything downstream can ask a question the table does
// not answer. The thirteen rows are the whole vocabulary, byte for byte the
// answers the switches they replaced gave.
//
//nolint:gochecknoglobals // the table IS the feature: one package-level catalogue every format lookup derives from, the same shape as chain/registry.go
var formats = map[AddressFormat]formatSpec{
	AddressFormatEVM:           {Family: FamilyEVM, Suite: SuiteCBMPCEcdsaMPACv1, Namespace: namespaceEIP155},
	AddressFormatSolana:        {Family: FamilySolana, Suite: SuiteCBMPCEddsaMPACv1, Namespace: namespaceSolana},
	AddressFormatTron:          {Family: FamilyTron, Suite: SuiteCBMPCEcdsaMPACv1, Namespace: namespaceTron},
	AddressFormatP2PKH:         {Family: FamilyBitcoin, Suite: SuiteCBMPCEcdsaMPACv1, Namespace: namespaceBIP122},
	AddressFormatP2SH:          {Family: FamilyBitcoin, Suite: SuiteCBMPCEcdsaMPACv1, Namespace: namespaceBIP122},
	AddressFormatP2WPKH:        {Family: FamilyBitcoin, Suite: SuiteCBMPCEcdsaMPACv1, Namespace: namespaceBIP122},
	AddressFormatP2WSH:         {Family: FamilyBitcoin, Suite: "", Namespace: namespaceBIP122},
	AddressFormatP2TR:          {Family: FamilyBitcoin, Suite: SuiteCBMPCSchnorrMPACv1, Namespace: namespaceBIP122},
	AddressFormatP2PKHTestnet:  {Family: FamilyBitcoin, Suite: SuiteCBMPCEcdsaMPACv1, Namespace: namespaceBIP122},
	AddressFormatP2SHTestnet:   {Family: FamilyBitcoin, Suite: SuiteCBMPCEcdsaMPACv1, Namespace: namespaceBIP122},
	AddressFormatP2WPKHTestnet: {Family: FamilyBitcoin, Suite: SuiteCBMPCEcdsaMPACv1, Namespace: namespaceBIP122},
	AddressFormatP2WSHTestnet:  {Family: FamilyBitcoin, Suite: "", Namespace: namespaceBIP122},
	AddressFormatP2TRTestnet:   {Family: FamilyBitcoin, Suite: SuiteCBMPCSchnorrMPACv1, Namespace: namespaceBIP122},
}

// The namespaces a chain id can carry, mapped onto the family that serves
// it, derived from formats rather than written beside it: the namespace→
// family fact lives only in the table's rows, so a family added there is
// answerable here without a second edit to drift away from the first. It
// exists as its own lookup because a chain id reaches the protocol before
// any address format does -- FamilyOfChainGID answers for identifiers no
// account holds yet.
//
//nolint:gochecknoglobals // one package-level catalogue FamilyOfChainGID derives from, the same shape as formats above
var namespaces = deriveNamespaces()

// deriveNamespaces inverts the namespace column of formats. Every row that
// shares a namespace must name the same family -- one namespace, one
// family, or FamilyOfChainGID would answer differently for two formats of
// the same chain id space -- and the panic makes a table that breaks that
// impossible to ship: the same class of build-time vocabulary mistake the
// suite/profile agreement in chain names.
func deriveNamespaces() map[string]Family {
	byNamespace := make(map[string]Family, len(formats))

	for _, spec := range formats {
		if seen, ok := byNamespace[spec.Namespace]; ok && seen != spec.Family {
			panic(fmt.Sprintf("protocol: namespace %q is served by both %q and %q", spec.Namespace, seen, spec.Family))
		}

		byNamespace[spec.Namespace] = spec.Family
	}

	return byNamespace
}
