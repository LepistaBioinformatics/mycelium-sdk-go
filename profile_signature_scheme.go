package mycelium

// signatureScheme is one of the two signatures a profile can carry.
//
// Each header accepts exactly one algorithm: an Ed25519 token in the
// post-quantum header (or the reverse) is an unsupported algorithm, so a
// signature can never stand in for the other.
type signatureScheme int

const (
	classicalScheme signatureScheme = iota
	postQuantumScheme
)

const (
	classicalAlgorithm   = "EdDSA"
	postQuantumAlgorithm = "ML-DSA-65"
)

// algorithm is the only alg the scheme's header accepts.
func (s signatureScheme) algorithm() string {
	if s == postQuantumScheme {
		return postQuantumAlgorithm
	}
	return classicalAlgorithm
}

// maxBytes is the largest accepted header value.
func (s signatureScheme) maxBytes() int {
	if s == postQuantumScheme {
		return MaxProfileSignaturePQBytes
	}
	return MaxProfileSignatureBytes
}

// missingReason is reported when the header is absent or empty.
func (s signatureScheme) missingReason() string {
	if s == postQuantumScheme {
		return ReasonMissingPostQuantumSignature
	}
	return ReasonMissingSignature
}
