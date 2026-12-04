package mycelium

import (
	"encoding/json"

	"filippo.io/mldsa"
)

// parseMLDSAJWK reads one ML-DSA-65 public key (RFC 9964): kty AKP, alg
// ML-DSA-65 (required), canonical kid, pub the raw 1952-byte key as unpadded
// Base64URL; use optional but, when present, sig; never priv or d. Unknown
// members are ignored (RFC 7517). It reports false for any other entry.
func parseMLDSAJWK(members map[string]json.RawMessage) (string, *mldsa.PublicKey, bool) {
	for _, private := range []string{"priv", "d"} {
		if _, present := members[private]; present {
			return "", nil, false
		}
	}
	if !hasMember(members, "kty", "AKP", true) ||
		!hasMember(members, "alg", postQuantumAlgorithm, true) ||
		!hasMember(members, "use", "sig", false) {
		return "", nil, false
	}

	kid, ok := stringMember(members, "kid")
	if !ok || !IsCanonicalKeyVersion(kid) {
		return "", nil, false
	}
	encoded, ok := stringMember(members, "pub")
	if !ok {
		return "", nil, false
	}
	raw, err := decodeSegment(encoded)
	if err != nil || len(raw) != mldsa.MLDSA65PublicKeySize {
		return "", nil, false
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	return kid, key, err == nil
}
