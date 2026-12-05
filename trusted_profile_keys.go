package mycelium

import (
	"crypto/ed25519"
	"encoding/json"

	"filippo.io/mldsa"
)

// jwksSetting labels configuration errors about a published key set.
const jwksSetting = "profile JWKS"

// TrustedProfileKeys holds the public keys a downstream service trusts, by
// key version (the JWS kid).
//
// It is read from the gateway profile JWKS and is immutable. One kid names
// up to two keys, told apart by their algorithm: Ed25519 and ML-DSA-65.
// Reading is tolerant of the document and strict with each entry: an entry
// that is not exactly one of the two key forms (another key type, a private
// member, a wrong length, a non-canonical kid) is skipped, so a gateway can
// publish key types this verifier does not know yet. A kid listed twice for
// the same algorithm is ambiguous and trusted for neither. A document with
// no usable key is refused, so a verifier keeps its last valid set.
type TrustedProfileKeys struct {
	classical   map[string]ed25519.PublicKey
	postQuantum map[string]*mldsa.PublicKey
}

func emptyTrustedProfileKeys() *TrustedProfileKeys {
	return &TrustedProfileKeys{
		classical:   map[string]ed25519.PublicKey{},
		postQuantum: map[string]*mldsa.PublicKey{},
	}
}

// ParseTrustedProfileKeys parses a JWKS document ({"keys": [...]}). It
// returns a *ProfileSignatureConfigurationError when the document is not a
// key set or leaves no usable key.
func ParseTrustedProfileKeys(document []byte) (*TrustedProfileKeys, error) {
	var top map[string]json.RawMessage
	if json.Unmarshal(document, &top) != nil {
		return nil, invalidJWKS("is not a JSON object")
	}

	var entries []json.RawMessage
	if json.Unmarshal(top["keys"], &entries) != nil || len(entries) == 0 {
		return nil, invalidJWKS("has no keys array")
	}

	keys := emptyTrustedProfileKeys()
	ambiguousClassical, ambiguousPostQuantum := map[string]bool{}, map[string]bool{}
	for _, entry := range entries {
		var members map[string]json.RawMessage
		if json.Unmarshal(entry, &members) != nil || members == nil {
			continue
		}
		if kid, key, ok := parseEd25519JWK(members); ok {
			trustOrMarkAmbiguous(keys.classical, ambiguousClassical, kid, key)
		} else if kid, key, ok := parseMLDSAJWK(members); ok {
			trustOrMarkAmbiguous(keys.postQuantum, ambiguousPostQuantum, kid, key)
		}
	}
	for kid := range ambiguousClassical {
		delete(keys.classical, kid)
	}
	for kid := range ambiguousPostQuantum {
		delete(keys.postQuantum, kid)
	}

	if keys.Len() == 0 {
		return nil, invalidJWKS("has no usable key")
	}
	return keys, nil
}

// trustOrMarkAmbiguous trusts key under kid, remembering a kid listed twice.
func trustOrMarkAmbiguous[Key any](keys map[string]Key, ambiguous map[string]bool, kid string, key Key) {
	if _, listed := keys[kid]; listed {
		ambiguous[kid] = true
	}
	keys[kid] = key
}

// Len returns the number of trusted keys, of both algorithms.
func (k *TrustedProfileKeys) Len() int { return len(k.classical) + len(k.postQuantum) }

// Has reports whether kid selects a trusted Ed25519 key.
func (k *TrustedProfileKeys) Has(kid string) bool {
	_, ok := k.classical[kid]
	return ok
}

// HasPostQuantum reports whether kid selects a trusted ML-DSA-65 key.
func (k *TrustedProfileKeys) HasPostQuantum(kid string) bool {
	_, ok := k.postQuantum[kid]
	return ok
}

// signatureCheckFor returns the check of a raw signature over a message
// under the key kid names for scheme, when that key is trusted.
func (k *TrustedProfileKeys) signatureCheckFor(kid string, scheme signatureScheme) (func(message, signature []byte) bool, bool) {
	if !IsCanonicalKeyVersion(kid) {
		return nil, false
	}

	if scheme == postQuantumScheme {
		key, trusted := k.postQuantum[kid]
		return func(message, signature []byte) bool {
			// Pure ML-DSA-65 (FIPS 204) with the empty context string.
			return mldsa.Verify(key, message, signature, nil) == nil
		}, trusted
	}

	key, trusted := k.classical[kid]
	return func(message, signature []byte) bool {
		return len(signature) == ed25519.SignatureSize && ed25519.Verify(key, message, signature)
	}, trusted
}

// parseEd25519JWK reads one Ed25519 public key: kty OKP, crv Ed25519,
// canonical kid, 32-byte unpadded Base64URL x; use and alg optional but,
// when present, sig and EdDSA; never d. Unknown members are ignored
// (RFC 7517). It reports false for any other entry.
func parseEd25519JWK(members map[string]json.RawMessage) (string, ed25519.PublicKey, bool) {
	if _, private := members["d"]; private {
		return "", nil, false
	}
	if !hasMember(members, "kty", "OKP", true) ||
		!hasMember(members, "crv", "Ed25519", true) ||
		!hasMember(members, "use", "sig", false) ||
		!hasMember(members, "alg", classicalAlgorithm, false) {
		return "", nil, false
	}

	kid, ok := stringMember(members, "kid")
	if !ok || !IsCanonicalKeyVersion(kid) {
		return "", nil, false
	}
	x, ok := stringMember(members, "x")
	if !ok {
		return "", nil, false
	}
	raw, err := decodeSegment(x)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "", nil, false
	}
	return kid, ed25519.PublicKey(raw), true
}

// hasMember reports whether a JWK member is the expected string; an absent
// member passes only when it is not required.
func hasMember(members map[string]json.RawMessage, name, expected string, required bool) bool {
	if _, present := members[name]; !present {
		return !required
	}
	value, ok := stringMember(members, name)
	return ok && value == expected
}

func invalidJWKS(problem string) error {
	return NewProfileSignatureConfigurationError(jwksSetting + " " + problem)
}
