package mycelium

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Strict, local verification of the downstream profile signature.
//
// Contract (shared with the gateway, the Python, JavaScript and Rust
// verifiers):
//
//   - x-mycelium-profile-signature is a compact JWS, alg EdDSA, with the key
//     version as kid in the protected header;
//   - x-mycelium-profile-signature-pq is a second compact JWS over the same
//     claims, alg ML-DSA-65 (pure FIPS 204, empty context), required and read
//     only under the dual policy;
//   - claims {iat, ph, aud}: ph is the unpadded Base64URL SHA-256 of the exact
//     x-mycelium-profile value; iat is checked against a symmetric, inclusive
//     tolerance window; aud is compared with the configured audience
//     (mandatory for a configured downstream, see ProfileSignatureVerifier).
//
// Checks run in a fixed precedence so every verifier reports the same reason.
// The profile is only decoded after the signature, claims, time window and
// hash are accepted. No network, file or environment access happens here;
// the keys come from the JWKS cache of ProfileSignatureVerifier.

var (
	forbiddenHeaderMembers = []string{"crit", "b64", "jku", "jwk", "x5u", "x5c"}
	canonicalUnsigned      = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	segmentEncoding        = base64.RawURLEncoding.Strict()
)

const encodedDigestLength = 43

// ProfileHeaderHash returns the unpadded Base64URL SHA-256 of the exact
// profile header value (the ph claim).
func ProfileHeaderHash(profileHeader string) string {
	digest := sha256.Sum256([]byte(profileHeader))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// signatureRules is one verification pass: the trusted keys at an instant,
// the tolerance, the optional expected audience and the policy. Immutable. The
// JWKS-backed ProfileSignatureVerifier builds one per request from its
// cached keys; the contract tests build one directly (with or without an
// audience, so the shared vectors exercise both cases).
type signatureRules struct {
	keys             *TrustedProfileKeys
	toleranceSeconds uint64
	expectedAudience *string
	policy           ProfileSignaturePolicy
}

// verifyAt checks that the signature headers authenticate the profile header
// at nowSeconds. The Ed25519 signature is always required and its reason
// wins. Under the dual policy the ML-DSA-65 signature is required as well
// and checked by the same rules against the same profile, audience and time
// window; under classical it is ignored. It returns a *ProfileSignatureError
// with a stable Reason on rejection and does not decode the profile.
func (r signatureRules) verifyAt(headers SignedProfileHeaders, nowSeconds uint64) error {
	if headers.Profile == "" {
		return NewProfileSignatureError(ReasonMissingProfile)
	}

	if err := r.verifyToken(headers.Profile, headers.Signature, classicalScheme, nowSeconds); err != nil {
		return err
	}
	if !r.policy.RequiresPostQuantum() {
		return nil
	}
	return r.verifyToken(headers.Profile, headers.PostQuantumSignature, postQuantumScheme, nowSeconds)
}

// verifyToken checks that one signature header authenticates profileHeader:
// the check both schemes share, in the precedence shared with every SDK.
func (r signatureRules) verifyToken(profileHeader, signatureHeader string, scheme signatureScheme, nowSeconds uint64) error {
	parts, err := splitToken(signatureHeader, scheme)
	if err != nil {
		return err
	}
	isAuthentic, err := r.selectKey(parts[0], scheme)
	if err != nil {
		return err
	}
	payload, err := verifySegments(parts, isAuthentic)
	if err != nil {
		return err
	}
	claims, err := parseClaims(payload)
	if err != nil {
		return err
	}
	return r.checkClaims(claims, profileHeader, nowSeconds)
}

// verifyAndDecodeAt verifies the signatures, then decodes the profile
// (invalid_profile when the authenticated header does not decode).
func (r signatureRules) verifyAndDecodeAt(headers SignedProfileHeaders, nowSeconds uint64) (*Profile, error) {
	if err := r.verifyAt(headers, nowSeconds); err != nil {
		return nil, err
	}

	profile, err := DecodeAndDecompressProfileFromBase64(headers.Profile)
	if err != nil {
		return nil, NewProfileSignatureError(ReasonInvalidProfile)
	}
	return profile, nil
}

func currentSeconds() uint64 {
	return uint64(time.Now().Unix())
}

func splitToken(signatureHeader string, scheme signatureScheme) ([]string, error) {
	if signatureHeader == "" {
		return nil, NewProfileSignatureError(scheme.missingReason())
	}

	parts := strings.Split(signatureHeader, ".")
	if len(signatureHeader) > scheme.maxBytes() || len(parts) != 3 {
		return nil, NewProfileSignatureError(ReasonMalformedSignature)
	}
	return parts, nil
}

// decodeSegment decodes strict, unpadded Base64URL. The standard decoder
// skips CR/LF, which a strict verifier must not tolerate.
func decodeSegment(segment string) ([]byte, error) {
	if strings.ContainsAny(segment, "\r\n") {
		return nil, errors.New("line break in segment")
	}
	return segmentEncoding.DecodeString(segment)
}

func decodeObject(segment string) (map[string]json.RawMessage, bool) {
	raw, err := decodeSegment(segment)
	if err != nil {
		return nil, false
	}

	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || members == nil {
		return nil, false
	}
	return members, true
}

func stringMember(members map[string]json.RawMessage, name string) (string, bool) {
	raw, present := members[name]
	if !present {
		return "", false
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

// selectKey returns the signature check of the trusted key named by a
// protected header that carries the scheme's algorithm and nothing unsafe.
func (r signatureRules) selectKey(headerSegment string, scheme signatureScheme) (func(message, signature []byte) bool, error) {
	header, ok := decodeObject(headerSegment)
	if !ok {
		return nil, NewProfileSignatureError(ReasonMalformedSignature)
	}

	if alg, ok := stringMember(header, "alg"); !ok || alg != scheme.algorithm() {
		return nil, NewProfileSignatureError(ReasonUnsupportedAlgorithm)
	}
	for _, member := range forbiddenHeaderMembers {
		if _, present := header[member]; present {
			return nil, NewProfileSignatureError(ReasonMalformedSignature)
		}
	}

	kid, ok := stringMember(header, "kid")
	isAuthentic, trusted := r.keys.signatureCheckFor(kid, scheme)
	if !ok || !trusted {
		return nil, NewProfileSignatureError(ReasonUnknownKey)
	}
	return isAuthentic, nil
}

func verifySegments(parts []string, isAuthentic func(message, signature []byte) bool) ([]byte, error) {
	payload, err := decodeSegment(parts[1])
	if err != nil {
		return nil, NewProfileSignatureError(ReasonMalformedSignature)
	}
	signature, err := decodeSegment(parts[2])
	if err != nil {
		return nil, NewProfileSignatureError(ReasonMalformedSignature)
	}

	if !isAuthentic([]byte(parts[0]+"."+parts[1]), signature) {
		return nil, NewProfileSignatureError(ReasonInvalidSignature)
	}
	return payload, nil
}

type signedClaims struct {
	iat uint64
	ph  string
	aud string
}

func parseClaims(payload []byte) (signedClaims, error) {
	invalid := NewProfileSignatureError(ReasonInvalidClaims)

	var members map[string]json.RawMessage
	if json.Unmarshal(payload, &members) != nil || members == nil {
		return signedClaims{}, invalid
	}

	iat, iatOK := safeTimestamp(members["iat"])
	ph, phOK := stringMember(members, "ph")
	aud, audOK := stringMember(members, "aud")
	if !iatOK || !phOK || !isCanonicalHash(ph) || !audOK || strings.TrimSpace(aud) == "" {
		return signedClaims{}, invalid
	}
	return signedClaims{iat: iat, ph: ph, aud: aud}, nil
}

// safeTimestamp accepts only a JSON integer literal in [0, 2^53 - 1]:
// floats, exponents, strings, booleans and negatives are rejected.
func safeTimestamp(raw json.RawMessage) (uint64, bool) {
	literal := string(bytes.TrimSpace(raw))
	if !canonicalUnsigned.MatchString(literal) {
		return 0, false
	}
	value, err := strconv.ParseUint(literal, 10, 64)
	return value, err == nil && value <= MaxSafeTimestampSeconds
}

func isCanonicalHash(value string) bool {
	if len(value) != encodedDigestLength {
		return false
	}
	raw, err := decodeSegment(value)
	return err == nil && len(raw) == sha256.Size &&
		base64.RawURLEncoding.EncodeToString(raw) == value
}

func (r signatureRules) checkClaims(claims signedClaims, profileHeader string, nowSeconds uint64) error {
	if absoluteDifference(nowSeconds, claims.iat) > r.toleranceSeconds {
		return NewProfileSignatureError(ReasonTimestampOutOfTolerance)
	}

	received := ProfileHeaderHash(profileHeader)
	if subtle.ConstantTimeCompare([]byte(received), []byte(claims.ph)) != 1 {
		return NewProfileSignatureError(ReasonProfileHashMismatch)
	}

	if r.expectedAudience != nil && claims.aud != *r.expectedAudience {
		return NewProfileSignatureError(ReasonAudienceMismatch)
	}
	return nil
}

func absoluteDifference(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

// readSignatureKeyVersion returns the canonical kid named by a signature's
// protected header. Only such a kid justifies a JWKS refetch: a missing or
// non-canonical kid never triggers network work.
func readSignatureKeyVersion(signatureHeader string) (string, bool) {
	protected, _, _ := strings.Cut(signatureHeader, ".")
	header, ok := decodeObject(protected)
	if !ok {
		return "", false
	}
	kid, ok := stringMember(header, "kid")
	return kid, ok && IsCanonicalKeyVersion(kid)
}
