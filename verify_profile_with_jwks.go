package mycelium

import (
	"context"
	"errors"
)

// VerifyProfileSignature verifies that the signature headers authenticate
// the profile header at the current time with the cached gateway keys and
// the verifier's policy. It returns a *ProfileSignatureError with a stable
// Reason on rejection and does not decode the profile.
func (v *ProfileSignatureVerifier) VerifyProfileSignature(ctx context.Context, headers SignedProfileHeaders) error {
	return v.VerifyProfileSignatureAt(ctx, headers, currentSeconds())
}

// VerifyProfileSignatureAt is VerifyProfileSignature with an explicit clock,
// in Unix seconds.
func (v *ProfileSignatureVerifier) VerifyProfileSignatureAt(ctx context.Context, headers SignedProfileHeaders, nowSeconds uint64) error {
	return v.withCurrentKeys(ctx, headers, func(rules signatureRules) error {
		return rules.verifyAt(headers, nowSeconds)
	})
}

// VerifyAndDecodeProfile verifies the signatures, then decodes the profile
// (invalid_profile when the authenticated header does not decode).
func (v *ProfileSignatureVerifier) VerifyAndDecodeProfile(ctx context.Context, headers SignedProfileHeaders) (*Profile, error) {
	return v.VerifyAndDecodeProfileAt(ctx, headers, currentSeconds())
}

// VerifyAndDecodeProfileAt is VerifyAndDecodeProfile with an explicit clock.
func (v *ProfileSignatureVerifier) VerifyAndDecodeProfileAt(ctx context.Context, headers SignedProfileHeaders, nowSeconds uint64) (*Profile, error) {
	var profile *Profile
	err := v.withCurrentKeys(ctx, headers, func(rules signatureRules) error {
		decoded, err := rules.verifyAndDecodeAt(headers, nowSeconds)
		profile = decoded
		return err
	})
	return profile, err
}

// withCurrentKeys refreshes an expired key set, runs check with the cached
// keys and, on unknown_key for a canonical kid, refetches once (subject to
// the cooldown) and runs check again with the newer keys.
func (v *ProfileSignatureVerifier) withCurrentKeys(ctx context.Context, headers SignedProfileHeaders, check func(signatureRules) error) error {
	v.store.refreshIfStale(ctx)
	keys, generation := v.store.current()

	err := check(v.rules(keys))
	if !v.deservesRefetch(err, headers) || !v.store.refreshAfterUnknownKey(ctx, generation) {
		return err
	}

	keys, _ = v.store.current()
	return check(v.rules(keys))
}

func (v *ProfileSignatureVerifier) rules(keys *TrustedProfileKeys) signatureRules {
	audience := v.expectedAudience
	return signatureRules{
		keys:             keys,
		toleranceSeconds: v.toleranceSeconds,
		expectedAudience: &audience,
		policy:           v.policy,
	}
}

// deservesRefetch reports whether a rejection justifies network work: only
// an unknown but canonical kid does. The post-quantum header counts only
// under the policy that reads it.
func (v *ProfileSignatureVerifier) deservesRefetch(err error, headers SignedProfileHeaders) bool {
	var rejection *ProfileSignatureError
	if !errors.As(err, &rejection) || rejection.Reason != ReasonUnknownKey {
		return false
	}
	if _, canonical := readSignatureKeyVersion(headers.Signature); canonical {
		return true
	}
	if !v.policy.RequiresPostQuantum() {
		return false
	}
	_, canonical := readSignatureKeyVersion(headers.PostQuantumSignature)
	return canonical
}
