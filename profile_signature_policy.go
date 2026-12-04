package mycelium

import "strings"

// ProfileSignaturePolicy states which signatures a downstream requires on a
// profile.
//
// Classical requires the Ed25519 signature and never reads a post-quantum
// one. Dual requires both, each valid on its own, so the profile stays
// authentic as long as either scheme holds. The default is classical, so a
// service can be upgraded before its gateway signs twice.
type ProfileSignaturePolicy string

const (
	// ProfileSignaturePolicyClassical requires the Ed25519 signature only.
	ProfileSignaturePolicyClassical ProfileSignaturePolicy = "classical"
	// ProfileSignaturePolicyDual requires the Ed25519 and the ML-DSA-65
	// signatures.
	ProfileSignaturePolicyDual ProfileSignaturePolicy = "dual"
)

// RequiresPostQuantum reports whether the ML-DSA-65 signature is required.
func (p ProfileSignaturePolicy) RequiresPostQuantum() bool {
	return p == ProfileSignaturePolicyDual
}

// parsePolicy reads MYC_PROFILE_SIGNATURE_POLICY. A value that is neither
// policy is a configuration error, never the default.
func parsePolicy(environ map[string]string) (ProfileSignaturePolicy, error) {
	raw, ok := environ[ProfileSignaturePolicyEnv]
	if !ok {
		return ProfileSignaturePolicyClassical, nil
	}
	switch policy := ProfileSignaturePolicy(strings.TrimSpace(raw)); policy {
	case ProfileSignaturePolicyClassical, ProfileSignaturePolicyDual:
		return policy, nil
	default:
		return "", NewProfileSignatureConfigurationError(
			ProfileSignaturePolicyEnv + " must be classical or dual")
	}
}
