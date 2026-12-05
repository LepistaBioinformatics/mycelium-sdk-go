package mycelium

import "time"

// Header keys injected by the Mycelium API Gateway into downstream requests.
//
// These mirror the gateway constants in lib/http_tools/src/settings.rs and the
// sibling SDKs (mycelium-sdk-py, mycelium-sdk-js). Only DefaultProfileKey is
// consumed by the decode/middleware code; the rest are provided for consumers.
const (
	// DefaultProfileKey carries the Base64 + ZSTD compressed JSON Profile.
	DefaultProfileKey = "x-mycelium-profile"
	// DefaultEmailKey carries the authenticated user email.
	DefaultEmailKey = "x-mycelium-email"
	// DefaultScopeKey carries the request scope.
	DefaultScopeKey = "x-mycelium-scope"
	// DefaultMyceliumRoleKey carries the request role.
	DefaultMyceliumRoleKey = "x-mycelium-role"
	// DefaultRequestIDKey carries the request correlation id.
	DefaultRequestIDKey = "x-mycelium-request-id"
	// DefaultConnectionStringKey carries the service connection string.
	DefaultConnectionStringKey = "x-mycelium-connection-string"
	// DefaultTenantIDKey carries the resolved tenant id.
	DefaultTenantIDKey = "x-mycelium-tenant-id"
	// DefaultProfileSignatureKey carries the gateway's compact JWS (EdDSA)
	// over the exact DefaultProfileKey value.
	DefaultProfileSignatureKey = "x-mycelium-profile-signature"
	// DefaultProfileSignaturePQKey carries a second compact JWS (ML-DSA-65)
	// over the same claims as DefaultProfileSignatureKey. The gateway sends
	// it only with postQuantumSignatures = "dual", always together with the
	// Ed25519 one; it is read only under the dual policy.
	DefaultProfileSignaturePQKey = "x-mycelium-profile-signature-pq"
)

// Profile signature verification settings, shared with the gateway and the
// Python, JavaScript and Rust verifiers.
const (
	// ProfileJWKSURLEnv names the URL of the gateway profile JWKS: either
	// the complete endpoint or just the gateway address, to which
	// ProfileJWKSPath is appended (https:// assumed without a scheme). Its
	// presence enables verification; it must be https:// unless
	// ProfileJWKSAllowInsecureHTTPEnv is "true" (development only).
	ProfileJWKSURLEnv = "MYCELIUM_JWKS_URL"
	// ProfileJWKSAllowInsecureHTTPEnv accepts an http:// JWKS URL when
	// "true" (development only). Absent or "false" refuses it.
	ProfileJWKSAllowInsecureHTTPEnv = "MYCELIUM_JWKS_ALLOW_INSECURE_HTTP"
	// ProfileSignatureToleranceEnv optionally overrides the iat tolerance.
	ProfileSignatureToleranceEnv = "MYC_PROFILE_SIGNATURE_TOLERANCE_SECONDS"
	// ProfileSignatureAudienceEnv sets the expected aud claim. Required
	// whenever ProfileJWKSURLEnv is set.
	ProfileSignatureAudienceEnv = "MYC_PROFILE_SIGNATURE_AUDIENCE"
	// ProfileSignaturePolicyEnv selects which signatures are required:
	// "classical" (default when absent) or "dual".
	ProfileSignaturePolicyEnv = "MYC_PROFILE_SIGNATURE_POLICY"
	// DefaultProfileSignatureToleranceSeconds is the symmetric, inclusive
	// iat tolerance.
	DefaultProfileSignatureToleranceSeconds uint64 = 60
	// MaxProfileSignatureToleranceSeconds is the largest accepted iat
	// tolerance (5 minutes). The tolerance is the replay window of a
	// captured signed profile, so a mistyped value must not widen it to
	// hours or days.
	MaxProfileSignatureToleranceSeconds uint64 = 300
	// MaxProfileSignatureBytes bounds the accepted signature header.
	MaxProfileSignatureBytes = 4096
	// MaxProfileSignaturePQBytes bounds the accepted post-quantum signature
	// header (an ML-DSA-65 signature alone is 4412 Base64URL characters).
	MaxProfileSignaturePQBytes = 8192
	// MaxSafeTimestampSeconds is the largest integer every SDK represents
	// exactly (2^53 - 1).
	MaxSafeTimestampSeconds uint64 = 9_007_199_254_740_991
)

// Profile JWKS retrieval limits, shared with every verifier (see
// testdata/profile-signature/jwks-vectors.json "contract").
const (
	// ProfileJWKSPath is where the gateway publishes the profile JWKS.
	ProfileJWKSPath = "/.well-known/mycelium-profile-jwks.json"
	// ProfileJWKSFetchTimeout bounds one JWKS request.
	ProfileJWKSFetchTimeout = 5 * time.Second
	// ProfileJWKSMaxBytes bounds the JWKS response body.
	ProfileJWKSMaxBytes = 64 * 1024
	// ProfileJWKSRefetchCooldown is the minimum interval between JWKS
	// requests not caused by expiry (unknown kid, failed refresh).
	ProfileJWKSRefetchCooldown = 30 * time.Second
	// ProfileJWKSEmptyRetry is the shorter retry interval while no key set
	// was ever downloaded, so a service started before the gateway picks
	// the keys up within seconds once the gateway is reachable.
	ProfileJWKSEmptyRetry = 5 * time.Second
	// ProfileJWKSMaxStale is how long an expired key set stays trusted
	// while refreshes fail (1 day). It bounds how long a key the gateway
	// retired keeps verifying when the JWKS is unreachable; after it,
	// requests fail closed.
	ProfileJWKSMaxStale = 86_400 * time.Second
	// DefaultProfileJWKSMaxAge is the cache lifetime when the response has
	// no usable max-age (12 hours).
	DefaultProfileJWKSMaxAge = 43_200 * time.Second
	// MinProfileJWKSMaxAge and MaxProfileJWKSMaxAge clamp the announced
	// max-age.
	MinProfileJWKSMaxAge = 60 * time.Second
	MaxProfileJWKSMaxAge = 86_400 * time.Second
)
