# mycelium-sdk-go

Mycelium SDK for Go backends — decode the `x-mycelium-profile` header injected by the
Mycelium API Gateway and enforce tenant/account/role authorization with a fluent, typed API.

Part of the Mycelium SDK family, alongside
[`mycelium-sdk-py`](https://github.com/LepistaBioinformatics/mycelium-sdk-py) (Python) and
[`mycelium-sdk-js`](https://github.com/LepistaBioinformatics/mycelium-sdk-js) (Node/TypeScript).
All three have full parity against the gateway's Rust `core::Profile` — the same method
surface (`permitFlags`/`denyFlags`, tenant-wide and admin helpers) and the same wire
contract (`perm` serialized as `"read"`/`"write"`).

## Requirements

- Go **>= 1.25** (raised from 1.23 in `v0.2.0`: the ML-DSA-65 verifier,
  [`filippo.io/mldsa`](https://pkg.go.dev/filippo.io/mldsa), requires `go 1.25.0`; the `gin`
  and `echo` adapter modules already required it)
- ZSTD via [`github.com/klauspost/compress`](https://github.com/klauspost/compress) (pure
  Go, no cgo)
- ML-DSA-65 (FIPS 204) signature verification via `filippo.io/mldsa` (pure Go, no cgo, no
  transitive dependencies; see the [changelog](#changelog) for why it is needed)

## Install

```bash
# Core (framework-agnostic, includes the net/http adapter)
go get github.com/LepistaBioinformatics/mycelium-sdk-go

# Gin adapter (separate module — pulled only if you import it)
go get github.com/LepistaBioinformatics/mycelium-sdk-go/adapters/gin

# Echo adapter (separate module)
go get github.com/LepistaBioinformatics/mycelium-sdk-go/adapters/echo
```

The `gin` and `echo` adapters live in their own modules, so a service that only uses the
core package or the `net/http` adapter never compiles Gin or Echo.

## Core usage

```go
import mycelium "github.com/LepistaBioinformatics/mycelium-sdk-go"

profile, err := mycelium.DecodeAndDecompressProfileFromBase64(headerValue)
if err != nil {
    // handle *mycelium.ProfileDecodingError
}

related, err := profile.
    WithReadAccess().
    OnTenant(tenantID).
    WithRoles([]string{"admin"}).
    OnAccount(accountID).
    GetRelatedAccountOrError()
```

Every filter method returns a copy — the original `Profile` is never mutated.

### Federated grants

Grants asserted by peer instances arrive in `Profile.FederatedResources` (each a
`FederatedResource`: the licensed resource fields plus its `Issuer`, the peer's
instance id). Every filter above works on the local licensed resources only; opt in
explicitly:

- `WithFederated()` adds every federated grant to the local ones.
- `FromIssuer(issuer)` keeps only the grants that issuer asserted, dropping the local ones.

Both must open the chain: called after any other filter they fail closed and leave no
licensed resources, so a narrowed chain is never widened again.

```go
related, err := profile.
    WithFederated().
    WithRoles([]string{"admin"}).
    GetRelatedAccountOrError()

scoped := profile.FromIssuer(peerInstanceID).WithRoles([]string{"admin"})
```

`DecodeAndDecompressProfileFromBase64` returns a `*ProfileDecodingError` on any failure
(empty input, invalid Base64, failed decompression, or invalid JSON). By default it is
strict; pass `WithStrict(false)` to fall back to treating the payload as uncompressed
(useful in development):

```go
profile, err := mycelium.DecodeAndDecompressProfileFromBase64(headerValue, mycelium.WithStrict(false))
```

To produce a header value (e.g. in tests or a gateway-like service), use the encode
counterpart:

```go
encoded, err := mycelium.CompressAndEncodeProfileToBase64(profile)
```

## net/http usage

```go
import (
    mycelium "github.com/LepistaBioinformatics/mycelium-sdk-go"
    myceliumhttp "github.com/LepistaBioinformatics/mycelium-sdk-go/adapters/nethttp"
)

mux := http.NewServeMux()
mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
    profile, ok := myceliumhttp.FromContext(r.Context())
    if !ok {
        http.Error(w, "no profile", http.StatusUnauthorized)
        return
    }
    fmt.Fprintf(w, "accId: %s", profile.AccID)
})

handler := myceliumhttp.Middleware()(mux)
http.ListenAndServe(":8080", handler)
```

In development a missing or invalid header is tolerated (the profile is simply absent from
the context). In any other environment a missing header responds `403` and an undecodable
header `401`. The environment is read from `ENVIRONMENT` (default `development`) or set
explicitly with `myceliumhttp.Middleware(myceliumhttp.WithEnvironment("production"))`.

## Gin usage

```go
import (
    myceliumgin "github.com/LepistaBioinformatics/mycelium-sdk-go/adapters/gin"
    "github.com/gin-gonic/gin"
)

r := gin.New()
r.Use(myceliumgin.Middleware())

r.GET("/whoami", func(c *gin.Context) {
    if profile, ok := myceliumgin.FromContext(c); ok {
        c.JSON(200, gin.H{"accId": profile.AccID})
        return
    }
    c.JSON(401, gin.H{"detail": "no profile"})
})
```

## Echo usage

```go
import (
    myceliumecho "github.com/LepistaBioinformatics/mycelium-sdk-go/adapters/echo"
    "github.com/labstack/echo/v4"
)

e := echo.New()
e.Use(myceliumecho.Middleware())

e.GET("/whoami", func(c echo.Context) error {
    if profile, ok := myceliumecho.FromContext(c); ok {
        return c.JSON(200, map[string]string{"accId": profile.AccID.String()})
    }
    return c.JSON(401, map[string]string{"detail": "no profile"})
})
```

All three adapters share the same environment-gated behavior (dev-tolerant; `403` on
missing and `401` on undecodable headers in production) and expose `FromContext`.

## Verifying the profile signature

If your service can be reached without going through the gateway, enable verification so
forged `x-mycelium-profile` headers are rejected. The gateway signs the exact profile header
with Ed25519 (`x-mycelium-profile-signature`, compact JWS) and publishes its public keys as a
JWKS at `/.well-known/mycelium-profile-jwks.json`. The SDK downloads them, caches them and
verifies every signature locally. A gateway running with `postQuantumSignatures = "dual"`
signs the same profile a second time with ML-DSA-65 (`x-mycelium-profile-signature-pq`); see
[Post-quantum (dual) signatures](#post-quantum-dual-signatures).

Point the SDK at the gateway JWKS **after** the gateway is already signing:

```bash
export MYCELIUM_JWKS_URL="mycelium.example.com"     # the gateway address is enough
export MYC_PROFILE_SIGNATURE_AUDIENCE=billing-api  # required: this service's name in the gateway
```

| Variable | Meaning |
|---|---|
| `MYCELIUM_JWKS_URL` | Where the gateway JWKS is. Either the complete endpoint (`https://mycelium.example.com/.well-known/mycelium-profile-jwks.json`) or just the gateway address (`mycelium.example.com`, `https://mycelium.example.com/prod`), to which `/.well-known/mycelium-profile-jwks.json` is appended. `https://` is assumed when no scheme is given. Setting it enables verification |
| `MYC_PROFILE_SIGNATURE_AUDIENCE` | **Required** when `MYCELIUM_JWKS_URL` is set. The `aud` claim must equal it |
| `MYC_PROFILE_SIGNATURE_TOLERANCE_SECONDS` | Optional. Accepted clock difference, an integer from `1` to `300`, default `60` |
| `MYC_PROFILE_SIGNATURE_POLICY` | Optional. `classical` (default) requires the Ed25519 signature only; `dual` also requires the ML-DSA-65 one. Any other value is a configuration error |
| `MYCELIUM_JWKS_ALLOW_INSECURE_HTTP` | Local development only. `true` accepts an `http://` URL (logs a warning) |

Configure at startup so an invalid value stops the service:

```go
verifier, err := mycelium.ConfigureProfileSignature(ctx) // validates the settings, no network access
if err != nil {
    log.Fatal(err) // invalid setting
}

handler := myceliumhttp.Middleware(
    myceliumhttp.WithProfileSignatureVerifier(verifier), // optional: loaded once from the environment otherwise
    myceliumhttp.WithSignatureRejectionListener(func(reason string) {
        log.Printf("profile signature rejected: %s", reason) // log-safe reason, never the token
    }),
)(mux)
```

The gateway JWKS is downloaded on the **first signed request**, not at startup. Requests only
reach the service through the gateway, so the service never needs the gateway to start (no
startup ordering between them). Until the keys are downloaded, requests fail closed (`403`); a
failed first download is retried after 5 seconds. To download at startup instead, and stop when
the gateway is unreachable, opt in with `verifier.Prefetch(ctx)` after
`ConfigureProfileSignature`.

Without `ConfigureProfileSignature`, the adapters read the settings once and fetch the keys on
first use as well; invalid settings then make every request fail with `500`.

With verification enabled, every adapter (`nethttp`, `gin`, `echo`) verifies **before**
decoding, in every environment (the development leniency does not apply): a rejected
signature answers `403 Unable to verify Mycelium profile`, a configuration or internal error a
generic `500`. Without `MYCELIUM_JWKS_URL`, the adapters keep the behavior above, except that a
signed profile logs one warning per process (`MYCELIUM_JWKS_URL` is not set, so nothing is
verified).

Key handling follows the gateway contract (`testdata/profile-signature/jwks-vectors.json`):

- the set is cached for the `max-age` sent by the gateway (bounded to 1 minute..1 day,
  12 hours when absent), then refreshed;
- a signature with an unknown `kid` triggers one refetch, at most every 30 seconds and shared
  by concurrent requests, so gateway key rotation needs no change or restart here;
- if a refresh fails, the last valid set is kept and the failure is logged (`log/slog`); the
  set stops being trusted 1 day after it expired, and requests then fail closed until a refresh
  succeeds;
- while keys are cached, a request never waits for a refresh started by another request;
- the fetch is bounded (5 seconds, 64 KiB, redirects never followed);
- one `kid` names up to two keys, told apart by algorithm: Ed25519 (`kty: OKP`) and ML-DSA-65
  (`kty: AKP`, `alg: ML-DSA-65`, RFC 9964). Each entry is read strictly, and an entry that is
  not exactly one of the two forms (private material, another key type or parameter set, a
  wrong key length, a non-canonical `kid`) is **skipped**, so the gateway can publish key
  types this SDK does not know yet. A `kid` listed twice for the same algorithm is trusted
  for neither. The document is refused only when it is not a key set or leaves no usable key.

The JWKS URL comes only from configuration, never from a request.

To verify outside an HTTP adapter:

```go
profile, err := verifier.VerifyAndDecodeProfile(ctx, mycelium.SignedProfileHeaders{
    Profile:              profileHeader,
    Signature:            signatureHeader,
    PostQuantumSignature: postQuantumSignatureHeader, // "" when absent; ignored under classical
})
var rejected *mycelium.ProfileSignatureError
if errors.As(err, &rejected) {
    // rejected.Reason: missing_signature, missing_post_quantum_signature, unknown_key,
    // invalid_signature, timestamp_out_of_tolerance, profile_hash_mismatch,
    // audience_mismatch, ...
}
```

The verifier is tested against the cross-language contract vectors produced by the gateway
(`testdata/profile-signature/vectors.json`, `jwks-vectors.json` and `dual-vectors.json`,
copied byte for byte), the same corpus used by the Python, JavaScript and Rust verifiers.

### Post-quantum (dual) signatures

With `postQuantumSignatures = "dual"` the gateway sends a second header next to the Ed25519
one and publishes one ML-DSA-65 key per `kid` in the same JWKS:

| Header | Algorithm | Max size |
|---|---|---|
| `x-mycelium-profile-signature` | `EdDSA` (Ed25519) | 4096 bytes |
| `x-mycelium-profile-signature-pq` | `ML-DSA-65` (pure FIPS 204, empty context) | 8192 bytes |

Both are compact JWS over the same `{iat, ph, aud}` claims. What the service requires is its
own policy, never the request's choice:

```bash
export MYC_PROFILE_SIGNATURE_POLICY=dual   # default: classical
```

- `classical` (default): exactly the behavior of previous versions. The `-pq` header is
  never read, so nothing it carries (garbage, duplicates) can refuse a request.
- `dual`: the Ed25519 signature is verified first and its rejection reason wins; then the
  `-pq` header is verified by the same rules against the same profile, audience and time
  window, with the ML-DSA-65 key of its own `kid` (the two `kid`s need not be equal). An
  absent or empty `-pq` header is rejected as `missing_post_quantum_signature`, a repeated
  one as `duplicate_header`. Each header accepts one algorithm only: a signature can never
  stand in for the other. An unknown `kid` in either header triggers the JWKS refetch
  described above.

ML-DSA-65 verification is always compiled in, so `dual` never falls back to `classical`; an
invalid `MYC_PROFILE_SIGNATURE_POLICY` value stops `ConfigureProfileSignature` like any other
invalid setting. The adapters need no change: they hand the request headers to the verifier.

**Upgrade order** (each step is safe on its own):

1. Upgrade every service to this SDK version, keeping the default `classical` policy. Older
   SDK versions refuse the JWKS of a dual gateway as a whole, because it contains key types
   they do not know.
2. Switch the gateway to `postQuantumSignatures = "dual"`.
3. Set `MYC_PROFILE_SIGNATURE_POLICY=dual` on each service.

## Error handling

All SDK errors embed `*MyceliumError` (`Message`, `Code`, `ExpTrue`) and support
`errors.As`:

| Error | Code | Returned by |
|---|---|---|
| `*ProfileDecodingError` | `MYC00020` | `DecodeAndDecompressProfileFromBase64` on any decode failure |
| `*InsufficientLicensesError` | `MYC00019` | `GetRelatedAccountOrError` when licensed resources are present but empty |
| `*InsufficientPrivilegesError` | `MYC00019` | Any method requiring a privilege the profile lacks (carries `FilteringState`) |
| `*ProfileSignatureError` | `MYC_PROFILE_SIGNATURE_INVALID` | Signature verification; carries a log-safe `Reason` |
| `*ProfileSignatureConfigurationError` | `MYC_PROFILE_SIGNATURE_CONFIG_INVALID` | `ConfigureProfileSignature` / `LoadProfileSignatureVerifier` on an invalid setting; `Prefetch` on a JWKS with no usable key |

```go
var decErr *mycelium.ProfileDecodingError
if errors.As(err, &decErr) {
    // handle a decode failure specifically
}
```

## Changelog

### v0.2.0 (unreleased) — BREAKING

Post-quantum (dual) profile signatures, matching gateway 11.

- **BREAKING — tolerant JWKS.** `ParseTrustedProfileKeys` no longer refuses a document
  because of one entry it cannot trust: such entries are skipped, a `kid` listed twice for
  one algorithm is dropped, and the document is refused only when it is not a key set or
  leaves no usable key. `TrustedProfileKeys.Len` counts the keys of both algorithms.
- **BREAKING — verifier API.** `VerifyProfileSignature`, `VerifyProfileSignatureAt`,
  `VerifyAndDecodeProfile` and `VerifyAndDecodeProfileAt` take a `SignedProfileHeaders` value
  instead of the `profileHeader, signatureHeader` pair, so the post-quantum header travels
  with the other two.
- **BREAKING — minimum Go version 1.25** for the root module (was 1.23), required by the new
  dependency. The `gin` and `echo` adapter modules already required Go 1.25.
- **New dependency: `filippo.io/mldsa` v1.0.0.** Justification: the SDK must verify
  ML-DSA-65 signatures and the Go standard library only gained `crypto/mldsa` in Go 1.27.
  `filippo.io/mldsa` is the same implementation, extracted by its upstream author (Filippo
  Valsorda) as a drop-in for older toolchains: on Go 1.27+ it is a type-alias wrapper around
  `crypto/mldsa`, on Go 1.25 and 1.26 a standalone copy. It is pure Go and has no
  dependencies of its own. Requiring Go 1.27 instead would have excluded Go 1.26, which is
  still a supported release; `github.com/cloudflare/circl` needs the same Go 1.25 and brings
  three transitive dependencies.
- New: `x-mycelium-profile-signature-pq` (`DefaultProfileSignaturePQKey`), policy
  `MYC_PROFILE_SIGNATURE_POLICY` (`ProfileSignaturePolicyEnv`, `ProfileSignaturePolicy`,
  `ProfileSignatureVerifier.Policy`), reason `missing_post_quantum_signature`
  (`ReasonMissingPostQuantumSignature`), `MaxProfileSignaturePQBytes`,
  `TrustedProfileKeys.HasPostQuantum`, `ProfileSignatureVerifier.TrustsPostQuantumKey`.
- New contract fixture `testdata/profile-signature/dual-vectors.json`; `jwks-vectors.json`
  regenerated by the gateway.

Release tags, in this order (the adapter modules require the root module at `v0.2.0`; their
in-tree `replace` directive only applies to local development, so the root tag must exist
before the adapter tags are pushed):

1. `v0.2.0` — root module (includes the `net/http` adapter);
2. `adapters/gin/v0.2.0`;
3. `adapters/echo/v0.2.0`.

## License

Apache-2.0
