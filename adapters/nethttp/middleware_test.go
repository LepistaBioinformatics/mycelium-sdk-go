package nethttp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/mldsa"
	mycelium "github.com/LepistaBioinformatics/mycelium-sdk-go"
	"github.com/google/uuid"
)

func encodedProfile(t *testing.T) string {
	t.Helper()
	p := mycelium.Profile{AccID: uuid.New(), IsStaff: true}
	enc, err := mycelium.CompressAndEncodeProfileToBase64(&p)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func TestMiddlewarePopulatesContext(t *testing.T) {
	var captured *mycelium.Profile
	handler := Middleware(WithEnvironment("production"))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := FromContext(r.Context())
		if ok {
			captured = p
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(mycelium.DefaultProfileKey, encodedProfile(t))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if captured == nil || !captured.IsStaff {
		t.Errorf("profile not populated: %+v", captured)
	}
}

func TestMiddlewareMissingHeaderProduction403(t *testing.T) {
	handler := Middleware(WithEnvironment("production"))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func TestMiddlewareBadHeaderProduction401(t *testing.T) {
	handler := Middleware(WithEnvironment("production"))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(mycelium.DefaultProfileKey, "!!!not valid!!!")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestMiddlewareDevelopmentTolerant(t *testing.T) {
	called := false
	handler := Middleware(WithEnvironment("development"))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if _, ok := FromContext(r.Context()); ok {
			t.Error("expected no profile in tolerant dev mode")
		}
		w.WriteHeader(http.StatusOK)
	}))
	// Missing header
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !called || rec.Code != http.StatusOK {
		t.Errorf("dev missing header: called=%v code=%d", called, rec.Code)
	}
	// Bad header
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(mycelium.DefaultProfileKey, "garbage")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Errorf("dev bad header code = %d, want 200", rec2.Code)
	}
}

func TestFromContextEmpty(t *testing.T) {
	if _, ok := FromContext(httptest.NewRequest(http.MethodGet, "/", nil).Context()); ok {
		t.Error("expected no profile in bare context")
	}
}

func TestDefaultEnvironmentIsDevelopment(t *testing.T) {
	c := &config{}
	if c.resolvedEnvironment() != "development" {
		t.Errorf("default env = %q, want development", c.resolvedEnvironment())
	}
}

// ? ---------------------------------------------------------------------------
// ? Signature verification (contract vectors shared with the gateway)
// ? ---------------------------------------------------------------------------

type signatureCorpus struct {
	PublicKeys map[string]string `json:"publicKeys"`
	Vectors    []struct {
		ProfileHeader string `json:"profileHeader"`
	} `json:"vectors"`
}

// TEST ONLY: RFC 8032 section 7.1 test vector 1 (PKCS#8), key 1 of the
// shared fixture.
const testPrivatePEM = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n-----END PRIVATE KEY-----\n"

// signNow signs profileHeader with key 1 at the current time, like the
// gateway does (the tolerance is at most 5 minutes, so the fixed-clock
// signature of the vector cannot be verified at the real time).
func signNow(t *testing.T, profileHeader string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(testPrivatePEM))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signed := signingInput("EdDSA", profileHeader)
	signature := ed25519.Sign(key.(ed25519.PrivateKey), []byte(signed))
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// signingInput returns the still-unsigned "header.payload" of a compact JWS
// over profileHeader, issued now by key 1.
func signingInput(algorithm, profileHeader string) string {
	encode := func(value any) string {
		raw, _ := json.Marshal(value)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	return encode(map[string]string{"typ": "JWT", "alg": algorithm, "kid": "1"}) + "." + encode(map[string]any{
		"iat": time.Now().Unix(), "ph": mycelium.ProfileHeaderHash(profileHeader), "aud": "billing-api",
	})
}

// signPostQuantumNow signs profileHeader at the current time with ML-DSA-65
// key 1 of the shared dual fixture (TEST ONLY: seed 0x11 repeated 32 times).
func signPostQuantumNow(t *testing.T, profileHeader string) string {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{0x11}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	signed := signingInput("ML-DSA-65", profileHeader)
	signature, err := key.Sign(nil, []byte(signed), nil)
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// dualVerifier requires both signatures and trusts the key set a gateway
// signing twice publishes (the "dual" key set of the shared fixture).
func dualVerifier(t *testing.T) *mycelium.ProfileSignatureVerifier {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/profile-signature/dual-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		KeySets map[string]string `json:"keySets"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	verifier, err := mycelium.LoadProfileSignatureVerifierFromEnv(map[string]string{
		mycelium.ProfileJWKSURLEnv:           "https://gateway.test",
		mycelium.ProfileSignatureAudienceEnv: "billing-api",
		mycelium.ProfileSignaturePolicyEnv:   "dual",
	}, mycelium.WithJWKSFetcher(func(context.Context, string) (mycelium.FetchedProfileJWKS, error) {
		keys, err := mycelium.ParseTrustedProfileKeys([]byte(fixture.KeySets["dual"]))
		return mycelium.FetchedProfileJWKS{Keys: keys, MaxAge: time.Hour}, err
	}))
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

// signedFixture returns the profile of the first (valid) contract vector,
// signed now, and a verifier whose JWKS is the document the gateway
// publishes (keys 1 and 2).
func signedFixture(t *testing.T) (string, string, *mycelium.ProfileSignatureVerifier) {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/profile-signature/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus signatureCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	verifier, err := mycelium.LoadProfileSignatureVerifierFromEnv(map[string]string{
		mycelium.ProfileJWKSURLEnv:           "https://gateway.test",
		mycelium.ProfileSignatureAudienceEnv: "billing-api",
	}, mycelium.WithJWKSFetcher(publishedJWKS(t)))
	if err != nil {
		t.Fatal(err)
	}
	profileHeader := corpus.Vectors[0].ProfileHeader
	return profileHeader, signNow(t, profileHeader), verifier
}

// publishedJWKS serves the gateway-published JWKS of the shared fixture.
func publishedJWKS(t *testing.T) mycelium.ProfileJWKSFetcher {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/profile-signature/jwks-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Published string `json:"published"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	return func(context.Context, string) (mycelium.FetchedProfileJWKS, error) {
		keys, err := mycelium.ParseTrustedProfileKeys([]byte(fixture.Published))
		return mycelium.FetchedProfileJWKS{Keys: keys, MaxAge: time.Hour}, err
	}
}

func serveSigned(opts []Option, header http.Header) (*httptest.ResponseRecorder, *mycelium.Profile) {
	var captured *mycelium.Profile
	handler := Middleware(opts...)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured, _ = FromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header = header
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec, captured
}

func TestSignedProfileIsAccepted(t *testing.T) {
	profile, signature, verifier := signedFixture(t)
	header := http.Header{}
	header.Set(mycelium.DefaultProfileKey, profile)
	header.Set(mycelium.DefaultProfileSignatureKey, signature)

	rec, captured := serveSigned([]Option{WithProfileSignatureVerifier(verifier)}, header)

	if rec.Code != http.StatusOK || captured == nil || !captured.IsStaff {
		t.Fatalf("status = %d, profile = %+v", rec.Code, captured)
	}
}

func TestUnsignedProfileIsRefusedEvenInDevelopment(t *testing.T) {
	profile, _, verifier := signedFixture(t)
	header := http.Header{}
	header.Set(mycelium.DefaultProfileKey, profile)
	var reasons []string

	rec, captured := serveSigned([]Option{
		WithEnvironment("development"),
		WithProfileSignatureVerifier(verifier),
		WithSignatureRejectionListener(func(reason string) { reasons = append(reasons, reason) }),
	}, header)

	if rec.Code != http.StatusForbidden || captured != nil {
		t.Fatalf("status = %d, want 403 without handler profile", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), mycelium.SignatureRejectionDetail) {
		t.Errorf("body = %s, want generic detail", rec.Body.String())
	}
	if len(reasons) != 1 || reasons[0] != mycelium.ReasonMissingSignature {
		t.Errorf("reasons = %v", reasons)
	}
}

func TestTamperedProfileIsRefused(t *testing.T) {
	profile, signature, verifier := signedFixture(t)
	header := http.Header{}
	header.Set(mycelium.DefaultProfileKey, profile+"A")
	header.Set(mycelium.DefaultProfileSignatureKey, signature)

	rec, _ := serveSigned([]Option{WithProfileSignatureVerifier(verifier)}, header)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestDualPolicyAcceptsAProfileSignedTwice(t *testing.T) {
	profile, signature, _ := signedFixture(t)
	header := http.Header{}
	header.Set(mycelium.DefaultProfileKey, profile)
	header.Set(mycelium.DefaultProfileSignatureKey, signature)
	header.Set(mycelium.DefaultProfileSignaturePQKey, signPostQuantumNow(t, profile))

	rec, captured := serveSigned([]Option{WithProfileSignatureVerifier(dualVerifier(t))}, header)

	if rec.Code != http.StatusOK || captured == nil || !captured.IsStaff {
		t.Fatalf("status = %d, profile = %+v", rec.Code, captured)
	}
}

func TestDualPolicyRefusesAProfileWithoutThePostQuantumSignature(t *testing.T) {
	profile, signature, _ := signedFixture(t)
	header := http.Header{}
	header.Set(mycelium.DefaultProfileKey, profile)
	header.Set(mycelium.DefaultProfileSignatureKey, signature)
	var reasons []string

	rec, captured := serveSigned([]Option{
		WithProfileSignatureVerifier(dualVerifier(t)),
		WithSignatureRejectionListener(func(reason string) { reasons = append(reasons, reason) }),
	}, header)

	if rec.Code != http.StatusForbidden || captured != nil {
		t.Fatalf("status = %d, want 403 without handler profile", rec.Code)
	}
	if len(reasons) != 1 || reasons[0] != mycelium.ReasonMissingPostQuantumSignature {
		t.Errorf("reasons = %v", reasons)
	}
}

func TestClassicalPolicyIgnoresThePostQuantumHeader(t *testing.T) {
	profile, signature, verifier := signedFixture(t)
	header := http.Header{}
	header.Set(mycelium.DefaultProfileKey, profile)
	header.Set(mycelium.DefaultProfileSignatureKey, signature)
	header.Add(mycelium.DefaultProfileSignaturePQKey, "garbage")
	header.Add(mycelium.DefaultProfileSignaturePQKey, "garbage")

	rec, captured := serveSigned([]Option{WithProfileSignatureVerifier(verifier)}, header)

	if rec.Code != http.StatusOK || captured == nil {
		t.Fatalf("status = %d, profile = %+v", rec.Code, captured)
	}
}

func TestInvalidSignatureConfigurationFailsClosed(t *testing.T) {
	mycelium.ResetProfileSignatureConfiguration()
	t.Cleanup(mycelium.ResetProfileSignatureConfiguration)
	// Verification requested without the mandatory audience.
	t.Setenv(mycelium.ProfileJWKSURLEnv, "https://gateway.test")

	rec, _ := serveSigned([]Option{WithEnvironment("development")}, http.Header{})

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}
