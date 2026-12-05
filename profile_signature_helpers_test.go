package mycelium

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/mldsa"
	"github.com/google/uuid"
)

// TEST ONLY: RFC 8032 section 7.1 test vectors 1 and 2 (PKCS#8).
var testPrivatePEMs = map[uint32]string{
	1: "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n-----END PRIVATE KEY-----\n",
	2: "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIEzNCJso/5banbbDRuwRTg9bijGfNaumJNqM9u1PuKb7\n-----END PRIVATE KEY-----\n",
}

// TEST ONLY: ML-DSA-65 seed bytes, each repeated 32 times, the same keys as
// testdata/profile-signature/dual-vectors.json.
var testPostQuantumSeedBytes = map[uint32]byte{1: 0x11, 2: 0x22}

const testAudience = "svc"

func isConfigurationError(err error) bool {
	var configErr *ProfileSignatureConfigurationError
	return errors.As(err, &configErr) && configErr.Code == ProfileSignatureConfigInvalidCode
}

func testPrivateKey(t testing.TB, version uint32) ed25519.PrivateKey {
	t.Helper()
	block, _ := pem.Decode([]byte(testPrivatePEMs[version]))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("key %d: %v", version, err)
	}
	return key.(ed25519.PrivateKey)
}

func testPostQuantumPrivateKey(t testing.TB, version uint32) *mldsa.PrivateKey {
	t.Helper()
	seed := bytes.Repeat([]byte{testPostQuantumSeedBytes[version]}, mldsa.PrivateKeySize)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatalf("post-quantum key %d: %v", version, err)
	}
	return key
}

// testJWKS is the JWKS the gateway would publish for the given versions
// (Ed25519 only).
func testJWKS(t testing.TB, versions ...uint32) []byte {
	t.Helper()
	return testDualJWKS(t, versions, nil)
}

// testDualJWKS is the JWKS a gateway signing twice would publish: one
// Ed25519 key per classical version, one ML-DSA-65 key per post-quantum one.
func testDualJWKS(t testing.TB, classical, postQuantum []uint32) []byte {
	t.Helper()
	keys := []map[string]string{}
	for _, version := range classical {
		public := testPrivateKey(t, version).Public().(ed25519.PublicKey)
		keys = append(keys, map[string]string{
			"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
			"kid": strconv.FormatUint(uint64(version), 10),
			"x":   base64.RawURLEncoding.EncodeToString(public),
		})
	}
	for _, version := range postQuantum {
		public := testPostQuantumPrivateKey(t, version).PublicKey().Bytes()
		keys = append(keys, map[string]string{
			"kty": "AKP", "alg": "ML-DSA-65", "use": "sig",
			"kid": strconv.FormatUint(uint64(version), 10),
			"pub": base64.RawURLEncoding.EncodeToString(public),
		})
	}
	document, _ := json.Marshal(map[string]any{"keys": keys})
	return document
}

func testProfileHeader(t testing.TB) string {
	t.Helper()
	profileHeader, err := CompressAndEncodeProfileToBase64(&Profile{AccID: uuid.Nil, IsStaff: true})
	if err != nil {
		t.Fatal(err)
	}
	return profileHeader
}

// signingInput returns the still-unsigned "header.payload" of a compact JWS
// over profileHeader, issued now for the test audience.
func signingInput(profileHeader, algorithm string, version uint32) string {
	encode := func(value any) string {
		raw, _ := json.Marshal(value)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	protected := encode(map[string]string{
		"typ": "JWT", "alg": algorithm, "kid": strconv.FormatUint(uint64(version), 10),
	})
	claims := encode(map[string]any{
		"iat": time.Now().Unix(), "ph": ProfileHeaderHash(profileHeader), "aud": testAudience,
	})
	return protected + "." + claims
}

func signClassical(t testing.TB, profileHeader string, version uint32) string {
	t.Helper()
	input := signingInput(profileHeader, "EdDSA", version)
	signature := ed25519.Sign(testPrivateKey(t, version), []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func signPostQuantum(t testing.TB, profileHeader string, version uint32) string {
	t.Helper()
	input := signingInput(profileHeader, "ML-DSA-65", version)
	signature, err := testPostQuantumPrivateKey(t, version).Sign(nil, []byte(input), nil)
	if err != nil {
		t.Fatalf("post-quantum signature: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// signedPair returns a (profile header, signature header) pair signed now
// with the given key version, like the gateway does.
func signedPair(t testing.TB, version uint32) (string, string) {
	t.Helper()
	profileHeader := testProfileHeader(t)
	return profileHeader, signClassical(t, profileHeader, version)
}

// dualSignedHeaders returns a profile signed now twice, like a gateway with
// postQuantumSignatures = "dual" does. The two key versions need not match.
func dualSignedHeaders(t testing.TB, version, postQuantumVersion uint32) SignedProfileHeaders {
	t.Helper()
	profileHeader := testProfileHeader(t)
	return SignedProfileHeaders{
		Profile:              profileHeader,
		Signature:            signClassical(t, profileHeader, version),
		PostQuantumSignature: signPostQuantum(t, profileHeader, postQuantumVersion),
	}
}

// fakeClock is the key store clock tests move by hand.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(verifier *ProfileSignatureVerifier) *fakeClock {
	clock := &fakeClock{now: time.Now()}
	verifier.store.now = clock.read
	return clock
}

func (c *fakeClock) read() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(by)
}

// fakeGateway publishes a key set that tests can change, and counts fetches.
// A nil set makes every fetch fail (gateway down).
type fakeGateway struct {
	t                   testing.TB
	mu                  sync.Mutex
	versions            []uint32
	postQuantumVersions []uint32
	down                bool
	maxAge              time.Duration
	fetches             atomic.Int64
}

func newFakeGateway(t testing.TB, maxAge time.Duration, versions ...uint32) *fakeGateway {
	return &fakeGateway{t: t, versions: versions, maxAge: maxAge}
}

func (g *fakeGateway) publish(versions ...uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.versions, g.down = versions, false
}

// publishPostQuantum changes the ML-DSA-65 keys published next to the
// Ed25519 ones.
func (g *fakeGateway) publishPostQuantum(versions ...uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.postQuantumVersions = versions
}

func (g *fakeGateway) goDown() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.down = true
}

func (g *fakeGateway) fetcher() ProfileJWKSFetcher {
	return func(context.Context, string) (FetchedProfileJWKS, error) {
		g.fetches.Add(1)
		g.mu.Lock()
		versions, down := append([]uint32(nil), g.versions...), g.down
		postQuantumVersions := append([]uint32(nil), g.postQuantumVersions...)
		g.mu.Unlock()

		if down {
			return FetchedProfileJWKS{}, errors.New("gateway down")
		}
		keys, err := ParseTrustedProfileKeys(testDualJWKS(g.t, versions, postQuantumVersions))
		return FetchedProfileJWKS{Keys: keys, MaxAge: g.maxAge}, err
	}
}

func (g *fakeGateway) verifier(t testing.TB, cooldown time.Duration) *ProfileSignatureVerifier {
	t.Helper()
	return g.verifierWithPolicy(t, cooldown, ProfileSignaturePolicyClassical)
}

func (g *fakeGateway) verifierWithPolicy(t testing.TB, cooldown time.Duration, policy ProfileSignaturePolicy) *ProfileSignatureVerifier {
	t.Helper()
	verifier, err := LoadProfileSignatureVerifierFromEnv(map[string]string{
		ProfileJWKSURLEnv:           "https://gateway.test",
		ProfileSignatureAudienceEnv: testAudience,
		ProfileSignaturePolicyEnv:   string(policy),
	}, WithJWKSFetcher(g.fetcher()), WithJWKSRefetchCooldown(cooldown))
	if err != nil || verifier == nil {
		t.Fatalf("verifier: %v", err)
	}
	return verifier
}
