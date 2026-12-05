package mycelium

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"
)

// testdata/profile-signature/dual-vectors.json is a byte-for-byte copy of the
// gateway contract (mycelium-api-gateway/lib/http_tools/test/mock/
// profile-signature/dual-vectors.json), produced by the gateway's real
// signers and publisher. The Python, JavaScript and Rust verifiers run the
// same corpus.

const (
	dualVectorsPath        = "testdata/profile-signature/dual-vectors.json"
	gatewayDualVectorsPath = "../mycelium-api-gateway/lib/http_tools/test/mock/profile-signature/dual-vectors.json"
)

type dualSignatureCorpus struct {
	Contract struct {
		Algorithm                    string   `json:"algorithm"`
		DefaultPolicy                string   `json:"defaultPolicy"`
		MaxPostQuantumSignatureBytes int      `json:"maxPostQuantumSignatureBytes"`
		MaxSignatureBytes            int      `json:"maxSignatureBytes"`
		Policies                     []string `json:"policies"`
		PolicyVariable               string   `json:"policyVariable"`
		PostQuantumAlgorithm         string   `json:"postQuantumAlgorithm"`
		PostQuantumSignatureHeader   string   `json:"postQuantumSignatureHeader"`
		ProfileHeader                string   `json:"profileHeader"`
		SignatureHeader              string   `json:"signatureHeader"`
	} `json:"contract"`
	KeySets map[string]string     `json:"keySets"`
	Vectors []dualSignatureVector `json:"vectors"`
}

type dualSignatureVector struct {
	Name                 string  `json:"name"`
	Policy               string  `json:"policy"`
	KeySet               string  `json:"keySet"`
	ProfileHeader        string  `json:"profileHeader"`
	Signature            string  `json:"signature"`
	PostQuantumSignature *string `json:"postQuantumSignature"`
	NowSeconds           uint64  `json:"nowSeconds"`
	ToleranceSeconds     uint64  `json:"toleranceSeconds"`
	ExpectedAudience     *string `json:"expectedAudience"`
	Expected             string  `json:"expected"`
}

func readDualCorpus(t *testing.T) dualSignatureCorpus {
	t.Helper()
	raw, err := os.ReadFile(dualVectorsPath)
	if err != nil {
		t.Fatalf("read dual vectors: %v", err)
	}
	var corpus dualSignatureCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse dual vectors: %v", err)
	}
	return corpus
}

// dualVectorRules builds the verification pass of a vector from the real
// JWKS parser and the real policy parser.
func dualVectorRules(t *testing.T, corpus dualSignatureCorpus, vector dualSignatureVector) signatureRules {
	t.Helper()
	document, listed := corpus.KeySets[vector.KeySet]
	if !listed {
		t.Fatalf("%s: unknown key set %q", vector.Name, vector.KeySet)
	}
	keys, err := ParseTrustedProfileKeys([]byte(document))
	if err != nil {
		t.Fatalf("%s: keys: %v", vector.Name, err)
	}
	policy, err := parsePolicy(map[string]string{ProfileSignaturePolicyEnv: vector.Policy})
	if err != nil {
		t.Fatalf("%s: policy: %v", vector.Name, err)
	}
	return signatureRules{
		keys:             keys,
		toleranceSeconds: vector.ToleranceSeconds,
		expectedAudience: vector.ExpectedAudience,
		policy:           policy,
	}
}

func (v dualSignatureVector) headers() SignedProfileHeaders {
	headers := SignedProfileHeaders{Profile: v.ProfileHeader, Signature: v.Signature}
	if v.PostQuantumSignature != nil {
		headers.PostQuantumSignature = *v.PostQuantumSignature
	}
	return headers
}

func TestDualContractEveryVectorHasTheExpectedOutcome(t *testing.T) {
	corpus := readDualCorpus(t)
	if len(corpus.Vectors) != 31 {
		t.Fatalf("vectors = %d, want 31", len(corpus.Vectors))
	}

	for _, vector := range corpus.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			_, err := dualVectorRules(t, corpus, vector).verifyAndDecodeAt(vector.headers(), vector.NowSeconds)

			if got := outcomeOf(err); got != vector.Expected {
				t.Errorf("outcome = %s, want %s", got, vector.Expected)
			}
		})
	}
}

func TestDualContractSettingsMatchTheGateway(t *testing.T) {
	contract := readDualCorpus(t).Contract
	checks := []struct {
		name      string
		got, want any
	}{
		{"algorithm", classicalScheme.algorithm(), contract.Algorithm},
		{"postQuantumAlgorithm", postQuantumScheme.algorithm(), contract.PostQuantumAlgorithm},
		{"maxSignatureBytes", classicalScheme.maxBytes(), contract.MaxSignatureBytes},
		{"maxPostQuantumSignatureBytes", postQuantumScheme.maxBytes(), contract.MaxPostQuantumSignatureBytes},
		{"profileHeader", DefaultProfileKey, contract.ProfileHeader},
		{"signatureHeader", DefaultProfileSignatureKey, contract.SignatureHeader},
		{"postQuantumSignatureHeader", DefaultProfileSignaturePQKey, contract.PostQuantumSignatureHeader},
		{"policyVariable", ProfileSignaturePolicyEnv, contract.PolicyVariable},
		{"defaultPolicy", string(ProfileSignaturePolicyClassical), contract.DefaultPolicy},
	}
	for _, check := range checks {
		if check.got != check.want {
			t.Errorf("%s = %v, gateway contract says %v", check.name, check.got, check.want)
		}
	}

	policies := []string{string(ProfileSignaturePolicyClassical), string(ProfileSignaturePolicyDual)}
	if !equalStrings(policies, contract.Policies) {
		t.Errorf("policies = %v, gateway contract says %v", policies, contract.Policies)
	}
}

func TestDualContractFixtureCopyMatchesGatewayOutput(t *testing.T) {
	gateway, err := os.ReadFile(gatewayDualVectorsPath)
	if err != nil {
		t.Skip("gateway checkout not available")
	}
	local, err := os.ReadFile(dualVectorsPath)
	if err != nil {
		t.Fatalf("read dual vectors: %v", err)
	}

	normalize := func(raw []byte) [32]byte {
		return sha256.Sum256(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))
	}
	if normalize(local) != normalize(gateway) {
		t.Error("testdata dual vectors differ from the gateway fixture; copy it byte for byte")
	}
}
