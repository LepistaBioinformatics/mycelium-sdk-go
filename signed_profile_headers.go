package mycelium

// SignedProfileHeaders are the header values of one request that carry a
// profile and its signatures.
//
// PostQuantumSignature is the value of x-mycelium-profile-signature-pq, or
// "" when the request has none. Whether it is required is the verifier's
// policy, never the request's choice: under the classical policy it is
// ignored.
type SignedProfileHeaders struct {
	Profile              string
	Signature            string
	PostQuantumSignature string
}
