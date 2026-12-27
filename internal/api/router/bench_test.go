package router

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
)

// signingVerifier does the work a real token check does — an ECDSA P-256
// signature verification — so the protected-route benchmark is realistic.
type signingVerifier struct {
	key  *ecdsa.PublicKey
	hash [32]byte
	sig  []byte
}

func newSigningVerifier(b *testing.B) *signingVerifier {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	h := sha256.Sum256([]byte("header.payload"))
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		b.Fatal(err)
	}
	return &signingVerifier{key: &k.PublicKey, hash: h, sig: sig}
}

func (s *signingVerifier) Verify(context.Context, string) (auth.Principal, error) {
	if !ecdsa.VerifyASN1(s.key, s.hash[:], s.sig) {
		return auth.Principal{}, auth.ErrInvalidToken
	}
	return auth.Principal{Subject: "u", Scopes: auth.ParseScopes("exports:create exports:read")}, nil
}

// BenchmarkChain measures the router and middleware overhead, with a handler that
// does nothing: a public route (validation, no auth) and a protected one
// (signature verification and scope check as well).
func BenchmarkChain(b *testing.B) {
	opts, _ := options(newSigningVerifier(b))
	rt, err := New(loadSpec(b, testSpec), opts)
	if err != nil {
		b.Fatal(err)
	}
	noop := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	rt.Handle("GetThing", noop)
	rt.Handle("CreateExport", noop)
	h, err := rt.Handler()
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct{ name, method, path, auth string }{
		{"public", http.MethodGet, "/v1/things/abc?limit=5", ""},
		{"protected", http.MethodPost, "/v1/exports", "Bearer t"},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r := httptest.NewRequestWithContext(context.Background(), c.method, c.path, nil)
				if c.auth != "" {
					r.Header.Set("Authorization", c.auth)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					b.Fatalf("%d %s", w.Code, w.Body)
				}
			}
		})
	}
}
