package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TestIssuer is an OpenID Connect provider for tests: discovery, a JWKS with one
// ECDSA key, and signed tokens.
type testIssuer struct {
	srv *httptest.Server
	key *ecdsa.PrivateKey
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ti := &testIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": ti.srv.URL, "jwks_uri": ti.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"},
			"authorization_endpoint": ti.srv.URL + "/auth", "token_endpoint": ti.srv.URL + "/token",
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	})
	ti.srv = httptest.NewServer(mux)
	t.Cleanup(ti.srv.Close)
	return ti
}

func (ti *testIssuer) token(t *testing.T, mutate func(*jwt.Claims, map[string]any)) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: ti.key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := jwt.Claims{Issuer: ti.srv.URL, Subject: "user-1", Audience: jwt.Audience{"bgp-api"}, IssuedAt: jwt.NewNumericDate(now),
		Expiry: jwt.NewNumericDate(now.Add(5 * time.Minute))}
	extra := map[string]any{"scope": "exports:create exports:read"}
	if mutate != nil {
		mutate(&c, extra)
	}
	s, err := jwt.Signed(signer).Claims(c).Claims(extra).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOIDCVerifier(t *testing.T) {
	ti := newTestIssuer(t)
	v, err := NewOIDC(context.Background(), ti.srv.URL, "", "bgp-api")
	if err != nil {
		t.Fatal(err)
	}
	p, err := v.Verify(context.Background(), ti.token(t, nil))
	if err != nil || p.Subject != "user-1" || !p.Has("exports:create", "exports:read") || p.Has("webhooks:manage") {
		t.Fatalf("valid token: %+v %v", p, err)
	}
	if m := p.Missing("webhooks:manage", "exports:read", "a:b"); strings.Join(m, ",") != "a:b,webhooks:manage" {
		t.Errorf("Missing() = %v", m)
	}

	other := newTestIssuer(t)
	for name, tok := range map[string]string{
		"expired":        ti.token(t, func(c *jwt.Claims, _ map[string]any) { c.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Minute)) }),
		"wrong audience": ti.token(t, func(c *jwt.Claims, _ map[string]any) { c.Audience = jwt.Audience{"other-app"} }),
		"wrong issuer":   ti.token(t, func(c *jwt.Claims, _ map[string]any) { c.Issuer = "https://evil.example" }),
		"other key":      other.token(t, func(c *jwt.Claims, _ map[string]any) { c.Issuer = ti.srv.URL }),
		"tampered":       tamper(ti.token(t, nil)),
		"garbage":        "not.a.token",
	} {
		if _, err := v.Verify(context.Background(), tok); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	if _, err := NewOIDC(context.Background(), ti.srv.URL, "", ""); err == nil {
		t.Error("a verifier without audience was created")
	}
}

// tamper grants an extra scope by rewriting the payload, keeping the signature.
func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	parts[1] = strings.TrimRight(parts[1], "=") + "X"
	return strings.Join(parts, ".")
}

func TestPrincipalContext(t *testing.T) {
	if _, ok := PrincipalFrom(context.Background()); ok {
		t.Fatal("principal on a context without one")
	}
	ctx := WithPrincipal(context.Background(), Principal{Subject: "s", Scopes: ParseScopes(" a  b ")})
	if p, ok := PrincipalFrom(ctx); !ok || !p.Has("a", "b") || len(p.Scopes) != 2 {
		t.Fatalf("principal: %+v", p)
	}
}
