//go:build integration && keycloak

package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// TestKeycloak runs against the local Keycloak (realm "bgp"): scripts get
// tokens only with a signed key — never with a secret, a foreign key or a
// replayed assertion — the tokens carry the scopes of the client's role and
// verify with the API's verifier, and the login page asks for no password.
func TestKeycloak(t *testing.T) {
	issuer, discovery, keyPath := os.Getenv("OIDC_TEST_ISSUER"), os.Getenv("OIDC_TEST_DISCOVERY_URL"), os.Getenv("OIDC_TEST_KEY")
	if issuer == "" || discovery == "" {
		t.Skip("OIDC_TEST_ISSUER and OIDC_TEST_DISCOVERY_URL not set; run inside the dev container with the compose stack up")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tokenURL := discovery + "/protocol/openid-connect/token"
	key := readKey(t, keyPath)

	v, err := NewOIDC(ctx, issuer, discovery, "bgp-api")
	if err != nil {
		t.Fatal(err)
	}
	tokenFor := func(client string) string {
		t.Helper()
		a, err := ClientAssertion(key, jose.RS256, client, issuer)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := ClientCredentialsToken(ctx, tokenURL, client, a)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	integrator, err := v.Verify(ctx, tokenFor("bgp-scripts"))
	if err != nil {
		t.Fatal(err)
	}
	if !integrator.Has("exports:create", "exports:read", "webhooks:manage") || integrator.Subject == "" {
		t.Errorf("integrator token: %+v", integrator)
	}
	researcher, err := v.Verify(ctx, tokenFor("bgp-research-scripts"))
	if err != nil {
		t.Fatal(err)
	}
	if !researcher.Has("exports:create", "exports:read") || researcher.Has("webhooks:manage") {
		t.Errorf("researcher token: %+v", researcher.Scopes)
	}

	// No other way in.
	post := func(form url.Values) (int, string) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	refused := func(what string, form url.Values, wantError string) {
		t.Helper()
		if code, body := post(form); code == 200 || !strings.Contains(body, `"error":"`+wantError+`"`) {
			t.Errorf("%s: %d %s", what, code, body)
		}
	}
	refused("client secret", url.Values{"grant_type": {"client_credentials"}, "client_id": {"bgp-scripts"}, "client_secret": {"guess"}}, "invalid_client")
	foreign, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fa, _ := ClientAssertion(foreign, jose.ES256, "bgp-scripts", issuer)
	refused("assertion signed with a foreign key", assertionForm("bgp-scripts", fa), "invalid_client")
	a, _ := ClientAssertion(key, jose.RS256, "bgp-scripts", issuer)
	if code, body := post(assertionForm("bgp-scripts", a)); code != 200 {
		t.Fatalf("assertion rejected: %d %s", code, body)
	}
	refused("replayed assertion", assertionForm("bgp-scripts", a), "invalid_client")
	refused("password grant", url.Values{"grant_type": {"password"}, "client_id": {"bgp-ui"}, "username": {"researcher"}, "password": {"x"}}, "unauthorized_client")

	// People sign in with a passkey: the login page has no password field.
	q := url.Values{"client_id": {"bgp-ui"}, "response_type": {"code"}, "redirect_uri": {"http://localhost:8000/docs/oauth2-redirect.html"},
		"scope": {"openid"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}
	resp, err := http.Get(discovery + "/protocol/openid-connect/auth?" + q.Encode()) //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(page), `name="username"`) || strings.Contains(string(page), `type="password"`) {
		t.Errorf("login page: %d, username field %v, password field %v", resp.StatusCode,
			strings.Contains(string(page), `name="username"`), strings.Contains(string(page), `type="password"`))
	}
}

func assertionForm(client, assertion string) url.Values {
	return url.Values{"grant_type": {"client_credentials"}, "client_id": {client},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
}

func readKey(t *testing.T, path string) *rsa.PrivateKey {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test key path
	if err != nil {
		t.Skipf("no local key (make keycloak-key): %v", err)
	}
	block, _ := pem.Decode(b)
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(*rsa.PrivateKey)
}
