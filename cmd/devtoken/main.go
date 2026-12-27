// Command devtoken is a local development tool for the API's identity provider.
//
//	devtoken keygen   create the signing key and certificate of the local scripts clients
//	devtoken token    print an access token for a scripts client
//	devtoken invite   e-mail a user a link to register their passkey (caught by Mailpit locally)
//
// The client authenticates with a signed assertion (private_key_jwt): its
// private key stays in deploy/keycloak/dev/ (git-ignored) and Keycloak only
// knows the certificate. There is no client secret and no password.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "devtoken:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: devtoken keygen|token [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := fs.String("dir", "deploy/keycloak/dev", "directory of the client's key and certificate")
	client := fs.String("client", "bgp-scripts", "client ID")
	keyName := fs.String("key", "bgp-scripts", "key file name in -dir (the local clients share one development key)")
	issuer := fs.String("issuer", env("OIDC_ISSUER", "http://localhost:8180/realms/bgp"), "the realm's issuer URL (the assertion's audience)")
	tokenURL := fs.String("token-url", env("OIDC_TOKEN_URL", "http://localhost:8180/realms/bgp/protocol/openid-connect/token"), "token endpoint")
	claims := fs.Bool("claims", false, "print the token's claims instead of the token")
	user := fs.String("user", "researcher", "invite: the user's username")
	admin := fs.String("admin-url", env("KEYCLOAK_URL", "http://localhost:8180"), "invite: Keycloak's base URL")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "keygen":
		return keygen(*dir, *keyName)
	case "token":
		return token(filepath.Join(*dir, *keyName+".key.pem"), *client, *issuer, *tokenURL, *claims)
	case "invite":
		return invite(*admin, *user)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// keygen writes an RSA key, a self-signed certificate for it, and keys.env with
// the certificate for the realm import. Existing keys are kept.
func keygen(dir, name string) error {
	client := name
	keyPath := filepath.Join(dir, client+".key.pem")
	if _, err := os.Stat(keyPath); err == nil { //nolint:gosec // local development tool: paths come from its own flags
		fmt.Println("key exists:", keyPath)
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // local development tool: paths come from its own flags
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: client},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil { //nolint:gosec // local development tool: paths come from its own flags
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, client+".crt.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // public certificate
		return err
	}
	envName := strings.ToUpper(strings.ReplaceAll(client, "-", "_")) + "_CERT"
	if err := os.WriteFile(filepath.Join(dir, "keys.env"), fmt.Appendf(nil, "%s=%s\n", envName, base64.StdEncoding.EncodeToString(der)), 0o644); err != nil { //nolint:gosec // public certificate
		return err
	}
	fmt.Println("created", keyPath, "and its certificate")
	return nil
}

func token(keyPath, client, issuer, tokenURL string, claims bool) error {
	b, err := os.ReadFile(keyPath) //nolint:gosec // local development path
	if err != nil {
		return fmt.Errorf("%w (run make keycloak-key first)", err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return errors.New("the key file is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return errors.New("expected an RSA key")
	}
	assertion, err := auth.ClientAssertion(key, jose.RS256, client, issuer)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tok, err := auth.ClientCredentialsToken(ctx, tokenURL, client, assertion)
	if err != nil {
		return err
	}
	if !claims {
		fmt.Println(tok)
		return nil
	}
	parts := strings.Split(tok, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return err
	}
	out, _ := json.MarshalIndent(m, "", "  ")
	fmt.Println(string(out))
	return nil
}

// invite asks Keycloak to e-mail the user a one-time link (valid 24 hours) that
// registers a passkey. It signs in as Keycloak's own administrator (master
// realm, local development credentials) — never as a user of the platform.
func invite(base, username string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"},
		"username": {env("KEYCLOAK_ADMIN_USERNAME", "admin")}, "password": {env("KEYCLOAK_ADMIN_PASSWORD", "keycloak-admin-local-only")}}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := call(ctx, http.MethodPost, base+"/realms/master/protocol/openid-connect/token", "", "application/x-www-form-urlencoded",
		strings.NewReader(form.Encode()), &tok); err != nil {
		return fmt.Errorf("signing in to Keycloak's admin API: %w", err)
	}
	var users []struct {
		ID string `json:"id"`
	}
	if err := call(ctx, http.MethodGet, base+"/admin/realms/bgp/users?exact=true&username="+url.QueryEscape(username), tok.AccessToken, "", nil, &users); err != nil {
		return err
	}
	if len(users) != 1 {
		return fmt.Errorf("no user %q in realm bgp", username)
	}
	q := url.Values{"lifespan": {"86400"}, "client_id": {"bgp-ui"}, "redirect_uri": {"http://localhost:8000/docs/"}}
	if err := call(ctx, http.MethodPut, base+"/admin/realms/bgp/users/"+users[0].ID+"/execute-actions-email?"+q.Encode(), tok.AccessToken,
		"application/json", strings.NewReader(`["webauthn-register-passwordless"]`), nil); err != nil {
		return err
	}
	fmt.Printf("sent %s a passkey enrolment link; open it from Mailpit: http://localhost:8025\n", username)
	return nil
}

func call(ctx context.Context, method, u, bearer, contentType string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, body) //nolint:gosec // local development tool: Keycloak's URL comes from its own flags
	if err != nil {
		return err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // local development tool, operator-given URL
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %d %s", method, req.URL.Path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
