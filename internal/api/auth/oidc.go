package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/coreos/go-oidc/v3/oidc"
)

// OIDC verifies JSON Web Tokens issued by an OpenID Connect provider such as
// Keycloak, locally: the provider's signing keys are fetched once from its JWKS
// endpoint (found through discovery) and cached, and fetched again only when a
// token is signed with a key not seen before (key rotation). No request calls the
// provider.
type OIDC struct {
	verifier *oidc.IDTokenVerifier
}

// NewOIDC discovers the issuer's configuration. Tokens must be issued by issuer
// (iss), for audience (aud), signed with one of the provider's keys and within
// their validity period (exp, nbf).
func NewOIDC(ctx context.Context, issuer, audience string) (*OIDC, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("OIDC issuer and audience are required")
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery for %s: %w", issuer, err)
	}
	return &OIDC{verifier: provider.Verifier(&oidc.Config{ClientID: audience})}, nil
}

// Verify checks the token and returns its subject and scopes.
func (o *OIDC) Verify(ctx context.Context, token string) (Principal, error) {
	t, err := o.verifier.Verify(ctx, token)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	var claims struct {
		Scope string `json:"scope"`
	}
	if err := t.Claims(&claims); err != nil {
		return Principal{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return Principal{Subject: t.Subject, Scopes: ParseScopes(claims.Scope)}, nil
}
