// A separate file, not an inline script, so the Content-Security-Policy can forbid inline scripts.
window.ui = SwaggerUIBundle({
  url: "/openapi.yaml",
  dom_id: "#swagger-ui",
  deepLinking: true,
  displayRequestDuration: true,
  tryItOutEnabled: true,
  oauth2RedirectUrl: window.location.origin + "/docs/oauth2-redirect.html",
});
// "Authorize" signs in with a passkey at Keycloak (authorization code with PKCE,
// public client: no secret in the browser).
window.ui.initOAuth({
  clientId: "bgp-ui",
  usePkceWithAuthorizationCodeGrant: true,
  scopes: ["exports:create", "exports:read", "webhooks:manage"],
});
