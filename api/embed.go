// Package api holds the API contract. The bundled contract (one file, generated
// from api/openapi.yaml and its modules) is embedded so the server serves the
// exact contract its code was generated from.
package api

import (
	_ "embed"

	"github.com/getkin/kin-openapi/openapi3"
)

// Spec is the bundled contract, api/openapi.gen.yaml.
//
//go:embed openapi.gen.yaml
var Spec []byte

// Load parses the bundled contract. Servers are dropped so routes match by path,
// whatever host serves them.
func Load() (*openapi3.T, error) {
	spec, err := openapi3.NewLoader().LoadFromData(Spec)
	if err != nil {
		return nil, err
	}
	spec.Servers = nil
	return spec, spec.Validate(openapi3.NewLoader().Context)
}
