package router

import (
	"fmt"
	"maps"
	"slices"

	"github.com/getkin/kin-openapi/openapi3"
)

// Policy is who may call an operation: anyone, or callers whose token carries
// every listed scope.
type Policy struct {
	Scopes []string // empty: public
}

// Public reports whether the operation needs no token.
func (p Policy) Public() bool { return len(p.Scopes) == 0 }

// policyOf reads an operation's policy from the contract: its own `security`, or
// the contract-wide default. An empty requirement list, or one empty
// requirement, means public. One requirement is supported (all its scopes are
// needed); alternatives ("this scheme or that one") are rejected at start-up
// rather than enforced loosely.
func policyOf(spec *openapi3.T, op *openapi3.Operation) (Policy, error) {
	reqs := spec.Security
	if op.Security != nil {
		reqs = *op.Security
	}
	switch {
	case len(reqs) == 0:
		return Policy{}, nil
	case len(reqs) > 1:
		return Policy{}, fmt.Errorf("operation %s: alternative security requirements are not supported", op.OperationID)
	}
	scopes := map[string]struct{}{}
	for scheme, s := range reqs[0] {
		if spec.Components == nil || spec.Components.SecuritySchemes[scheme] == nil {
			return Policy{}, fmt.Errorf("operation %s: unknown security scheme %q", op.OperationID, scheme)
		}
		for _, v := range s {
			scopes[v] = struct{}{}
		}
	}
	if len(reqs[0]) > 0 && len(scopes) == 0 {
		return Policy{}, fmt.Errorf("operation %s: a security requirement must list the scopes it needs", op.OperationID)
	}
	return Policy{Scopes: slices.Sorted(maps.Keys(scopes))}, nil
}
