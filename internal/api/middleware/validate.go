package middleware

import (
	"errors"
	"net/http"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// maxBody bounds request bodies; the API's requests are small JSON documents.
const maxBody = 1 << 20

// Validate checks the request against its operation in the contract — types,
// patterns, ranges, enums of path, query and header parameters, and the body —
// before the handler runs. The operation is fixed when the route is registered,
// so no second routing happens per request.
func Validate(route *routers.Route) Middleware {
	var pathParams []string
	for _, p := range append(route.PathItem.Parameters, route.Operation.Parameters...) {
		if p.Value != nil && p.Value.In == openapi3.ParameterInPath {
			pathParams = append(pathParams, p.Value.Name)
		}
	}
	opts := &openapi3filter.Options{
		AuthenticationFunc: openapi3filter.NoopAuthenticationFunc, // the access middleware authenticates
		MultiError:         false,
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			}
			params := make(map[string]string, len(pathParams))
			for _, name := range pathParams {
				params[name] = r.PathValue(name)
			}
			in := &openapi3filter.RequestValidationInput{Request: r, PathParams: params, Route: route, Options: opts}
			if err := openapi3filter.ValidateRequest(r.Context(), in); err != nil {
				shared.WriteProblem(w, r, http.StatusBadRequest, shared.TypeInvalidParameter, "Invalid parameter", describe(err))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// describe turns a validation error into a short message such as
// "limit: number must be at most 200".
func describe(err error) string {
	var re *openapi3filter.RequestError
	if !errors.As(err, &re) {
		return "the request does not match the API contract"
	}
	reason := re.Reason
	var se *openapi3.SchemaError
	if errors.As(re.Err, &se) {
		reason = se.Reason
	} else if reason == "" && re.Err != nil {
		reason = re.Err.Error()
	}
	if re.Parameter != nil {
		return re.Parameter.Name + ": " + reason
	}
	return reason
}
