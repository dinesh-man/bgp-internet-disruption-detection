package incidents

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// service is what the handler needs from the service layer.
type service interface {
	List(ctx context.Context, q ListQuery) (Page, error)
	Get(ctx context.Context, id string) (Detail, error)
}

// Handler serves the incidents operations. Parameters reach it already
// validated against the contract.
type Handler struct {
	svc     service
	baseURL string // absolute base of Link headers
	log     *slog.Logger
}

// NewHandler returns the handler.
func NewHandler(svc service, publicBaseURL string, log *slog.Logger) *Handler {
	return &Handler{svc: svc, baseURL: strings.TrimRight(publicBaseURL, "/"), log: log}
}

// ListIncidents serves GET /v1/incidents.
func (h *Handler) ListIncidents(w http.ResponseWriter, r *http.Request) {
	q := shared.NewQuery(r)
	lq := ListQuery{
		Filter: Filter{Status: q.String("status"), Kind: q.String("kind"), Country: q.String("country"), ASN: q.Int("asn", 0),
			Since: q.Time("since"), Until: q.Time("until")},
		Limit:  int(q.Int("limit", DefaultLimit)),
		Cursor: q.String("cursor"),
	}
	if err := q.Err(); err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	page, err := h.svc.List(r.Context(), lq)
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	body := contract.IncidentPage{Items: make([]contract.IncidentSummary, 0, len(page.Items))}
	for _, i := range page.Items {
		body.Items = append(body.Items, summary(i))
	}
	if page.NextCursor != "" {
		body.NextCursor = &page.NextCursor
		w.Header().Set("Link", "<"+h.nextLink(r, page.NextCursor)+`>; rel="next"`)
	}
	if err := shared.WriteJSONCached(w, r, body); err != nil {
		shared.WriteError(w, r, err, h.log)
	}
}

// GetIncident serves GET /v1/incidents/{incidentId}.
func (h *Handler) GetIncident(w http.ResponseWriter, r *http.Request) {
	d, err := h.svc.Get(r.Context(), r.PathValue("incidentId"))
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	s := summary(d.Incident)
	body := contract.IncidentDetail{
		Id: s.Id, Kind: s.Kind, Status: s.Status, Network: s.Network, NewOrigin: s.NewOrigin, Country: s.Country,
		StartedAt: s.StartedAt, EndedAt: s.EndedAt, NetworkPrefixes: s.NetworkPrefixes, AffectedPrefixes: s.AffectedPrefixes,
		CurrentPrefixes: s.CurrentPrefixes, PeakPrefixes: s.PeakPrefixes, Networks: s.Networks, WarmingUp: s.WarmingUp,
		Summary: s.Summary, EvidenceHash: s.EvidenceHash, UpdatedAt: d.UpdatedAt.UTC(),
		Prefixes: make([]contract.PrefixEvent, 0, len(d.Prefixes)), Members: make([]contract.IncidentSummary, 0, len(d.Members)),
	}
	for _, p := range d.Prefixes {
		body.Prefixes = append(body.Prefixes, contract.PrefixEvent{
			AnomalyId: p.AnomalyID, Prefix: p.Prefix, Kind: contract.PrefixEventKind(p.Kind), NewOrigin: p.NewOrigin,
			StartedAt: p.StartedAt.UTC(), EndedAt: utc(p.EndedAt), Resolution: enum[contract.PrefixEventResolution](p.Resolution),
			Rpki: enum[contract.PrefixEventRpki](p.RPKI), BaselinePeers: p.BaselinePeers, VisiblePeers: p.VisiblePeers,
		})
	}
	for _, m := range d.Members {
		body.Members = append(body.Members, summary(m))
	}
	if err := shared.WriteJSONCached(w, r, body); err != nil {
		shared.WriteError(w, r, err, h.log)
	}
}

// nextLink is the absolute URL of the next page, with the same parameters.
func (h *Handler) nextLink(r *http.Request, cursor string) string {
	q := url.Values{}
	for k, v := range r.URL.Query() {
		if k != "cursor" && len(v) > 0 {
			q.Set(k, v[0])
		}
	}
	q.Set("cursor", cursor)
	return h.baseURL + r.URL.Path + "?" + q.Encode()
}

func summary(i Incident) contract.IncidentSummary {
	s := contract.IncidentSummary{
		Id: i.ID, Kind: contract.IncidentKind(i.Kind), Status: contract.IncidentStatus(i.Status), Country: i.Country,
		StartedAt: i.StartedAt.UTC(), EndedAt: utc(i.EndedAt), NetworkPrefixes: i.NetworkPrefixes,
		AffectedPrefixes: i.AffectedPrefixes, CurrentPrefixes: i.CurrentPrefixes, PeakPrefixes: i.PeakPrefixes,
		Networks: i.Networks, WarmingUp: i.WarmingUp, Summary: i.Summary, EvidenceHash: i.EvidenceHash,
	}
	if i.ASN != nil {
		s.Network = &contract.Network{Asn: *i.ASN, Name: i.NetworkName, Country: i.Country}
	}
	if i.NewOrigin != nil {
		name := ""
		if i.NewOriginName != nil {
			name = *i.NewOriginName
		}
		s.NewOrigin = &contract.Network{Asn: *i.NewOrigin, Name: name}
	}
	return s
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func enum[T ~string](s *string) *T {
	if s == nil || *s == "" {
		return nil
	}
	v := T(*s)
	return &v
}
