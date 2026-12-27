package exports

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// service is what the handler needs from the service layer.
type service interface {
	Create(ctx context.Context, owner, key string, r Request) (Export, bool, error)
	Get(ctx context.Context, owner, id string) (Export, error)
	List(ctx context.Context, owner, cursor string, limit int) (Page, error)
	Downloadable(ctx context.Context, owner, id string) (Export, error)
	Lines(ctx context.Context, e Export, fn func(line string) error) error
}

// Handler serves the exports operations. They are protected: requests reach it
// only with a verified token holding the operation's scopes, and parameters and
// bodies already validated against the contract.
type Handler struct {
	svc     service
	baseURL string
	log     *slog.Logger
}

// NewHandler returns the handler.
func NewHandler(svc service, publicBaseURL string, log *slog.Logger) *Handler {
	return &Handler{svc: svc, baseURL: strings.TrimRight(publicBaseURL, "/"), log: log}
}

// owner is the caller: the token's subject.
func owner(r *http.Request) string {
	p, _ := auth.PrincipalFrom(r.Context())
	return p.Subject
}

// CreateExport serves POST /v1/exports.
func (h *Handler) CreateExport(w http.ResponseWriter, r *http.Request) {
	var body contract.ExportRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		shared.WriteError(w, r, shared.Invalid(shared.TypeInvalidParameter, "Invalid request body", "the body is not a valid export request"), h.log)
		return
	}
	e, _, err := h.svc.Create(r.Context(), owner(r), r.Header.Get("Idempotency-Key"), request(body))
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	w.Header().Set("Location", h.baseURL+"/v1/exports/"+e.ID)
	if err := shared.WriteJSON(w, http.StatusAccepted, h.export(e)); err != nil {
		shared.WriteError(w, r, err, h.log)
	}
}

// ListExports serves GET /v1/exports.
func (h *Handler) ListExports(w http.ResponseWriter, r *http.Request) {
	q := shared.NewQuery(r)
	limit, cursor := int(q.Int("limit", DefaultLimit)), q.String("cursor")
	if err := q.Err(); err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	page, err := h.svc.List(r.Context(), owner(r), cursor, limit)
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	body := contract.ExportPage{Items: make([]contract.Export, 0, len(page.Items))}
	for _, e := range page.Items {
		body.Items = append(body.Items, h.export(e))
	}
	if page.NextCursor != "" {
		body.NextCursor = &page.NextCursor
		q := url.Values{"cursor": {page.NextCursor}, "limit": {r.URL.Query().Get("limit")}}
		if q.Get("limit") == "" {
			q.Del("limit")
		}
		w.Header().Set("Link", "<"+h.baseURL+r.URL.Path+"?"+q.Encode()+`>; rel="next"`)
	}
	if err := shared.WriteJSON(w, http.StatusOK, body); err != nil {
		shared.WriteError(w, r, err, h.log)
	}
}

// GetExport serves GET /v1/exports/{exportId}.
func (h *Handler) GetExport(w http.ResponseWriter, r *http.Request) {
	e, err := h.svc.Get(r.Context(), owner(r), r.PathValue("exportId"))
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	if err := shared.WriteJSONCached(w, r, h.export(e)); err != nil {
		shared.WriteError(w, r, err, h.log)
	}
}

// writeTimeout bounds each write of a download, so a stalled client is
// disconnected while a slow but progressing one can take as long as it needs.
const writeTimeout = 30 * time.Second

// DownloadExport serves GET /v1/exports/{exportId}/download: the result as
// gzip-compressed newline-delimited JSON, streamed from its chunks.
func (h *Handler) DownloadExport(w http.ResponseWriter, r *http.Request) {
	e, err := h.svc.Downloadable(r.Context(), owner(r), r.PathValue("exportId"))
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "application/gzip")
	hd.Set("Content-Disposition", `attachment; filename="export-`+e.ID+`.ndjson.gz"`)
	hd.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	gz := gzip.NewWriter(w)
	err = h.svc.Lines(r.Context(), e, func(line string) error {
		if err := rc.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		if _, err := gz.Write([]byte(line)); err != nil {
			return err
		}
		_, err := gz.Write([]byte{'\n'})
		return err
	})
	if err == nil {
		err = gz.Close()
	}
	if err != nil { // headers are sent: the truncated download lacks its end line
		h.log.Warn("export download interrupted", "export_id", e.ID, "error", err)
	}
}

func (h *Handler) export(e Export) contract.Export {
	out := contract.Export{
		Id: e.ID, Status: contract.ExportStatus(e.Status), Request: requestDTO(e.Request), CreatedAt: e.CreatedAt.UTC(),
		StartedAt: utc(e.StartedAt), FinishedAt: utc(e.FinishedAt), ExpiresAt: utc(e.ExpiresAt), Incidents: e.Incidents, Error: e.Error,
	}
	if e.Status == StatusSucceeded {
		u := h.baseURL + "/v1/exports/" + e.ID + "/download"
		out.DownloadUrl = &u
	}
	return out
}

func request(b contract.ExportRequest) Request {
	r := Request{Since: b.Since, Until: b.Until}
	if b.Kinds != nil {
		for _, k := range *b.Kinds {
			r.Kinds = append(r.Kinds, string(k))
		}
	}
	if b.Countries != nil {
		r.Countries = *b.Countries
	}
	if b.Asns != nil {
		r.ASNs = *b.Asns
	}
	return r
}

func requestDTO(r Request) contract.ExportRequest {
	out := contract.ExportRequest{Since: r.Since.UTC(), Until: r.Until.UTC()}
	if len(r.Kinds) > 0 {
		kinds := make([]contract.IncidentKind, len(r.Kinds))
		for i, k := range r.Kinds {
			kinds[i] = contract.IncidentKind(k)
		}
		out.Kinds = &kinds
	}
	if len(r.Countries) > 0 {
		out.Countries = &r.Countries
	}
	if len(r.ASNs) > 0 {
		out.Asns = &r.ASNs
	}
	return out
}

func incidentDTO(i IncidentRow) contract.IncidentSummary {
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
