package evidence

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
)

// service is what the handler needs from the service layer.
type service interface {
	Get(ctx context.Context, id string) (Document, error)
	Verify(ctx context.Context, id string) (Verification, error)
}

// Handler serves the evidence operations.
type Handler struct {
	svc service
	log *slog.Logger
}

// NewHandler returns the handler.
func NewHandler(svc service, log *slog.Logger) *Handler { return &Handler{svc: svc, log: log} }

// GetIncidentEvidence serves GET /v1/incidents/{incidentId}/evidence.
func (h *Handler) GetIncidentEvidence(w http.ResponseWriter, r *http.Request) {
	d, err := h.svc.Get(r.Context(), r.PathValue("incidentId"))
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	if err := shared.WriteJSONCached(w, r, document(d)); err != nil {
		shared.WriteError(w, r, err, h.log)
	}
}

// VerifyIncidentEvidence serves GET /v1/incidents/{incidentId}/verification.
// The check runs on every request, so the response is never cached.
func (h *Handler) VerifyIncidentEvidence(w http.ResponseWriter, r *http.Request) {
	v, err := h.svc.Verify(r.Context(), r.PathValue("incidentId"))
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	body := contract.Verification{IncidentId: v.IncidentID, Verified: v.Verified(), ComputedHash: v.Computed,
		DocumentHash: v.DocumentHash, IncidentHash: v.IncidentHash, CheckedAt: v.CheckedAt}
	if err := shared.WriteJSON(w, http.StatusOK, body); err != nil {
		shared.WriteError(w, r, err, h.log)
	}
}

func document(d Document) contract.Evidence {
	e := contract.Evidence{
		Id: d.ID, Kind: contract.IncidentKind(d.Kind), Status: contract.IncidentStatus(d.Status), StartedAt: d.StartedAt.UTC(),
		EndedAt: utc(d.EndedAt), NetworkPrefixes: int32(d.NetworkPrefixes), AffectedPrefixes: int32(d.AffectedPrefixes), //nolint:gosec // prefix counts
		CurrentPrefixes: int32(d.CurrentPrefixes), PeakPrefixes: int32(d.PeakPrefixes), Summary: d.Summary, //nolint:gosec // prefix counts
		ContentHash: d.ContentHash, UpdatedAt: d.UpdatedAt.UTC(), ExpiresAt: utc(d.ExpiresAt), Country: nonEmpty(d.Country),
		Rules: contract.EvidenceRules{Share: d.Rules.Share, MinPrefixes: d.Rules.MinPrefixes, LargePrefixes: d.Rules.LargePrefixes,
			LargeShare: d.Rules.LargeShare, QuietMinutes: d.Rules.QuietMinutes, Country: nonEmpty(d.Rules.Country)},
		Network: network(d.Network), NewOrigin: network(d.NewOrigin),
		Prefixes: make([]contract.EvidencePrefix, 0, len(d.Prefixes)), Members: make([]contract.EvidenceMember, 0, len(d.Members)),
		Timeline: make([]contract.TimelineEntry, 0, len(d.Timeline)),
	}
	for _, p := range d.Prefixes {
		ep := contract.EvidencePrefix{AnomalyId: p.AnomalyID, Prefix: p.Prefix, Kind: p.Kind, StartedAt: p.StartedAt.UTC(),
			EndedAt: utc(p.EndedAt), Resolution: nonEmpty(p.Resolution), Rpki: nonEmpty(p.RPKI),
			BaselinePeers: int32(p.BaselinePeers), VisiblePeers: int32(p.VisiblePeers)} //nolint:gosec // peer counts
		if p.NewOrigin != 0 {
			o := int64(p.NewOrigin)
			ep.NewOrigin = &o
		}
		if p.WarmingUp {
			ep.WarmingUp = &p.WarmingUp
		}
		e.Prefixes = append(e.Prefixes, ep)
	}
	for _, m := range d.Members {
		e.Members = append(e.Members, contract.EvidenceMember{IncidentId: m.IncidentID, Asn: int64(m.ASN), Name: nonEmpty(m.Name),
			StartedAt: m.StartedAt.UTC(), PeakPrefixes: int32(m.PeakPrefixes), NetworkPrefixes: int32(m.NetworkPrefixes)}) //nolint:gosec // prefix counts
	}
	timeline := slices.Clone(d.Timeline)
	slices.SortStableFunc(timeline, func(a, b evidencedoc.TimelineEntry) int { return a.At.Compare(b.At) })
	for _, t := range timeline {
		e.Timeline = append(e.Timeline, contract.TimelineEntry{At: t.At.UTC(), Event: t.Event, Prefix: nonEmpty(t.Prefix),
			AnomalyId: nonEmpty(t.AnomalyID), MemberIncidentId: nonEmpty(t.MemberID)})
	}
	return e
}

func network(n *evidencedoc.NetworkInfo) *contract.Network {
	if n == nil {
		return nil
	}
	return &contract.Network{Asn: int64(n.ASN), Name: n.Name, Country: nonEmpty(n.Country)}
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
