package evidence

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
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
	if err := shared.WriteJSONCached(w, r, shared.EvidenceDocument(d)); err != nil {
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
