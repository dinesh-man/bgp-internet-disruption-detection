package statistics

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// service is what the handler needs from the service layer.
type service interface {
	Countries(ctx context.Context, window string) (CountryStatistics, error)
	TTL() time.Duration
}

// Handler serves the statistics operations.
type Handler struct {
	svc service
	log *slog.Logger
}

// NewHandler returns the handler.
func NewHandler(svc service, log *slog.Logger) *Handler { return &Handler{svc: svc, log: log} }

// GetCountryStatistics serves GET /v1/statistics/countries.
func (h *Handler) GetCountryStatistics(w http.ResponseWriter, r *http.Request) {
	window := shared.NewQuery(r).String("window")
	if window == "" {
		window = "24h"
	}
	stats, err := h.svc.Countries(r.Context(), window)
	if err != nil {
		shared.WriteError(w, r, err, h.log)
		return
	}
	body := contract.CountryStatistics{Window: stats.Window, GeneratedAt: stats.GeneratedAt, Countries: make([]contract.CountryCount, 0, len(stats.Countries))}
	for _, c := range stats.Countries {
		body.Countries = append(body.Countries, contract.CountryCount{Country: c.Country, Started: c.Started, Open: c.Open, ByKind: c.ByKind})
	}
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(h.svc.TTL().Seconds())))
	if err := shared.WriteJSONCached(w, r, body); err != nil {
		shared.WriteError(w, r, err, h.log)
	}
}
