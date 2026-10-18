package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/securemesh/securemesh/internal/database"
)

// HealthHandler serves liveness and readiness probes.
type HealthHandler struct {
	store database.Store
}

// NewHealthHandler creates a health probe handler.
func NewHealthHandler(store database.Store) *HealthHandler {
	return &HealthHandler{store: store}
}

// Liveness returns 200 OK if the process is running.
func (h *HealthHandler) Liveness(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "healthy",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// Readiness verifies that critical backend dependencies (PostgreSQL) are operational.
func (h *HealthHandler) Readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := h.store.Ping(ctx); err != nil {
		WriteError(w, r, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "PostgreSQL database check failed: "+err.Error())
		return
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "ready",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"database":  "connected",
	})
}
