package handlers

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/securemesh/securemesh/internal/api/middleware"
)

// StandardError represents consistent JSON error payloads across all APIs.
type StandardError struct {
	ErrorCode     string   `json:"error_code"`
	Message       string   `json:"message"`
	CorrelationID string   `json:"correlation_id"`
	Details       []string `json:"details,omitempty"`
}

// WriteJSON sends a JSON response with status code.
func WriteJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// WriteError sends a standard error response with correlation ID.
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string, details ...string) {
	corrID := middleware.GetCorrelationID(r.Context())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(StandardError{
		ErrorCode:     code,
		Message:       message,
		CorrelationID: corrID,
		Details:       details,
	})
}

// ReadJSON safely decodes request bodies into target struct.
func ReadJSON(r *http.Request, target interface{}) error {
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		if err == io.EOF {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	return nil
}
