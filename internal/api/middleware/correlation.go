package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"github.com/securemesh/securemesh/internal/telemetry"
)

type contextKey string

const (
	CorrelationIDKey contextKey = "correlation_id"
)

// CorrelationMiddleware injects or propagates a correlation ID for every request.
func CorrelationMiddleware(logger *telemetry.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			corrID := r.Header.Get("X-Correlation-ID")
			if corrID == "" {
				b := make([]byte, 16)
				_, _ = rand.Read(b)
				corrID = hex.EncodeToString(b)
			}

			w.Header().Set("X-Correlation-ID", corrID)
			ctx := context.WithValue(r.Context(), CorrelationIDKey, corrID)

			start := time.Now()
			wrappedWriter := &responseWriterInterceptor{ResponseWriter: w, statusCode: http.StatusOK}

			defer func() {
				if rec := recover(); rec != nil {
					logger.LogWithCorrelation(telemetry.LevelError, "Unhandled HTTP handler panic", corrID,
						"panic", fmt.Sprintf("%v", rec),
						"method", r.Method,
						"path", r.URL.Path,
					)
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error_code":"INTERNAL_ERROR","message":"An unexpected server error occurred","correlation_id":"` + corrID + `"}`))
				}
			}()

			next.ServeHTTP(wrappedWriter, r.WithContext(ctx))

			duration := time.Since(start)
			logger.LogWithCorrelation(telemetry.LevelInfo, "HTTP Request Completed", corrID,
				"method", r.Method,
				"path", r.URL.Path,
				"status", wrappedWriter.statusCode,
				"duration_ms", duration.Milliseconds(),
				"remote_addr", r.RemoteAddr,
			)
		})
	}
}

// RequestSizeLimiter protects the server from oversized payloads.
func RequestSizeLimiter(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

// GetCorrelationID extracts correlation ID from context.
func GetCorrelationID(ctx context.Context) string {
	if val, ok := ctx.Value(CorrelationIDKey).(string); ok {
		return val
	}
	return ""
}

type responseWriterInterceptor struct {
	http.ResponseWriter
	statusCode int
}

func (w *responseWriterInterceptor) WriteHeader(code int) {
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}
