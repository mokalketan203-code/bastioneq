package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/securemesh/securemesh/internal/auth"
)

type authContextKey string

const (
	ClaimsKey authContextKey = "user_claims"
)

// AuthMiddleware extracts and cryptographically validates the Bearer token.
func AuthMiddleware(tokenManager *auth.TokenManager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			corrID := GetCorrelationID(r.Context())
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				writeAuthError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Missing Authorization header", corrID)
				return
			}

			parts := strings.Split(authHeader, " ")
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				writeAuthError(w, http.StatusUnauthorized, "MALFORMED_HEADER", "Authorization must be Bearer <token>", corrID)
				return
			}

			claims, err := tokenManager.VerifyToken(parts[1])
			if err != nil {
				writeAuthError(w, http.StatusUnauthorized, "INVALID_TOKEN", err.Error(), corrID)
				return
			}

			ctx := context.WithValue(r.Context(), ClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequirePermission verifies the caller holds the specified RBAC permission.
func RequirePermission(permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			corrID := GetCorrelationID(r.Context())
			claims := GetClaims(r.Context())
			if claims == nil {
				writeAuthError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", corrID)
				return
			}

			if claims.IsPlatformAdmin {
				next.ServeHTTP(w, r)
				return
			}

			if !auth.HasPermission(claims.Role, permission) {
				writeAuthError(w, http.StatusForbidden, "FORBIDDEN", "Insufficient role permissions for this operation", corrID)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequirePlatformAdmin ensures only platform administrators can invoke the endpoint.
func RequirePlatformAdmin() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			corrID := GetCorrelationID(r.Context())
			claims := GetClaims(r.Context())
			if claims == nil || !claims.IsPlatformAdmin {
				writeAuthError(w, http.StatusForbidden, "FORBIDDEN", "Platform Administrator privilege required", corrID)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// GetClaims retrieves Claims from request context.
func GetClaims(ctx context.Context) *auth.Claims {
	if claims, ok := ctx.Value(ClaimsKey).(*auth.Claims); ok {
		return claims
	}
	return nil
}

func writeAuthError(w http.ResponseWriter, status int, code, msg, corrID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error_code":     code,
		"message":        msg,
		"correlation_id": corrID,
	})
}
