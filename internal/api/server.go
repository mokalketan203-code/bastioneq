package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/securemesh/securemesh/internal/api/handlers"
	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/config"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/telemetry"
)

// Server coordinates HTTP routing, security middlewares, and lifecycle control.
type Server struct {
	cfg          *config.Config
	store        database.Store
	tokenManager *auth.TokenManager
	logger       *telemetry.Logger
	httpServer   *http.Server
}

// NewServer builds and wires the SecureMesh HTTP Server.
func NewServer(cfg *config.Config, store database.Store, tokenManager *auth.TokenManager, logger *telemetry.Logger) *Server {
	s := &Server{
		cfg:          cfg,
		store:        store,
		tokenManager: tokenManager,
		logger:       logger,
	}

	mux := http.NewServeMux()
	s.registerRoutes(mux)

	// Apply outer middlewares:
	// Security Headers -> CORS Allowlist -> Global Rate Limit -> Size Limit -> Correlation/Recovery/Logging
	globalLimiter := middleware.NewRateLimiter(1000, time.Minute)
	var rootHandler http.Handler = mux
	rootHandler = middleware.RequestSizeLimiter(cfg.Server.MaxBodyBytes)(rootHandler)
	rootHandler = middleware.CorrelationMiddleware(logger)(rootHandler)
	rootHandler = globalLimiter.Middleware("api")(rootHandler)
	rootHandler = middleware.CORSMiddleware(cfg.Security.CORSAllowedOrigins)(rootHandler)
	rootHandler = middleware.SecurityHeadersMiddleware()(rootHandler)

	s.httpServer = &http.Server{
		Addr:           fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		Handler:        rootHandler,
		ReadTimeout:    cfg.Server.ReadTimeout,
		WriteTimeout:   cfg.Server.WriteTimeout,
		IdleTimeout:    cfg.Server.IdleTimeout,
		MaxHeaderBytes: cfg.Server.MaxHeaderBytes,
	}

	return s
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	healthH := handlers.NewHealthHandler(s.store)
	authH := handlers.NewAuthHandler(s.store, s.tokenManager)
	orgH := handlers.NewOrganizationHandler(s.store, s.tokenManager)
	envH := handlers.NewEnvironmentHandler(s.store)
	workloadH := handlers.NewWorkloadHandler(s.store)
	policyH := handlers.NewPolicyHandler(s.store)
	agentH := handlers.NewAgentHandler(s.store)
	telemetryH := handlers.NewTelemetryHandler(s.store)

	authMiddleware := middleware.AuthMiddleware(s.tokenManager)
	authRateLimit := middleware.NewRateLimiter(25, time.Minute).Middleware("auth")

	// Public Health Probes
	mux.HandleFunc("/healthz", healthH.Liveness)
	mux.HandleFunc("/readyz", healthH.Readiness)

	// Authentication Endpoints (Rate-limited)
	mux.Handle("/v1/auth/register", authRateLimit(http.HandlerFunc(authH.Register)))
	mux.Handle("/v1/auth/login", authRateLimit(http.HandlerFunc(authH.Login)))
	mux.HandleFunc("/v1/auth/roles", authH.ListRoles)
	mux.HandleFunc("/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		authMiddleware(http.HandlerFunc(authH.Logout)).ServeHTTP(w, r)
	})

	// Legacy Dev Token Minting Helper: strictly disabled unless non-production AND explicitly opted in via env
	mux.HandleFunc("/v1/auth/token", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Environment == "production" || !strings.EqualFold(os.Getenv("SECUREMESH_ENABLE_DEV_TOKEN_MINT"), "true") {
			handlers.WriteError(w, r, http.StatusForbidden, "ENDPOINT_DISABLED", "Direct token minting is disabled; use /v1/auth/login")
			return
		}
		if r.Method != http.MethodPost {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST allowed")
			return
		}
		var req struct {
			UserID          string `json:"user_id"`
			OrganizationID  string `json:"organization_id"`
			Role            string `json:"role"`
			IsPlatformAdmin bool   `json:"is_platform_admin"`
		}
		if err := handlers.ReadJSON(r, &req); err != nil {
			handlers.WriteError(w, r, http.StatusBadRequest, "INVALID_BODY", "Invalid JSON")
			return
		}
		if req.UserID == "" {
			req.UserID = "user-default"
		}
		if req.Role == "" {
			req.Role = "org_admin"
		}

		token, err := s.tokenManager.GenerateToken(req.UserID, req.OrganizationID, req.Role, req.IsPlatformAdmin, 24*time.Hour)
		if err != nil {
			handlers.WriteError(w, r, http.StatusInternalServerError, "TOKEN_ERROR", "Failed to issue token")
			return
		}

		handlers.WriteJSON(w, http.StatusOK, map[string]interface{}{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   86400,
		})
	})

	// User Profile & Role Switching
	mux.HandleFunc("/v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		authMiddleware(http.HandlerFunc(authH.Me)).ServeHTTP(w, r)
	})
	mux.HandleFunc("/v1/auth/switch-role", func(w http.ResponseWriter, r *http.Request) {
		authMiddleware(http.HandlerFunc(authH.SwitchRole)).ServeHTTP(w, r)
	})

	// Organizations (Creation requires authenticated Platform Administrator; self-service users register via /v1/auth/register)
	mux.HandleFunc("/v1/organizations", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			authMiddleware(middleware.RequirePlatformAdmin()(http.HandlerFunc(orgH.CreateOrganization))).ServeHTTP(w, r)
		case http.MethodGet:
			authMiddleware(http.HandlerFunc(orgH.ListOrganizations)).ServeHTTP(w, r)
		default:
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	})

	mux.HandleFunc("/v1/organizations/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1/organizations/")
		parts := strings.Split(path, "/")
		if len(parts) == 0 || parts[0] == "" {
			handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
			return
		}
		orgID := parts[0]

		// 1. /v1/organizations/{orgID}
		if len(parts) == 1 {
			if r.Method != http.MethodGet {
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
				return
			}
			authMiddleware(middleware.RequirePermission(auth.PermOrgRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				orgH.GetOrganization(w, r, orgID)
			}))).ServeHTTP(w, r)
			return
		}

		// 2. /v1/organizations/{orgID}/members...
		if parts[1] == "members" {
			if len(parts) == 2 {
				// GET /v1/organizations/{orgID}/members
				if r.Method != http.MethodGet {
					handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
					return
				}
				authMiddleware(middleware.RequirePermission(auth.PermOrgRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					orgH.ListMembers(w, r, orgID)
				}))).ServeHTTP(w, r)
				return
			}
			if len(parts) == 3 {
				// DELETE /v1/organizations/{orgID}/members/{userID}
				targetUserID := parts[2]
				if r.Method != http.MethodDelete {
					handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
					return
				}
				authMiddleware(middleware.RequirePermission(auth.PermOrgWrite)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					orgH.RemoveMember(w, r, orgID, targetUserID)
				}))).ServeHTTP(w, r)
				return
			}
			if len(parts) == 4 && parts[3] == "role" {
				// PUT /v1/organizations/{orgID}/members/{userID}/role
				targetUserID := parts[2]
				if r.Method != http.MethodPut && r.Method != http.MethodPatch {
					handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
					return
				}
				authMiddleware(middleware.RequirePermission(auth.PermOrgWrite)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					orgH.UpdateMemberRole(w, r, orgID, targetUserID)
				}))).ServeHTTP(w, r)
				return
			}
		}

		// 3. /v1/organizations/{orgID}/invitations...
		if parts[1] == "invitations" {
			if len(parts) == 2 {
				switch r.Method {
				case http.MethodGet:
					authMiddleware(middleware.RequirePermission(auth.PermOrgRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						orgH.ListInvitations(w, r, orgID)
					}))).ServeHTTP(w, r)
				case http.MethodPost:
					authMiddleware(middleware.RequirePermission(auth.PermOrgWrite)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						orgH.CreateInvitation(w, r, orgID)
					}))).ServeHTTP(w, r)
				default:
					handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
				}
				return
			}
			if len(parts) == 3 {
				// DELETE /v1/organizations/{orgID}/invitations/{invID}
				invID := parts[2]
				if r.Method != http.MethodDelete && r.Method != http.MethodPost {
					handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
					return
				}
				authMiddleware(middleware.RequirePermission(auth.PermOrgWrite)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					orgH.RevokeInvitation(w, r, orgID, invID)
				}))).ServeHTTP(w, r)
				return
			}
		}

		handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
	})

	// Organization alias (/v1/orgs/ -> /v1/organizations/)
	mux.HandleFunc("/v1/orgs/", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.Replace(r.URL.Path, "/v1/orgs/", "/v1/organizations/", 1)
		mux.ServeHTTP(w, r)
	})

	// Invitations (Public acceptance / landing - rate-limited)
	mux.Handle("/v1/invitations/", authRateLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1/invitations/")
		parts := strings.Split(path, "/")
		if len(parts) == 0 || parts[0] == "" {
			handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Invitation not found")
			return
		}
		token := parts[0]

		if len(parts) == 1 {
			// GET /v1/invitations/{token}
			if r.Method != http.MethodGet {
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
				return
			}
			orgH.GetInvitationByToken(w, r, token)
			return
		}

		if len(parts) == 2 && parts[1] == "accept" {
			// POST /v1/invitations/{token}/accept
			if r.Method != http.MethodPost {
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
				return
			}
			if r.Header.Get("Authorization") != "" {
				authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					orgH.AcceptInvitation(w, r, token)
				})).ServeHTTP(w, r)
			} else {
				orgH.AcceptInvitation(w, r, token)
			}
			return
		}

		handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
	})))

	// Environments
	mux.HandleFunc("/v1/environments", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			authMiddleware(middleware.RequirePermission(auth.PermEnvWrite)(http.HandlerFunc(envH.CreateEnvironment))).ServeHTTP(w, r)
		case http.MethodGet:
			authMiddleware(middleware.RequirePermission(auth.PermEnvRead)(http.HandlerFunc(envH.ListEnvironments))).ServeHTTP(w, r)
		default:
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	})

	mux.HandleFunc("/v1/environments/", func(w http.ResponseWriter, r *http.Request) {
		envID := strings.TrimPrefix(r.URL.Path, "/v1/environments/")
		if envID == "" || strings.Contains(envID, "/") {
			handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			authMiddleware(middleware.RequirePermission(auth.PermEnvRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				envH.GetEnvironment(w, r, envID)
			}))).ServeHTTP(w, r)
		case http.MethodPut, http.MethodPatch:
			authMiddleware(middleware.RequirePermission(auth.PermEnvWrite)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				envH.UpdateEnvironment(w, r, envID)
			}))).ServeHTTP(w, r)
		case http.MethodDelete:
			authMiddleware(middleware.RequirePermission(auth.PermEnvWrite)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				envH.DeleteEnvironment(w, r, envID)
			}))).ServeHTTP(w, r)
		default:
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	})

	// Workloads
	mux.HandleFunc("/v1/workloads", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			authMiddleware(middleware.RequirePermission(auth.PermWorkloadWrite)(http.HandlerFunc(workloadH.CreateWorkload))).ServeHTTP(w, r)
		case http.MethodGet:
			authMiddleware(middleware.RequirePermission(auth.PermWorkloadRead)(http.HandlerFunc(workloadH.ListWorkloads))).ServeHTTP(w, r)
		default:
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	})

	mux.HandleFunc("/v1/workloads/", func(w http.ResponseWriter, r *http.Request) {
		workloadID := strings.TrimPrefix(r.URL.Path, "/v1/workloads/")
		if workloadID == "" || strings.Contains(workloadID, "/") {
			handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
			return
		}
		if r.Method != http.MethodGet {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		authMiddleware(middleware.RequirePermission(auth.PermWorkloadRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			workloadH.GetWorkload(w, r, workloadID)
		}))).ServeHTTP(w, r)
	})

	// Policies
	mux.HandleFunc("/v1/policies", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			authMiddleware(middleware.RequirePermission(auth.PermPolicyWrite)(http.HandlerFunc(policyH.CreatePolicy))).ServeHTTP(w, r)
		case http.MethodGet:
			authMiddleware(middleware.RequirePermission(auth.PermPolicyRead)(http.HandlerFunc(policyH.ListPolicies))).ServeHTTP(w, r)
		default:
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	})

	mux.HandleFunc("/v1/policies/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/policies/"), "/")
		if path == "" {
			handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Policy ID required")
			return
		}
		parts := strings.Split(path, "/")
		policyID := parts[0]

		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				authMiddleware(middleware.RequirePermission(auth.PermPolicyRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					policyH.GetPolicy(w, r, policyID)
				}))).ServeHTTP(w, r)
			case http.MethodPut, http.MethodPatch:
				authMiddleware(middleware.RequirePermission(auth.PermPolicyWrite)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					policyH.UpdatePolicy(w, r, policyID)
				}))).ServeHTTP(w, r)
			default:
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			}
			return
		}

		action := parts[1]
		switch action {
		case "validate":
			if r.Method != http.MethodPost {
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST allowed")
				return
			}
			authMiddleware(middleware.RequirePermission(auth.PermPolicyRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				policyH.ValidatePolicy(w, r, policyID)
			}))).ServeHTTP(w, r)
		case "simulate":
			if r.Method != http.MethodPost {
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST allowed")
				return
			}
			authMiddleware(middleware.RequirePermission(auth.PermPolicyRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				policyH.SimulatePolicy(w, r, policyID)
			}))).ServeHTTP(w, r)
		case "compile":
			if r.Method != http.MethodPost && r.Method != http.MethodGet {
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST or GET allowed")
				return
			}
			authMiddleware(middleware.RequirePermission(auth.PermPolicyRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				policyH.CompilePolicy(w, r, policyID)
			}))).ServeHTTP(w, r)
		case "versions":
			if len(parts) == 2 {
				if r.Method != http.MethodGet {
					handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only GET allowed")
					return
				}
				authMiddleware(middleware.RequirePermission(auth.PermPolicyRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					policyH.ListPolicyVersions(w, r, policyID)
				}))).ServeHTTP(w, r)
				return
			}
			if len(parts) == 3 {
				if r.Method != http.MethodGet {
					handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only GET allowed")
					return
				}
				vNum, err := strconv.Atoi(parts[2])
				if err != nil {
					handlers.WriteError(w, r, http.StatusBadRequest, "INVALID_VERSION", "Version must be an integer")
					return
				}
				authMiddleware(middleware.RequirePermission(auth.PermPolicyRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					policyH.GetPolicyVersion(w, r, policyID, vNum)
				}))).ServeHTTP(w, r)
				return
			}
			handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
		case "deployments":
			if r.Method != http.MethodPost {
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST allowed")
				return
			}
			authMiddleware(middleware.RequirePermission(auth.PermPolicyDeploy)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				policyH.DeployPolicy(w, r, policyID)
			}))).ServeHTTP(w, r)
		case "rollback":
			if r.Method != http.MethodPost {
				handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST allowed")
				return
			}
			authMiddleware(middleware.RequirePermission(auth.PermPolicyDeploy)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				policyH.RollbackPolicy(w, r, policyID)
			}))).ServeHTTP(w, r)
		default:
			handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Endpoint action not found")
		}
	})

	// Security Telemetry Events & Metrics
	mux.HandleFunc("/v1/security/events", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			authMiddleware(middleware.RequirePermission(auth.PermWorkloadWrite)(http.HandlerFunc(telemetryH.RecordSecurityEvent))).ServeHTTP(w, r)
		case http.MethodGet:
			authMiddleware(middleware.RequirePermission(auth.PermAuditRead)(http.HandlerFunc(telemetryH.ListSecurityEvents))).ServeHTTP(w, r)
		default:
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	})

	mux.HandleFunc("/v1/security/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		authMiddleware(middleware.RequirePermission(auth.PermAuditRead)(http.HandlerFunc(telemetryH.GetSecurityStats))).ServeHTTP(w, r)
	})

	// SIEM Alert Webhooks
	mux.HandleFunc("/v1/security/alerts/webhook", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			authMiddleware(middleware.RequirePermission(auth.PermAuditRead)(http.HandlerFunc(telemetryH.GetAlertWebhook))).ServeHTTP(w, r)
		case http.MethodPost:
			authMiddleware(middleware.RequirePermission(auth.PermPolicyWrite)(http.HandlerFunc(telemetryH.SaveAlertWebhook))).ServeHTTP(w, r)
		default:
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	})

	mux.HandleFunc("/v1/security/alerts/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		authMiddleware(middleware.RequirePermission(auth.PermPolicyWrite)(http.HandlerFunc(telemetryH.TestAlertWebhook))).ServeHTTP(w, r)
	})

	// Audit Events, Integrity Verification & Tamper-Evident Export
	mux.HandleFunc("/v1/audit-events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		authMiddleware(middleware.RequirePermission(auth.PermAuditRead)(http.HandlerFunc(telemetryH.ListAuditEvents))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/v1/audit-events/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		authMiddleware(middleware.RequirePermission(auth.PermAuditRead)(http.HandlerFunc(telemetryH.ExportAuditEvents))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/v1/audit-events/verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		authMiddleware(middleware.RequirePermission(auth.PermAuditRead)(http.HandlerFunc(telemetryH.VerifyAuditIntegrity))).ServeHTTP(w, r)
	})

	// Agent Endpoints
	mux.HandleFunc("/v1/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		authMiddleware(middleware.RequirePermission(auth.PermWorkloadWrite)(http.HandlerFunc(agentH.Heartbeat))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/v1/agent/config/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			handlers.WriteError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		workloadID := strings.TrimPrefix(r.URL.Path, "/v1/agent/config/")
		if workloadID == "" || strings.Contains(workloadID, "/") {
			handlers.WriteError(w, r, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
			return
		}
		authMiddleware(middleware.RequirePermission(auth.PermWorkloadRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			agentH.GetConfig(w, r, workloadID)
		}))).ServeHTTP(w, r)
	})
}

// Handler returns the underlying http.Handler (useful for httptest testing).
func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

// Start begins listening on the configured network address.
func (s *Server) Start() error {
	s.logger.Info("Starting SecureMesh Control Plane Server",
		"addr", s.httpServer.Addr,
		"env", s.cfg.Environment,
	)
	if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("HTTP server ListenAndServe: %w", err)
	}
	return nil
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.logger.Info("Shutting down SecureMesh Control Plane Server gracefully...")
	return s.httpServer.Shutdown(ctx)
}
