package handlers

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/securemesh/securemesh/internal/api/middleware"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/licensing"
	"github.com/securemesh/securemesh/internal/models"
)

type TelemetryHandler struct {
	store database.Store
}

func NewTelemetryHandler(store database.Store) *TelemetryHandler {
	return &TelemetryHandler{store: store}
}

// RecordSecurityEvent receives data-plane decisions and logs them with optional alert triggering.
func (h *TelemetryHandler) RecordSecurityEvent(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	var ev models.SecurityEvent
	if err := ReadJSON(r, &ev); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_BODY", "Invalid security event payload")
		return
	}

	if !claims.IsPlatformAdmin {
		if ev.OrganizationID != "" && ev.OrganizationID != claims.OrganizationID {
			WriteError(w, r, http.StatusForbidden, "FORBIDDEN", "Cannot submit security telemetry events for another organization")
			return
		}
		ev.OrganizationID = claims.OrganizationID
	} else if ev.OrganizationID == "" {
		ev.OrganizationID = claims.OrganizationID
	}

	if ev.SourceIdentity == "" || ev.DestinationIdentity == "" || ev.Decision == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "source_identity, destination_identity, and decision are required")
		return
	}

	if ev.ID == "" {
		rawID := make([]byte, 16)
		_, _ = rand.Read(rawID)
		ev.ID = hex.EncodeToString(rawID)
	}

	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	ev.Decision = strings.ToUpper(strings.TrimSpace(ev.Decision))
	if ev.Severity == "" {
		if strings.HasPrefix(ev.Decision, "DENIED") {
			ev.Severity = "WARNING"
			if ev.Decision == "DENIED_UNAUTHORIZED" || ev.Decision == "DENIED_EXPIRED_CERT" {
				ev.Severity = "CRITICAL"
			}
		} else {
			ev.Severity = "INFO"
		}
	} else {
		ev.Severity = strings.ToUpper(strings.TrimSpace(ev.Severity))
	}

	if ev.Protocol == "" {
		ev.Protocol = "http"
	}

	if err := h.store.RecordSecurityEvent(r.Context(), &ev); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to record security event")
		return
	}

	WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"status":   "recorded",
		"id":       ev.ID,
		"severity": ev.Severity,
		"decision": ev.Decision,
	})
}

// ListSecurityEvents lists and filters data-plane security events.
func (h *TelemetryHandler) ListSecurityEvents(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		if orgQuery := r.URL.Query().Get("organization_id"); orgQuery != "" {
			lookupOrgID = orgQuery
		}
	}

	envID := r.URL.Query().Get("environment_id")
	decisionFilter := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("decision")))
	severityFilter := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("severity")))
	sourceFilter := strings.TrimSpace(r.URL.Query().Get("source_identity"))
	destFilter := strings.TrimSpace(r.URL.Query().Get("destination_identity"))

	limit := 50
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 {
			if l > 500 {
				limit = 500
			} else {
				limit = l
			}
		}
	}

	// Fetch larger slice to accommodate in-memory post-filters
	rawEvents, err := h.store.ListSecurityEvents(r.Context(), lookupOrgID, envID, 500)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list security events")
		return
	}

	filtered := make([]*models.SecurityEvent, 0, len(rawEvents))
	for _, ev := range rawEvents {
		if decisionFilter != "" && ev.Decision != decisionFilter {
			continue
		}
		if severityFilter != "" && ev.Severity != severityFilter {
			continue
		}
		if sourceFilter != "" && !strings.Contains(strings.ToLower(ev.SourceIdentity), strings.ToLower(sourceFilter)) {
			continue
		}
		if destFilter != "" && !strings.Contains(strings.ToLower(ev.DestinationIdentity), strings.ToLower(destFilter)) {
			continue
		}
		filtered = append(filtered, ev)
		if len(filtered) >= limit {
			break
		}
	}

	WriteJSON(w, http.StatusOK, filtered)
}

// GetSecurityStats computes real-time security statistics and threat aggregates.
func (h *TelemetryHandler) GetSecurityStats(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		if orgQuery := r.URL.Query().Get("organization_id"); orgQuery != "" {
			lookupOrgID = orgQuery
		}
	}

	envID := r.URL.Query().Get("environment_id")
	rawEvents, err := h.store.ListSecurityEvents(r.Context(), lookupOrgID, envID, 1000)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to calculate security stats")
		return
	}

	stats := models.SecurityStats{
		TotalEvents:        len(rawEvents),
		DecisionsBreakdown: make(map[string]int),
		SeverityBreakdown:  make(map[string]int),
	}

	for _, ev := range rawEvents {
		stats.DecisionsBreakdown[ev.Decision]++
		stats.SeverityBreakdown[ev.Severity]++

		if ev.Decision == "PERMITTED" {
			stats.PermittedCount++
		} else {
			stats.DeniedCount++
			switch ev.Decision {
			case "DENIED_UNAUTHORIZED":
				stats.DeniedUnauthorized++
			case "DENIED_EXPIRED_CERT":
				stats.DeniedExpiredCert++
			case "RATE_LIMITED":
				stats.RateLimited++
			}
		}

		if ev.Severity == "CRITICAL" {
			stats.CriticalAlerts++
		} else if ev.Severity == "WARNING" {
			stats.WarningAlerts++
		}
	}

	if stats.TotalEvents > 0 {
		pct := (float64(stats.PermittedCount) / float64(stats.TotalEvents)) * 100
		stats.AllowedPercentage = math.Round(pct*10) / 10
	} else {
		stats.AllowedPercentage = 100.0
	}

	WriteJSON(w, http.StatusOK, stats)
}

// VerifyPayloadIntegrity verifies whether SHA256(payload) matches stored PayloadHash.
func VerifyPayloadIntegrity(payload map[string]interface{}, storedHash string) bool {
	b, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	h := sha256.Sum256(b)
	calcHash := hex.EncodeToString(h[:])
	return strings.EqualFold(calcHash, storedHash)
}

// ListAuditEvents lists audit events with cryptographic integrity verification flags.
func (h *TelemetryHandler) ListAuditEvents(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		if orgQuery := r.URL.Query().Get("organization_id"); orgQuery != "" {
			lookupOrgID = orgQuery
		}
	}

	limit := 50
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 {
			if l > 500 {
				limit = 500
			} else {
				limit = l
			}
		}
	}

	actionFilter := strings.TrimSpace(r.URL.Query().Get("action"))
	resourceFilter := strings.TrimSpace(r.URL.Query().Get("resource_type"))

	rawEvents, err := h.store.ListAuditEvents(r.Context(), lookupOrgID, 500)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list audit events")
		return
	}

	items := make([]models.AuditExportItem, 0, len(rawEvents))
	for _, ev := range rawEvents {
		if actionFilter != "" && !strings.EqualFold(ev.Action, actionFilter) {
			continue
		}
		if resourceFilter != "" && !strings.EqualFold(ev.ResourceType, resourceFilter) {
			continue
		}

		verified := VerifyPayloadIntegrity(ev.Payload, ev.PayloadHash)
		items = append(items, models.AuditExportItem{
			ID:           ev.ID,
			Timestamp:    ev.Timestamp,
			ActorID:      ev.ActorID,
			ActorRole:    ev.ActorRole,
			Action:       ev.Action,
			ResourceType: ev.ResourceType,
			ResourceID:   ev.ResourceID,
			IPAddress:    ev.IPAddress,
			Payload:      ev.Payload,
			PayloadHash:  ev.PayloadHash,
			HashVerified: verified,
		})

		if len(items) >= limit {
			break
		}
	}

	WriteJSON(w, http.StatusOK, items)
}

// ExportAuditEvents exports the audit trail in tamper-evident JSON or CSV format.
func (h *TelemetryHandler) ExportAuditEvents(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		if orgQuery := r.URL.Query().Get("organization_id"); orgQuery != "" {
			lookupOrgID = orgQuery
		}
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}

	if format == "csv" {
		plan := "enterprise"
		if lookupOrgID != "" {
			org, orgErr := h.store.GetOrganization(r.Context(), lookupOrgID)
			plan = "starter"
			if orgErr == nil && org != nil && org.Plan != "" {
				plan = org.Plan
			}
		} else if !claims.IsPlatformAdmin {
			plan = "starter"
		}
		if quotaErr := licensing.CheckAuditExportAllowed(plan); quotaErr != nil {
			WriteError(w, r, http.StatusForbidden, "QUOTA_EXCEEDED", quotaErr.Error())
			return
		}
	}

	limit := 1000
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 {
			if l > 5000 {
				l = 5000
			}
			limit = l
		}
	}

	rawEvents, err := h.store.ListAuditEvents(r.Context(), lookupOrgID, limit)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to export audit events")
		return
	}

	allValid := true
	exportItems := make([]models.AuditExportItem, 0, len(rawEvents))
	for _, ev := range rawEvents {
		verified := VerifyPayloadIntegrity(ev.Payload, ev.PayloadHash)
		if !verified {
			allValid = false
		}
		exportItems = append(exportItems, models.AuditExportItem{
			ID:           ev.ID,
			Timestamp:    ev.Timestamp,
			ActorID:      ev.ActorID,
			ActorRole:    ev.ActorRole,
			Action:       ev.Action,
			ResourceType: ev.ResourceType,
			ResourceID:   ev.ResourceID,
			IPAddress:    ev.IPAddress,
			Payload:      ev.Payload,
			PayloadHash:  ev.PayloadHash,
			HashVerified: verified,
		})
	}

	integrityStatus := "VERIFIED_UNMODIFIED"
	if !allValid {
		integrityStatus = "TAMPER_DETECTED"
	}

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		filename := fmt.Sprintf("securemesh-audit-export-%d.csv", time.Now().Unix())
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
		w.WriteHeader(http.StatusOK)

		writer := csv.NewWriter(w)
		_ = writer.Write([]string{
			"id", "timestamp", "actor_id", "actor_role", "action",
			"resource_type", "resource_id", "ip_address", "payload_hash", "hash_verified", "payload_json",
		})

		for _, item := range exportItems {
			payloadBytes, _ := json.Marshal(item.Payload)
			_ = writer.Write([]string{
				sanitizeCSVCell(item.ID),
				sanitizeCSVCell(item.Timestamp.Format(time.RFC3339)),
				sanitizeCSVCell(item.ActorID),
				sanitizeCSVCell(item.ActorRole),
				sanitizeCSVCell(item.Action),
				sanitizeCSVCell(item.ResourceType),
				sanitizeCSVCell(item.ResourceID),
				sanitizeCSVCell(item.IPAddress),
				sanitizeCSVCell(item.PayloadHash),
				strconv.FormatBool(item.HashVerified),
				sanitizeCSVCell(string(payloadBytes)),
			})
		}
		writer.Flush()
		return
	}

	// JSON format
	report := models.AuditVerificationReport{
		OrganizationID:  lookupOrgID,
		ExportedAt:      time.Now().UTC(),
		TotalRecords:    len(exportItems),
		IntegrityStatus: integrityStatus,
		AllHashesValid:  allValid,
		Events:          exportItems,
	}

	WriteJSON(w, http.StatusOK, report)
}

// VerifyAuditIntegrity runs a dedicated tamper verification scan across the audit trail.
func (h *TelemetryHandler) VerifyAuditIntegrity(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		if orgQuery := r.URL.Query().Get("organization_id"); orgQuery != "" {
			lookupOrgID = orgQuery
		}
	}

	rawEvents, err := h.store.ListAuditEvents(r.Context(), lookupOrgID, 1000)
	if err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve audit log")
		return
	}

	verifiedCount := 0
	tamperedCount := 0
	for _, ev := range rawEvents {
		if VerifyPayloadIntegrity(ev.Payload, ev.PayloadHash) {
			verifiedCount++
		} else {
			tamperedCount++
		}
	}

	status := "VERIFIED_UNMODIFIED"
	if tamperedCount > 0 {
		status = "TAMPER_DETECTED"
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"organization_id":  lookupOrgID,
		"total_events":     len(rawEvents),
		"verified_events":  verifiedCount,
		"tampered_events":  tamperedCount,
		"all_hashes_valid": tamperedCount == 0,
		"integrity_status": status,
		"verified_at":      time.Now().UTC(),
	})
}

// GetAlertWebhook retrieves the SIEM alert webhook configuration.
func (h *TelemetryHandler) GetAlertWebhook(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		if orgQuery := r.URL.Query().Get("organization_id"); orgQuery != "" {
			lookupOrgID = orgQuery
		}
	}

	cfg, err := h.store.GetAlertWebhook(r.Context(), lookupOrgID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			// Return default configuration
			WriteJSON(w, http.StatusOK, models.AlertWebhookConfig{
				OrganizationID: lookupOrgID,
				WebhookURL:     "",
				Enabled:        false,
				EventsFilter:   []string{"CRITICAL", "DENIED_UNAUTHORIZED", "DENIED_EXPIRED_CERT"},
			})
			return
		}
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve webhook configuration")
		return
	}

	WriteJSON(w, http.StatusOK, redactWebhookConfig(cfg))
}

// SaveAlertWebhook updates or creates the SIEM alert webhook configuration.
func (h *TelemetryHandler) SaveAlertWebhook(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		if orgQuery := r.URL.Query().Get("organization_id"); orgQuery != "" {
			lookupOrgID = orgQuery
		}
	}

	var req models.AlertWebhookConfig
	if err := ReadJSON(r, &req); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_BODY", "Invalid alert webhook payload")
		return
	}

	req.WebhookURL = strings.TrimSpace(req.WebhookURL)
	if req.Enabled && req.WebhookURL == "" {
		WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "webhook_url is required when webhook is enabled")
		return
	}

	if req.WebhookURL != "" {
		if err := validateSafeWebhookURL(req.WebhookURL); err != nil {
			WriteError(w, r, http.StatusBadRequest, "INVALID_WEBHOOK_URL", err.Error())
			return
		}
	}

	// Preserve existing secret token if omitted in update request
	if req.SecretToken == "" {
		if existingCfg, err := h.store.GetAlertWebhook(r.Context(), lookupOrgID); err == nil && existingCfg != nil {
			req.SecretToken = existingCfg.SecretToken
			if req.ID == "" {
				req.ID = existingCfg.ID
			}
		}
	}

	if req.ID == "" {
		rawID := make([]byte, 16)
		_, _ = rand.Read(rawID)
		req.ID = hex.EncodeToString(rawID)
	}
	req.OrganizationID = lookupOrgID
	req.UpdatedAt = time.Now().UTC()
	if len(req.EventsFilter) == 0 {
		req.EventsFilter = []string{"CRITICAL", "DENIED_UNAUTHORIZED", "DENIED_EXPIRED_CERT"}
	}

	if err := h.store.SaveAlertWebhook(r.Context(), &req); err != nil {
		WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to save webhook configuration")
		return
	}

	_ = h.store.RecordAuditEvent(r.Context(), &models.AuditEvent{
		OrganizationID: lookupOrgID,
		ActorID:        claims.UserID,
		ActorRole:      claims.Role,
		Action:         "ALERT_WEBHOOK_UPDATE",
		ResourceType:   "alert_webhook",
		ResourceID:     req.ID,
		Payload: map[string]interface{}{
			"enabled":           req.Enabled,
			"webhook_url":       req.WebhookURL,
			"events_filter":     req.EventsFilter,
			"secret_configured": req.SecretToken != "",
		},
	})

	WriteJSON(w, http.StatusOK, redactWebhookConfig(&req))
}

// TestAlertWebhook tests dispatching a synthetic security alert to the configured webhook with strict SSRF protection.
func (h *TelemetryHandler) TestAlertWebhook(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}

	lookupOrgID := claims.OrganizationID
	if claims.IsPlatformAdmin {
		if orgQuery := r.URL.Query().Get("organization_id"); orgQuery != "" {
			lookupOrgID = orgQuery
		}
	}

	cfg, err := h.store.GetAlertWebhook(r.Context(), lookupOrgID)
	if err != nil || cfg.WebhookURL == "" {
		WriteError(w, r, http.StatusBadRequest, "WEBHOOK_NOT_CONFIGURED", "No alert webhook configured for organization")
		return
	}

	if err := validateSafeWebhookURL(cfg.WebhookURL); err != nil {
		WriteError(w, r, http.StatusBadRequest, "INVALID_WEBHOOK_URL", err.Error())
		return
	}

	testPayload := map[string]interface{}{
		"event_type":      "SECURITY_ALERT_TEST",
		"timestamp":       time.Now().UTC().Format(time.RFC3339),
		"organization_id": lookupOrgID,
		"severity":        "CRITICAL",
		"decision":        "DENIED_UNAUTHORIZED",
		"message":         "SecureMesh SIEM Alert Forwarding Test Successful",
		"sample_threat": map[string]string{
			"source_spiffe_id":      "spiffe://prod.acme.securemesh/ns/external/sa/attacker-service",
			"destination_spiffe_id": "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			"protocol":              "http",
			"path":                  "/v1/charges",
		},
	}

	// SSRF-hardened HTTP client: dialer blocks private/loopback/metadata IPs after DNS resolution & disables redirects.
	ssrfSafeDialer := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return errors.New("blocked invalid target address")
			}
			ip := net.ParseIP(host)
			if ip == nil || isRestrictedIP(ip) {
				return errors.New("blocked connection to restricted or internal network address")
			}
			return nil
		},
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: ssrfSafeDialer.DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	pBytes, _ := json.Marshal(testPayload)
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, cfg.WebhookURL, bytes.NewReader(pBytes))
	delivered := false
	var deliveryError string
	if err == nil {
		httpReq.Header.Set("Content-Type", "application/json")
		if cfg.SecretToken != "" {
			httpReq.Header.Set("X-SecureMesh-Token", cfg.SecretToken)
		}
		resp, postErr := client.Do(httpReq)
		if postErr == nil {
			delivered = (resp.StatusCode >= 200 && resp.StatusCode < 300)
			if !delivered {
				deliveryError = fmt.Sprintf("Webhook endpoint returned HTTP %d", resp.StatusCode)
			}
			_ = resp.Body.Close()
		} else {
			deliveryError = "Webhook endpoint unreachable or rejected by SSRF network policy"
		}
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"status":         "test_completed",
		"webhook_url":    cfg.WebhookURL,
		"delivered":      delivered,
		"delivery_error": deliveryError,
		"payload":        testPayload,
	})
}

func redactWebhookConfig(cfg *models.AlertWebhookConfig) models.AlertWebhookConfig {
	out := *cfg
	out.SecretConfigured = cfg.SecretToken != ""
	out.SecretToken = ""
	return out
}

func sanitizeCSVCell(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

func validateSafeWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("malformed webhook URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return errors.New("webhook_url must use https://")
	}
	if u.User != nil {
		return errors.New("webhook_url must not contain embedded credentials")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return errors.New("webhook_url must specify a valid hostname")
	}
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".arpa") {
		return errors.New("webhook_url cannot target localhost or internal hostnames")
	}
	if ip := net.ParseIP(host); ip != nil && isRestrictedIP(ip) {
		return errors.New("webhook_url cannot target private, loopback, or cloud metadata IP addresses")
	}
	return nil
}

func isRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// Block CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// Block benchmark range 198.18.0.0/15 & metadata 169.254.0.0/16 explicitly
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return true
		}
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
	}
	return false
}
