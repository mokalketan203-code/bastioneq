// Package agent implements the SecureMesh workload node agent.
//
// The agent runs as a sidecar or host process alongside a registered workload.
// It is responsible for:
//   - Establishing and maintaining registration with the SecureMesh Control Plane via heartbeat.
//   - Performing local SPIFFE identity attestation and validating the registered SPIFFE ID.
//   - Pulling Envoy xDS configuration snapshots from the Control Plane API.
//   - Writing rendered Envoy bootstrap configuration to a watched file path.
//   - Detecting and reporting configuration drift.
//   - Reporting detailed workload status including config version and last heartbeat.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Config holds all settings for the SecureMesh workload agent.
type Config struct {
	// ControlPlaneURL is the base URL of the SecureMesh Control Plane (e.g. https://cp.securemesh.example.com).
	ControlPlaneURL string

	// WorkloadID is the registered workload ID as issued by the control plane.
	WorkloadID string

	// OrganizationID is the tenant this workload belongs to.
	OrganizationID string

	// EnvironmentID is the environment this workload runs in.
	EnvironmentID string

	// SPIFFEID is the expected SPIFFE workload identity for local attestation.
	SPIFFEID string

	// BearerToken is the JWT used to authenticate to the control plane.
	// In production this should be rotated via short-lived SVID credentials.
	BearerToken string

	// HeartbeatInterval controls how often the agent sends a heartbeat to the control plane.
	// Defaults to 30 seconds.
	HeartbeatInterval time.Duration

	// SyncInterval controls how often the agent polls for updated Envoy configuration.
	// Defaults to 60 seconds.
	SyncInterval time.Duration

	// EnvoyConfigPath is the file path where the Envoy bootstrap YAML/JSON is written.
	EnvoyConfigPath string

	// HTTPTimeout is the timeout for individual HTTP calls to the control plane.
	HTTPTimeout time.Duration

	// HTTPClient allows injecting a custom *http.Client (useful for testing with httptest.Server or custom transports).
	HTTPClient *http.Client
}

// DefaultConfig returns a Config with sensible production-safe defaults.
func DefaultConfig() Config {
	return Config{
		HeartbeatInterval: 30 * time.Second,
		SyncInterval:      60 * time.Second,
		HTTPTimeout:       10 * time.Second,
	}
}

// Status represents the live operational state of a running agent.
type Status struct {
	WorkloadID           string     `json:"workload_id"`
	SPIFFEID             string     `json:"spiffe_id"`
	ControlPlaneURL      string     `json:"control_plane_url"`
	Running              bool       `json:"running"`
	LastHeartbeatAt      *time.Time `json:"last_heartbeat_at,omitempty"`
	LastHeartbeatSuccess bool       `json:"last_heartbeat_success"`
	LastSyncAt           *time.Time `json:"last_sync_at,omitempty"`
	LastSyncSuccess      bool       `json:"last_sync_success"`
	ActiveConfigVersion  string     `json:"active_config_version,omitempty"`
	DriftDetected        bool       `json:"drift_detected"`
	ConsecutiveFailures  int        `json:"consecutive_failures"`
}

// HeartbeatPayload is sent to the control plane on every heartbeat.
type HeartbeatPayload struct {
	WorkloadID          string    `json:"workload_id"`
	OrganizationID      string    `json:"organization_id"`
	EnvironmentID       string    `json:"environment_id"`
	SPIFFEID            string    `json:"spiffe_id"`
	ActiveConfigVersion string    `json:"active_config_version"`
	Timestamp           time.Time `json:"timestamp"`
}

// HeartbeatResponse is the parsed response from the control plane heartbeat endpoint.
type HeartbeatResponse struct {
	Status              string `json:"status"`
	ActiveConfigVersion string `json:"active_config_version"`
	PolicyVersion       int    `json:"policy_version"`
}

// EnvoyConfigResponse wraps an Envoy dynamic configuration snapshot.
type EnvoyConfigResponse struct {
	WorkloadID    string          `json:"workload_id"`
	ConfigVersion string          `json:"config_version"`
	BootstrapYAML string          `json:"bootstrap_yaml,omitempty"`
	XDS           json.RawMessage `json:"xds,omitempty"`
}

// Logger is a minimal structured logging interface used by the agent
// so that callers can inject any structured logging implementation.
type Logger interface {
	Info(msg string, keysAndValues ...interface{})
	Warn(msg string, keysAndValues ...interface{})
	Error(msg string, keysAndValues ...interface{})
}

// noopLogger discards all log messages. Used as fallback when no logger is provided.
type noopLogger struct{}

func (noopLogger) Info(string, ...interface{})  {}
func (noopLogger) Warn(string, ...interface{})  {}
func (noopLogger) Error(string, ...interface{}) {}

// Attester performs local SPIFFE identity attestation.
// In production this would verify an X.509 SVID from a local SPIRE agent socket.
// The interface is kept minimal so callers can inject a real or test implementation.
type Attester interface {
	// Attest returns the SPIFFE ID of the local workload or an error if attestation fails.
	Attest(ctx context.Context) (string, error)
}

// ConfigWriter writes Envoy bootstrap configuration to a local path.
type ConfigWriter interface {
	// Write persists rendered configuration for Envoy to consume.
	Write(ctx context.Context, configVersion string, data []byte) error
}

// Agent coordinates the SecureMesh workload node agent lifecycle.
type Agent struct {
	cfg    Config
	client *http.Client
	logger Logger

	attester     Attester
	configWriter ConfigWriter

	mu     sync.RWMutex
	status Status

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// New constructs a new Agent. logger, attester, and configWriter may be nil;
// in that case safe no-op implementations are substituted.
func New(cfg Config, logger Logger, attester Attester, configWriter ConfigWriter) (*Agent, error) {
	if cfg.ControlPlaneURL == "" {
		return nil, errors.New("agent: ControlPlaneURL is required")
	}
	if cfg.WorkloadID == "" {
		return nil, errors.New("agent: WorkloadID is required")
	}
	if cfg.BearerToken == "" {
		return nil, errors.New("agent: BearerToken is required")
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 30 * time.Second
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = 60 * time.Second
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = 10 * time.Second
	}

	if logger == nil {
		logger = noopLogger{}
	}
	if attester == nil {
		attester = &staticAttester{spiffeID: cfg.SPIFFEID}
	}
	if configWriter == nil {
		configWriter = &fileConfigWriter{path: cfg.EnvoyConfigPath}
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: cfg.HTTPTimeout,
		}
	}

	return &Agent{
		cfg:          cfg,
		client:       httpClient,
		logger:       logger,
		attester:     attester,
		configWriter: configWriter,
		status: Status{
			WorkloadID:      cfg.WorkloadID,
			SPIFFEID:        cfg.SPIFFEID,
			ControlPlaneURL: cfg.ControlPlaneURL,
			Running:         false,
		},
		stopCh: make(chan struct{}),
	}, nil
}

// Start launches the heartbeat and sync loops. It blocks until the context is
// cancelled or Stop() is called. It returns any fatal startup error.
func (a *Agent) Start(ctx context.Context) error {
	a.logger.Info("SecureMesh agent starting",
		"workload_id", a.cfg.WorkloadID,
		"control_plane", a.cfg.ControlPlaneURL,
		"heartbeat_interval", a.cfg.HeartbeatInterval,
		"sync_interval", a.cfg.SyncInterval,
	)

	// Validate local SPIFFE identity before entering main loop
	if err := a.performAttestation(ctx); err != nil {
		a.logger.Warn("Initial SPIFFE attestation failed — continuing with configured ID",
			"error", err.Error(),
			"configured_spiffe_id", a.cfg.SPIFFEID,
		)
	}

	a.mu.Lock()
	a.status.Running = true
	a.mu.Unlock()

	// Perform an immediate heartbeat and sync before entering timed loops
	a.runHeartbeat(ctx)
	a.runConfigSync(ctx)

	heartbeatTicker := time.NewTicker(a.cfg.HeartbeatInterval)
	syncTicker := time.NewTicker(a.cfg.SyncInterval)
	defer heartbeatTicker.Stop()
	defer syncTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			a.logger.Info("Agent context cancelled — shutting down")
			a.setRunning(false)
			return ctx.Err()

		case <-a.stopCh:
			a.logger.Info("Agent Stop() called — shutting down")
			a.setRunning(false)
			return nil

		case <-heartbeatTicker.C:
			a.runHeartbeat(ctx)

		case <-syncTicker.C:
			a.runConfigSync(ctx)
		}
	}
}

// Stop signals the agent to shut down. It is safe to call concurrently.
func (a *Agent) Stop() {
	select {
	case <-a.stopCh:
		// already stopped
	default:
		close(a.stopCh)
	}
}

// CurrentStatus returns a snapshot of the agent's live operational status.
func (a *Agent) CurrentStatus() Status {
	a.mu.RLock()
	defer a.mu.RUnlock()
	s := a.status
	return s
}

// performAttestation calls the injected Attester to verify local workload identity.
func (a *Agent) performAttestation(ctx context.Context) error {
	attestedID, err := a.attester.Attest(ctx)
	if err != nil {
		return fmt.Errorf("SPIFFE attestation error: %w", err)
	}

	if a.cfg.SPIFFEID != "" && attestedID != a.cfg.SPIFFEID {
		return fmt.Errorf("SPIFFE ID mismatch: configured=%q attested=%q", a.cfg.SPIFFEID, attestedID)
	}

	a.logger.Info("SPIFFE attestation successful", "spiffe_id", attestedID)
	a.mu.Lock()
	a.status.SPIFFEID = attestedID
	a.mu.Unlock()
	return nil
}

// runHeartbeat sends a single heartbeat to the control plane and updates status.
func (a *Agent) runHeartbeat(ctx context.Context) {
	a.mu.RLock()
	configVer := a.status.ActiveConfigVersion
	a.mu.RUnlock()

	payload := HeartbeatPayload{
		WorkloadID:          a.cfg.WorkloadID,
		OrganizationID:      a.cfg.OrganizationID,
		EnvironmentID:       a.cfg.EnvironmentID,
		SPIFFEID:            a.cfg.SPIFFEID,
		ActiveConfigVersion: configVer,
		Timestamp:           time.Now().UTC(),
	}

	now := time.Now().UTC()
	resp, err := a.postJSON(ctx, "/v1/agent/heartbeat", payload)
	if err != nil {
		a.logger.Warn("Heartbeat failed", "error", err.Error(), "workload_id", a.cfg.WorkloadID)
		a.mu.Lock()
		a.status.LastHeartbeatAt = &now
		a.status.LastHeartbeatSuccess = false
		a.status.ConsecutiveFailures++
		a.mu.Unlock()
		return
	}
	defer resp.Body.Close()

	var hbResp HeartbeatResponse
	if err := json.NewDecoder(resp.Body).Decode(&hbResp); err != nil {
		a.logger.Warn("Heartbeat response parse error", "error", err.Error())
	}

	a.logger.Info("Heartbeat acknowledged",
		"workload_id", a.cfg.WorkloadID,
		"status", hbResp.Status,
		"config_version", hbResp.ActiveConfigVersion,
	)

	a.mu.Lock()
	a.status.LastHeartbeatAt = &now
	a.status.LastHeartbeatSuccess = true
	a.status.ConsecutiveFailures = 0
	if hbResp.ActiveConfigVersion != "" {
		// Detect drift: control plane has a newer version than local
		a.status.DriftDetected = configVer != "" && configVer != hbResp.ActiveConfigVersion
	}
	a.mu.Unlock()
}

// runConfigSync pulls the latest Envoy configuration from the control plane and writes it locally.
func (a *Agent) runConfigSync(ctx context.Context) {
	url := fmt.Sprintf("/v1/agent/config/%s", a.cfg.WorkloadID)
	resp, err := a.getJSON(ctx, url)
	if err != nil {
		a.logger.Warn("Config sync request failed", "error", err.Error(), "workload_id", a.cfg.WorkloadID)
		now := time.Now().UTC()
		a.mu.Lock()
		a.status.LastSyncAt = &now
		a.status.LastSyncSuccess = false
		a.mu.Unlock()
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		a.logger.Warn("Config sync response read error", "error", err.Error())
		return
	}

	var cfgResp EnvoyConfigResponse
	if err := json.Unmarshal(body, &cfgResp); err != nil {
		a.logger.Warn("Config sync parse error", "error", err.Error())
		return
	}

	now := time.Now().UTC()

	// Write to Envoy config path if content is present
	if len(cfgResp.BootstrapYAML) > 0 || len(cfgResp.XDS) > 0 {
		content := []byte(cfgResp.BootstrapYAML)
		if len(content) == 0 {
			content = cfgResp.XDS
		}
		if writeErr := a.configWriter.Write(ctx, cfgResp.ConfigVersion, content); writeErr != nil {
			a.logger.Error("Failed to write Envoy config", "error", writeErr.Error(), "version", cfgResp.ConfigVersion)
		} else {
			a.logger.Info("Envoy config written", "version", cfgResp.ConfigVersion, "bytes", len(content))
		}
	}

	a.mu.Lock()
	a.status.LastSyncAt = &now
	a.status.LastSyncSuccess = true
	if cfgResp.ConfigVersion != "" {
		prevVer := a.status.ActiveConfigVersion
		a.status.ActiveConfigVersion = cfgResp.ConfigVersion
		a.status.DriftDetected = prevVer != "" && prevVer != cfgResp.ConfigVersion
	}
	a.mu.Unlock()

	a.logger.Info("Config sync complete",
		"workload_id", a.cfg.WorkloadID,
		"config_version", cfgResp.ConfigVersion,
	)
}

// postJSON sends a POST request with the given payload JSON-encoded to the given path.
func (a *Agent) postJSON(ctx context.Context, path string, payload interface{}) (*http.Response, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.ControlPlaneURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.cfg.BearerToken)

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}
	if resp.StatusCode >= 400 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("control plane returned %d for POST %s", resp.StatusCode, path)
	}
	return resp, nil
}

// getJSON sends a GET request to the given path and returns the response.
func (a *Agent) getJSON(ctx context.Context, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.ControlPlaneURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.BearerToken)

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}
	if resp.StatusCode >= 400 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("control plane returned %d for GET %s", resp.StatusCode, path)
	}
	return resp, nil
}

func (a *Agent) setRunning(running bool) {
	a.mu.Lock()
	a.status.Running = running
	a.mu.Unlock()
}

// ---- Default implementations of injectable interfaces ----

// staticAttester returns the configured SPIFFE ID without querying SPIRE.
// Used when no real SPIRE socket is available (dev/test mode).
type staticAttester struct {
	spiffeID string
}

func (s *staticAttester) Attest(_ context.Context) (string, error) {
	if s.spiffeID == "" {
		return "", errors.New("no SPIFFE ID configured for static attestation")
	}
	return s.spiffeID, nil
}

// fileConfigWriter writes Envoy configuration content to a local file.
type fileConfigWriter struct {
	path string
}

func (f *fileConfigWriter) Write(_ context.Context, configVersion string, data []byte) error {
	if f.path == "" {
		// No path configured — log only (useful in CI/dev environments without Envoy)
		return nil
	}
	// Import os lazily via a closure to keep the import at compile time while
	// the decision is made at runtime.
	return writeFile(f.path, data)
}
