// cmd/securemesh-agent: SecureMesh workload node agent.
//
// This binary runs alongside a registered workload. It maintains a live connection
// to the SecureMesh Control Plane via periodic heartbeats, performs local SPIFFE
// identity attestation, and synchronises Envoy bootstrap configuration from the
// control plane to a local file path watched by the sidecar proxy.
//
// Configuration is loaded entirely from environment variables. No configuration
// file format is required, making the agent suitable for containerised and VM deployments.
//
// Required environment variables:
//
//	SECUREMESH_CP_URL        — Base URL of the SecureMesh Control Plane (no trailing slash)
//	SECUREMESH_WORKLOAD_ID   — Registered workload ID as returned by POST /v1/workloads
//	SECUREMESH_BEARER_TOKEN  — JWT token with workload:read and audit:read scopes
//
// Optional environment variables:
//
//	SECUREMESH_ORG_ID            — Organization (tenant) ID (required for scoped heartbeats)
//	SECUREMESH_ENV_ID            — Environment ID
//	SECUREMESH_SPIFFE_ID         — Expected SPIFFE ID for local attestation
//	SECUREMESH_ENVOY_CONFIG_PATH — Local file path to write Envoy bootstrap config (default: /etc/envoy/bootstrap.yaml)
//	SECUREMESH_HEARTBEAT_INTERVAL — Heartbeat interval (Go duration, default: 30s)
//	SECUREMESH_SYNC_INTERVAL     — Config sync interval (Go duration, default: 60s)
//	SECUREMESH_HTTP_TIMEOUT      — HTTP call timeout (Go duration, default: 10s)
//	SECUREMESH_LOG_LEVEL         — Log level: debug | info | warn | error (default: info)
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/securemesh/securemesh/internal/agent"
	"github.com/securemesh/securemesh/internal/telemetry"
)

func main() {
	logLevel := getEnv("SECUREMESH_LOG_LEVEL", "info")
	logger := telemetry.NewLogger(logLevel, os.Stdout)

	cfg, err := agentConfigFromEnv()
	if err != nil {
		logger.Error("Agent configuration error", "error", err.Error())
		os.Exit(1)
	}

	logger.Info("SecureMesh Agent initializing",
		"workload_id", cfg.WorkloadID,
		"control_plane", cfg.ControlPlaneURL,
		"spiffe_id", cfg.SPIFFEID,
		"envoy_config_path", cfg.EnvoyConfigPath,
	)

	// Wrap telemetry.Logger so it satisfies the agent.Logger interface
	agentLogger := &telemetryLoggerAdapter{logger}

	a, err := agent.New(cfg, agentLogger, nil, nil)
	if err != nil {
		logger.Error("Failed to initialize agent", "error", err.Error())
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		if err := a.Start(ctx); err != nil && err != context.Canceled {
			errCh <- err
		}
	}()

	select {
	case sig := <-sigCh:
		logger.Info("Received signal, shutting down agent", "signal", sig.String())
		a.Stop()
		cancel()
	case err := <-errCh:
		logger.Error("Agent encountered fatal error", "error", err.Error())
		os.Exit(1)
	}

	logger.Info("SecureMesh Agent exited cleanly")
}

// agentConfigFromEnv builds an agent.Config from environment variables.
func agentConfigFromEnv() (agent.Config, error) {
	cfg := agent.DefaultConfig()

	cfg.ControlPlaneURL = os.Getenv("SECUREMESH_CP_URL")
	if cfg.ControlPlaneURL == "" {
		return cfg, fmt.Errorf("SECUREMESH_CP_URL is required")
	}

	cfg.WorkloadID = os.Getenv("SECUREMESH_WORKLOAD_ID")
	if cfg.WorkloadID == "" {
		return cfg, fmt.Errorf("SECUREMESH_WORKLOAD_ID is required")
	}

	cfg.BearerToken = os.Getenv("SECUREMESH_BEARER_TOKEN")
	if cfg.BearerToken == "" {
		return cfg, fmt.Errorf("SECUREMESH_BEARER_TOKEN is required")
	}

	cfg.OrganizationID = os.Getenv("SECUREMESH_ORG_ID")
	cfg.EnvironmentID = os.Getenv("SECUREMESH_ENV_ID")
	cfg.SPIFFEID = os.Getenv("SECUREMESH_SPIFFE_ID")
	cfg.EnvoyConfigPath = getEnv("SECUREMESH_ENVOY_CONFIG_PATH", "/etc/envoy/bootstrap.yaml")

	if d := parseDuration("SECUREMESH_HEARTBEAT_INTERVAL"); d > 0 {
		cfg.HeartbeatInterval = d
	}
	if d := parseDuration("SECUREMESH_SYNC_INTERVAL"); d > 0 {
		cfg.SyncInterval = d
	}
	if d := parseDuration("SECUREMESH_HTTP_TIMEOUT"); d > 0 {
		cfg.HTTPTimeout = d
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func parseDuration(envKey string) time.Duration {
	v := os.Getenv(envKey)
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0
	}
	return d
}

// telemetryLoggerAdapter wraps *telemetry.Logger to satisfy agent.Logger.
type telemetryLoggerAdapter struct {
	inner *telemetry.Logger
}

func (a *telemetryLoggerAdapter) Info(msg string, kvs ...interface{}) {
	a.inner.Info(msg, kvs...)
}
func (a *telemetryLoggerAdapter) Warn(msg string, kvs ...interface{}) {
	a.inner.Warn(msg, kvs...)
}
func (a *telemetryLoggerAdapter) Error(msg string, kvs ...interface{}) {
	a.inner.Error(msg, kvs...)
}
