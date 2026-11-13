package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/agent"
	"github.com/securemesh/securemesh/internal/api"
	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/config"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/telemetry"
)

type memoryConfigWriter struct {
	mu           sync.Mutex
	lastVersion  string
	lastBytes    []byte
	writtenCount int
}

func (m *memoryConfigWriter) Write(_ context.Context, version string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastVersion = version
	m.lastBytes = append([]byte(nil), data...)
	m.writtenCount++
	return nil
}

type inMemoryTransport struct {
	handler http.Handler
}

func (t *inMemoryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

// TestEndToEnd_AgentToControlPlaneSync executes an end-to-end integration test
// between a live SecureMesh Control Plane and a running Workload Node Agent.
func TestEndToEnd_AgentToControlPlaneSync(t *testing.T) {
	cfg := config.DefaultConfig()
	store := database.NewMemoryStore()
	tm, err := auth.NewTokenManager("test-super-secret-key-at-least-32-bytes-long", "test-issuer")
	if err != nil {
		t.Fatalf("Failed to initialize TokenManager: %v", err)
	}

	logger := telemetry.NewLogger("error", nil)
	srv := api.NewServer(cfg, store, tm, logger)
	inMemClient := &http.Client{
		Transport: &inMemoryTransport{handler: srv.Handler()},
	}
	baseURL := "http://securemesh.local"

	// 1. Generate agent JWT credentials
	agentToken, err := tm.GenerateToken("agent-orders-service", "org-acme-1", models.RoleOrgAdmin, false, 2*time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 2. Verify baseline workload exists in store before agent launch
	wldBefore, err := store.GetWorkload(context.Background(), "org-acme-1", "wld-orders-1")
	if err != nil {
		t.Fatalf("Failed to get baseline workload: %v", err)
	}
	if wldBefore.LastHeartbeat != nil {
		t.Errorf("Expected LastHeartbeat to be nil initially, got: %v", wldBefore.LastHeartbeat)
	}

	// 3. Initialize and launch Workload Node Agent
	writer := &memoryConfigWriter{}
	agentCfg := agent.Config{
		ControlPlaneURL:   baseURL,
		WorkloadID:        "wld-orders-1",
		OrganizationID:    "org-acme-1",
		EnvironmentID:     "env-prod-1",
		SPIFFEID:          "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
		BearerToken:       agentToken,
		HeartbeatInterval: 30 * time.Millisecond,
		SyncInterval:      30 * time.Millisecond,
		HTTPTimeout:       2 * time.Second,
		HTTPClient:        inMemClient,
	}

	workloadAgent, err := agent.New(agentCfg, nil, nil, writer)
	if err != nil {
		t.Fatalf("Failed to create agent: %v", err)
	}

	agentCtx, cancelAgent := context.WithCancel(context.Background())
	defer cancelAgent()

	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		_ = workloadAgent.Start(agentCtx)
	}()

	// 4. Poll Control Plane REST API and Agent writer until both heartbeat and config sync complete
	deadline := time.Now().Add(3 * time.Second)
	var lastHbRecorded bool
	var configSyncRecorded bool
	client := inMemClient

	for time.Now().Before(deadline) {
		if !lastHbRecorded {
			req, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/workloads/wld-orders-1", nil)
			req.Header.Set("Authorization", "Bearer "+agentToken)
			resp, err := client.Do(req)
			if err == nil && resp.StatusCode == http.StatusOK {
				var fetched models.Workload
				if err := json.NewDecoder(resp.Body).Decode(&fetched); err == nil {
					if fetched.LastHeartbeat != nil {
						lastHbRecorded = true
					}
				}
				_ = resp.Body.Close()
			}
		}

		writer.mu.Lock()
		wc := writer.writtenCount
		writer.mu.Unlock()
		if wc > 0 {
			configSyncRecorded = true
		}

		if lastHbRecorded && configSyncRecorded {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if !lastHbRecorded {
		t.Fatal("Control Plane did not record agent heartbeat within timeout")
	}
	if !configSyncRecorded {
		t.Fatal("Agent did not write Envoy configuration within timeout")
	}

	// 5. Verify agent wrote Envoy configuration
	writer.mu.Lock()
	wc := writer.writtenCount
	wv := writer.lastVersion
	writer.mu.Unlock()

	if wc == 0 {
		t.Error("Expected agent to have written Envoy configuration")
	}
	if wv == "" {
		t.Error("Expected non-empty config version written by agent")
	}

	// 6. Verify agent live status reporting
	st := workloadAgent.CurrentStatus()
	if !st.Running {
		t.Error("Expected agent CurrentStatus.Running to be true")
	}
	if !st.LastHeartbeatSuccess {
		t.Error("Expected agent CurrentStatus.LastHeartbeatSuccess to be true")
	}
	if !st.LastSyncSuccess {
		t.Error("Expected agent CurrentStatus.LastSyncSuccess to be true")
	}

	// 7. Graceful shutdown
	workloadAgent.Stop()
	cancelAgent()

	select {
	case <-agentDone:
		// Clean exit
	case <-time.After(2 * time.Second):
		t.Fatal("Agent did not shut down gracefully within timeout")
	}

	stAfter := workloadAgent.CurrentStatus()
	if stAfter.Running {
		t.Error("Expected agent CurrentStatus.Running to be false after shutdown")
	}
}
