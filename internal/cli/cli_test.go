package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/securemesh/securemesh/internal/cli"
	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/policy"
)

type inMemoryTransport struct {
	handler http.Handler
}

func (t *inMemoryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func setupMockControlPlane(t *testing.T) (string, *http.Client) {
	t.Helper()

	now := time.Now().UTC()
	workloads := []*models.Workload{
		{
			ID:                  "wld-orders-1",
			OrganizationID:      "org-acme-1",
			EnvironmentID:       "env-prod-1",
			Name:                "order-service",
			SPIFFEID:            "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
			Status:              "active",
			ActiveConfigVersion: "v1.0",
			LastHeartbeat:       &now,
		},
		{
			ID:                  "wld-payments-1",
			OrganizationID:      "org-acme-1",
			EnvironmentID:       "env-prod-1",
			Name:                "payment-service",
			SPIFFEID:            "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			Status:              "active",
			ActiveConfigVersion: "v1.0",
			LastHeartbeat:       &now,
		},
	}

	policies := []*models.Policy{
		{
			ID:             "pol-orders-1",
			OrganizationID: "org-acme-1",
			EnvironmentID:  "env-prod-1",
			Name:           "orders-to-payments",
			Status:         "deployed",
			CurrentVersion: 1,
			Rules: []models.PolicyRule{
				{
					SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
					DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
					Protocol:            "http",
					Methods:             []string{"POST"},
					Paths:               []string{"/v1/charges"},
					Action:              "ALLOW",
				},
			},
		},
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":    "healthy",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":    "ready",
			"database":  "connected",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("/v1/workloads", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(workloads)
	})

	mux.HandleFunc("/v1/workloads/wld-orders-1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(workloads[0])
	})

	mux.HandleFunc("/v1/policies", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(policies)
	})

	mux.HandleFunc("/v1/policies/pol-orders-1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(policies[0])
	})

	mux.HandleFunc("/v1/policies/pol-orders-1/simulate", func(w http.ResponseWriter, r *http.Request) {
		var simReq policy.SimulationRequest
		_ = json.NewDecoder(r.Body).Decode(&simReq)

		var outcome policy.SimulationResponse
		if simReq.Path == "/v1/charges" && simReq.Method == "POST" {
			outcome = policy.SimulationResponse{
				Decision:    "PERMITTED",
				Allowed:     true,
				MatchedRule: 1,
				Explanation: "Traffic matches explicit ALLOW rule #1",
			}
		} else {
			outcome = policy.SimulationResponse{
				Decision:    "DENIED_DEFAULT",
				Allowed:     false,
				Explanation: "No matching allow policy: zero-trust default deny",
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(outcome)
	})

	return "http://cli-test.local", &http.Client{
		Transport: &inMemoryTransport{handler: mux},
	}
}

func TestCLI_Health(t *testing.T) {
	baseURL, httpClient := setupMockControlPlane(t)

	cfg := cli.Config{
		BaseURL:      baseURL,
		Token:        "test-token",
		OutputFormat: "table",
		HTTPClient:   httpClient,
	}
	client := cli.NewClient(cfg)

	// 1. Table output
	var stdout, stderr bytes.Buffer
	runner := cli.NewRunner(&stdout, &stderr, client)

	code := runner.Run(context.Background(), []string{"health"})
	if code != 0 {
		t.Fatalf("Expected exit code 0, got %d. Stderr: %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "Control Plane Liveness") || !strings.Contains(out, "Database Readiness") {
		t.Errorf("Unexpected health table output:\n%s", out)
	}

	// 2. JSON output
	stdout.Reset()
	stderr.Reset()
	code = runner.Run(context.Background(), []string{"health", "--format", "json"})
	if code != 0 {
		t.Fatalf("Expected exit code 0 for json health, got %d", code)
	}
	var healthStatus cli.HealthStatus
	if err := json.Unmarshal(stdout.Bytes(), &healthStatus); err != nil {
		t.Fatalf("Failed to parse json health output: %v\nOutput: %s", err, stdout.String())
	}
	if healthStatus.LivenessStatus != "healthy" || healthStatus.ReadinessStatus != "ready" {
		t.Errorf("Unexpected health status values: %+v", healthStatus)
	}
}

func TestCLI_Workloads(t *testing.T) {
	baseURL, httpClient := setupMockControlPlane(t)

	cfg := cli.Config{
		BaseURL:      baseURL,
		Token:        "test-token",
		OutputFormat: "table",
		HTTPClient:   httpClient,
	}
	client := cli.NewClient(cfg)

	// 1. List workloads table
	var stdout, stderr bytes.Buffer
	runner := cli.NewRunner(&stdout, &stderr, client)

	code := runner.Run(context.Background(), []string{"workloads", "list"})
	if code != 0 {
		t.Fatalf("Expected exit code 0, got %d. Stderr: %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "order-service") || !strings.Contains(out, "payment-service") {
		t.Errorf("Expected workloads in table output, got:\n%s", out)
	}

	// 2. List workloads JSON
	stdout.Reset()
	stderr.Reset()
	code = runner.Run(context.Background(), []string{"workloads", "list", "--format", "json"})
	if code != 0 {
		t.Fatalf("Expected exit code 0, got %d", code)
	}
	var workloads []*models.Workload
	if err := json.Unmarshal(stdout.Bytes(), &workloads); err != nil {
		t.Fatalf("Failed to parse json workloads: %v", err)
	}
	if len(workloads) != 2 {
		t.Errorf("Expected 2 workloads, got %d", len(workloads))
	}

	// 3. Get single workload
	stdout.Reset()
	stderr.Reset()
	code = runner.Run(context.Background(), []string{"workloads", "get", "wld-orders-1"})
	if code != 0 {
		t.Fatalf("Expected exit code 0, got %d", code)
	}
	if !strings.Contains(stdout.String(), "order-service") {
		t.Errorf("Expected order-service in get output:\n%s", stdout.String())
	}
}

func TestCLI_PoliciesAndSimulation(t *testing.T) {
	baseURL, httpClient := setupMockControlPlane(t)

	cfg := cli.Config{
		BaseURL:      baseURL,
		Token:        "test-token",
		OutputFormat: "table",
		HTTPClient:   httpClient,
	}
	client := cli.NewClient(cfg)

	var stdout, stderr bytes.Buffer
	runner := cli.NewRunner(&stdout, &stderr, client)

	// 1. List policies
	code := runner.Run(context.Background(), []string{"policies", "list"})
	if code != 0 {
		t.Fatalf("Expected exit code 0, got %d. Stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "orders-to-payments") {
		t.Errorf("Expected policy in list output:\n%s", stdout.String())
	}

	// 2. Simulate traffic (allowed)
	stdout.Reset()
	stderr.Reset()
	code = runner.Run(context.Background(), []string{
		"policies", "simulate", "pol-orders-1",
		"--source", "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
		"--dest", "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		"--method", "POST",
		"--path", "/v1/charges",
	})
	if code != 0 {
		t.Fatalf("Expected exit code 0, got %d. Stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Decision:    PERMITTED") {
		t.Errorf("Expected PERMITTED decision, got:\n%s", stdout.String())
	}

	// 3. Simulate traffic (denied)
	stdout.Reset()
	stderr.Reset()
	code = runner.Run(context.Background(), []string{
		"policies", "simulate", "pol-orders-1",
		"--source", "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
		"--dest", "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		"--method", "DELETE",
		"--path", "/v1/charges",
	})
	if code != 0 {
		t.Fatalf("Expected exit code 0, got %d", code)
	}
	if !strings.Contains(stdout.String(), "Decision:    DENIED_DEFAULT") {
		t.Errorf("Expected DENIED_DEFAULT decision, got:\n%s", stdout.String())
	}
}

func TestCLI_HelpAndVersion(t *testing.T) {
	cfg := cli.Config{BaseURL: "http://localhost:8080"}
	client := cli.NewClient(cfg)

	var stdout, stderr bytes.Buffer
	runner := cli.NewRunner(&stdout, &stderr, client)

	// 1. Version
	code := runner.Run(context.Background(), []string{"version"})
	if code != 0 {
		t.Fatalf("Expected exit code 0 for version, got %d", code)
	}
	if !strings.Contains(stdout.String(), "SecureMesh CLI version") {
		t.Errorf("Expected version string, got: %s", stdout.String())
	}

	// 2. Help
	stdout.Reset()
	code = runner.Run(context.Background(), []string{"help"})
	if code != 0 {
		t.Fatalf("Expected exit code 0 for help, got %d", code)
	}
	if !strings.Contains(stdout.String(), "Available Commands:") {
		t.Errorf("Expected help text, got: %s", stdout.String())
	}

	// 3. Unknown command
	stderr.Reset()
	code = runner.Run(context.Background(), []string{"nonexistent-cmd"})
	if code != 1 {
		t.Fatalf("Expected exit code 1 for unknown command, got %d", code)
	}
	if !strings.Contains(stderr.String(), "Unknown command") {
		t.Errorf("Expected unknown command error, got: %s", stderr.String())
	}
}
