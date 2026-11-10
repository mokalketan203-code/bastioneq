// Package cli implements the operator command-line interface for SecureMesh.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/securemesh/securemesh/internal/models"
	"github.com/securemesh/securemesh/internal/policy"
)

// Version information for the CLI.
const (
	Version   = "1.0.0"
	BuildDate = "2026-11-11"
)

// Config represents runtime parameters for the SecureMesh CLI.
type Config struct {
	BaseURL      string
	Token        string
	OrgID        string
	OutputFormat string // "table" or "json"
	HTTPTimeout  time.Duration
	HTTPClient   *http.Client
}

// DefaultConfig provides standard configuration with fallback to environment variables.
func DefaultConfig() Config {
	baseURL := os.Getenv("SECUREMESH_CP_URL")
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}
	token := os.Getenv("SECUREMESH_TOKEN")
	if token == "" {
		token = os.Getenv("SECUREMESH_BEARER_TOKEN")
	}
	orgID := os.Getenv("SECUREMESH_ORG_ID")
	format := os.Getenv("SECUREMESH_OUTPUT_FORMAT")
	if format == "" {
		format = "table"
	}

	return Config{
		BaseURL:      strings.TrimRight(baseURL, "/"),
		Token:        token,
		OrgID:        orgID,
		OutputFormat: format,
		HTTPTimeout:  10 * time.Second,
	}
}

// Client interacts with the SecureMesh Control Plane REST API.
type Client struct {
	cfg        Config
	httpClient *http.Client
}

// NewClient creates a new SecureMesh API client.
func NewClient(cfg Config) *Client {
	if cfg.HTTPClient != nil {
		return &Client{cfg: cfg, httpClient: cfg.HTTPClient}
	}
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

// HealthStatus represents health probe results.
type HealthStatus struct {
	LivenessStatus  string `json:"liveness_status"`
	ReadinessStatus string `json:"readiness_status"`
	Database        string `json:"database"`
	Timestamp       string `json:"timestamp"`
	ResponseTimeMs  int64  `json:"response_time_ms"`
}

// GetHealth queries the /healthz and /readyz endpoints.
func (c *Client) GetHealth(ctx context.Context) (*HealthStatus, error) {
	start := time.Now()

	// 1. Check Liveness
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+"/healthz", nil)
	if err != nil {
		return nil, fmt.Errorf("create healthz request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to control plane at %s: %w", c.cfg.BaseURL, err)
	}
	defer resp.Body.Close()

	var liveData struct {
		Status    string `json:"status"`
		Timestamp string `json:"timestamp"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&liveData)

	// 2. Check Readiness
	reqReady, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+"/readyz", nil)
	if err != nil {
		return nil, fmt.Errorf("create readyz request: %w", err)
	}
	respReady, err := c.httpClient.Do(reqReady)
	if err != nil {
		return nil, fmt.Errorf("connect to readyz: %w", err)
	}
	defer respReady.Body.Close()

	var readyData struct {
		Status    string `json:"status"`
		Database  string `json:"database"`
		Timestamp string `json:"timestamp"`
	}
	_ = json.NewDecoder(respReady.Body).Decode(&readyData)

	duration := time.Since(start).Milliseconds()

	status := &HealthStatus{
		LivenessStatus:  liveData.Status,
		ReadinessStatus: readyData.Status,
		Database:        readyData.Database,
		Timestamp:       liveData.Timestamp,
		ResponseTimeMs:  duration,
	}

	if liveData.Status == "" {
		status.LivenessStatus = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	if readyData.Status == "" {
		status.ReadinessStatus = fmt.Sprintf("HTTP %d", respReady.StatusCode)
	}

	return status, nil
}

// ListWorkloads queries workloads matching the environment filter.
func (c *Client) ListWorkloads(ctx context.Context, envID string) ([]*models.Workload, error) {
	url := c.cfg.BaseURL + "/v1/workloads"
	if envID != "" {
		url += "?environment_id=" + envID
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request workloads: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var workloads []*models.Workload
	if err := json.NewDecoder(resp.Body).Decode(&workloads); err != nil {
		return nil, fmt.Errorf("decode workloads: %w", err)
	}
	return workloads, nil
}

// GetWorkload fetches a single workload by ID.
func (c *Client) GetWorkload(ctx context.Context, workloadID string) (*models.Workload, error) {
	url := fmt.Sprintf("%s/v1/workloads/%s", c.cfg.BaseURL, workloadID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request workload: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var workload models.Workload
	if err := json.NewDecoder(resp.Body).Decode(&workload); err != nil {
		return nil, fmt.Errorf("decode workload: %w", err)
	}
	return &workload, nil
}

// ListPolicies queries policies matching the environment filter.
func (c *Client) ListPolicies(ctx context.Context, envID string) ([]*models.Policy, error) {
	url := c.cfg.BaseURL + "/v1/policies"
	if envID != "" {
		url += "?environment_id=" + envID
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request policies: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var policies []*models.Policy
	if err := json.NewDecoder(resp.Body).Decode(&policies); err != nil {
		return nil, fmt.Errorf("decode policies: %w", err)
	}
	return policies, nil
}

// GetPolicy fetches a single policy by ID.
func (c *Client) GetPolicy(ctx context.Context, policyID string) (*models.Policy, error) {
	url := fmt.Sprintf("%s/v1/policies/%s", c.cfg.BaseURL, policyID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request policy: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var p models.Policy
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		return nil, fmt.Errorf("decode policy: %w", err)
	}
	return &p, nil
}

// SimulatePolicy executes a dry-run evaluation on the control plane.
func (c *Client) SimulatePolicy(ctx context.Context, policyID string, simReq policy.SimulationRequest) (*policy.SimulationResponse, error) {
	url := fmt.Sprintf("%s/v1/policies/%s/simulate", c.cfg.BaseURL, policyID)
	bodyBytes, err := json.Marshal(simReq)
	if err != nil {
		return nil, fmt.Errorf("marshal simulation request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request simulation: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var outcome policy.SimulationResponse
	if err := json.NewDecoder(resp.Body).Decode(&outcome); err != nil {
		return nil, fmt.Errorf("decode simulation response: %w", err)
	}
	return &outcome, nil
}

func (c *Client) setAuth(req *http.Request) {
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
}

func (c *Client) parseError(resp *http.Response) error {
	var errData struct {
		ErrorCode string `json:"error_code"`
		Message   string `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&errData); err == nil && errData.Message != "" {
		return fmt.Errorf("API error (%s): %s", errData.ErrorCode, errData.Message)
	}
	return fmt.Errorf("API returned HTTP %d", resp.StatusCode)
}

// ---- CLI Command Runner ----

// Runner coordinates CLI subcommands and standard output streams.
type Runner struct {
	Stdout io.Writer
	Stderr io.Writer
	Client *Client
}

// NewRunner creates a new Runner with output streams.
func NewRunner(stdout, stderr io.Writer, client *Client) *Runner {
	return &Runner{
		Stdout: stdout,
		Stderr: stderr,
		Client: client,
	}
}

// Run executes the CLI command with the given argument list.
func (r *Runner) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		r.printUsage()
		return 0
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "help", "-h", "--help":
		r.printUsage()
		return 0

	case "version", "-v", "--version":
		fmt.Fprintf(r.Stdout, "SecureMesh CLI version %s (built %s)\n", Version, BuildDate)
		return 0

	case "health":
		return r.runHealth(ctx, subArgs)

	case "workloads":
		return r.runWorkloads(ctx, subArgs)

	case "policies":
		return r.runPolicies(ctx, subArgs)

	default:
		fmt.Fprintf(r.Stderr, "Unknown command: %q\nRun 'securemesh-cli help' for available commands.\n", subcmd)
		return 1
	}
}

func (r *Runner) runHealth(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(r.Stderr)
	format := fs.String("format", r.Client.cfg.OutputFormat, "Output format (table|json)")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	status, err := r.Client.GetHealth(ctx)
	if err != nil {
		fmt.Fprintf(r.Stderr, "Health check failed: %v\n", err)
		return 1
	}

	if *format == "json" {
		_ = json.NewEncoder(r.Stdout).Encode(status)
		return 0
	}

	tw := tabwriter.NewWriter(r.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(tw, "COMPONENT\tSTATUS\tDETAILS")
	fmt.Fprintf(tw, "Control Plane Liveness\t%s\tHTTP /healthz\n", status.LivenessStatus)
	fmt.Fprintf(tw, "Database Readiness\t%s\tDatabase: %s\n", status.ReadinessStatus, status.Database)
	fmt.Fprintf(tw, "Response Latency\t%d ms\tTarget: %s\n", status.ResponseTimeMs, r.Client.cfg.BaseURL)
	_ = tw.Flush()
	return 0
}

func (r *Runner) runWorkloads(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(r.Stderr, "Usage: securemesh-cli workloads <list|get> [options]\n")
		return 1
	}

	action := args[0]
	actionArgs := args[1:]

	switch action {
	case "list":
		fs := flag.NewFlagSet("workloads list", flag.ContinueOnError)
		fs.SetOutput(r.Stderr)
		envID := fs.String("env", "", "Filter by environment ID")
		format := fs.String("format", r.Client.cfg.OutputFormat, "Output format (table|json)")
		if err := fs.Parse(actionArgs); err != nil {
			return 1
		}

		workloads, err := r.Client.ListWorkloads(ctx, *envID)
		if err != nil {
			fmt.Fprintf(r.Stderr, "Error listing workloads: %v\n", err)
			return 1
		}

		if *format == "json" {
			_ = json.NewEncoder(r.Stdout).Encode(workloads)
			return 0
		}

		if len(workloads) == 0 {
			fmt.Fprintln(r.Stdout, "No registered workloads found.")
			return 0
		}

		tw := tabwriter.NewWriter(r.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tCONFIG VER\tLAST HEARTBEAT\tSPIFFE ID")
		for _, w := range workloads {
			hb := "never"
			if w.LastHeartbeat != nil {
				hb = w.LastHeartbeat.Format("15:04:05 UTC")
			}
			cfgVer := w.ActiveConfigVersion
			if cfgVer == "" {
				cfgVer = "none"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
				w.ID, w.Name, w.Status, cfgVer, hb, w.SPIFFEID,
			)
		}
		_ = tw.Flush()
		return 0

	case "get":
		if len(actionArgs) == 0 {
			fmt.Fprintln(r.Stderr, "Error: workload ID required: securemesh-cli workloads get <workload-id>")
			return 1
		}
		workloadID := actionArgs[0]
		w, err := r.Client.GetWorkload(ctx, workloadID)
		if err != nil {
			fmt.Fprintf(r.Stderr, "Error getting workload %q: %v\n", workloadID, err)
			return 1
		}

		b, _ := json.MarshalIndent(w, "", "  ")
		fmt.Fprintln(r.Stdout, string(b))
		return 0

	default:
		fmt.Fprintf(r.Stderr, "Unknown workloads action: %q (use 'list' or 'get')\n", action)
		return 1
	}
}

func (r *Runner) runPolicies(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(r.Stderr, "Usage: securemesh-cli policies <list|get|simulate> [options]\n")
		return 1
	}

	action := args[0]
	actionArgs := args[1:]

	switch action {
	case "list":
		fs := flag.NewFlagSet("policies list", flag.ContinueOnError)
		fs.SetOutput(r.Stderr)
		envID := fs.String("env", "", "Filter by environment ID")
		format := fs.String("format", r.Client.cfg.OutputFormat, "Output format (table|json)")
		if err := fs.Parse(actionArgs); err != nil {
			return 1
		}

		policies, err := r.Client.ListPolicies(ctx, *envID)
		if err != nil {
			fmt.Fprintf(r.Stderr, "Error listing policies: %v\n", err)
			return 1
		}

		if *format == "json" {
			_ = json.NewEncoder(r.Stdout).Encode(policies)
			return 0
		}

		if len(policies) == 0 {
			fmt.Fprintln(r.Stdout, "No policies found.")
			return 0
		}

		tw := tabwriter.NewWriter(r.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tVERSION\tRULES COUNT")
		for _, p := range policies {
			fmt.Fprintf(tw, "%s\t%s\t%s\tv%d\t%d\n",
				p.ID, p.Name, p.Status, p.CurrentVersion, len(p.Rules),
			)
		}
		_ = tw.Flush()
		return 0

	case "get":
		if len(actionArgs) == 0 {
			fmt.Fprintln(r.Stderr, "Error: policy ID required: securemesh-cli policies get <policy-id>")
			return 1
		}
		policyID := actionArgs[0]
		p, err := r.Client.GetPolicy(ctx, policyID)
		if err != nil {
			fmt.Fprintf(r.Stderr, "Error getting policy %q: %v\n", policyID, err)
			return 1
		}

		b, _ := json.MarshalIndent(p, "", "  ")
		fmt.Fprintln(r.Stdout, string(b))
		return 0

	case "simulate":
		if len(actionArgs) == 0 {
			fmt.Fprintln(r.Stderr, "Error: policy ID required: securemesh-cli policies simulate <policy-id> [options]")
			return 1
		}
		policyID := actionArgs[0]
		simFlags := actionArgs[1:]

		fs := flag.NewFlagSet("policies simulate", flag.ContinueOnError)
		fs.SetOutput(r.Stderr)
		source := fs.String("source", "", "Source SPIFFE ID (required)")
		dest := fs.String("dest", "", "Destination SPIFFE ID (required)")
		protocol := fs.String("protocol", "http", "Network protocol (http|grpc|tcp)")
		method := fs.String("method", "GET", "HTTP method (e.g. GET, POST)")
		path := fs.String("path", "/", "Target request path")
		format := fs.String("format", r.Client.cfg.OutputFormat, "Output format (table|json)")

		if err := fs.Parse(simFlags); err != nil {
			return 1
		}

		if *source == "" || *dest == "" {
			fmt.Fprintln(r.Stderr, "Error: --source and --dest flags are required for policy simulation.")
			return 1
		}

		simReq := policy.SimulationRequest{
			SourceSPIFFEID:      *source,
			DestinationSPIFFEID: *dest,
			Protocol:            *protocol,
			Method:              *method,
			Path:                *path,
		}

		outcome, err := r.Client.SimulatePolicy(ctx, policyID, simReq)
		if err != nil {
			fmt.Fprintf(r.Stderr, "Policy simulation failed: %v\n", err)
			return 1
		}

		if *format == "json" {
			_ = json.NewEncoder(r.Stdout).Encode(outcome)
			return 0
		}

		fmt.Fprintln(r.Stdout, "=== SecureMesh Zero-Trust Simulation Result ===")
		fmt.Fprintf(r.Stdout, "Decision:    %s\n", outcome.Decision)
		fmt.Fprintf(r.Stdout, "Allowed:     %t\n", outcome.Allowed)
		if outcome.MatchedRule > 0 {
			fmt.Fprintf(r.Stdout, "Matched Rule: #%d\n", outcome.MatchedRule)
		}
		fmt.Fprintf(r.Stdout, "Explanation: %s\n", outcome.Explanation)
		fmt.Fprintf(r.Stdout, "Source:      %s\n", *source)
		fmt.Fprintf(r.Stdout, "Destination: %s\n", *dest)
		fmt.Fprintf(r.Stdout, "Request:     %s %s (%s)\n", *method, *path, *protocol)
		return 0

	default:
		fmt.Fprintf(r.Stderr, "Unknown policies action: %q (use 'list', 'get', or 'simulate')\n", action)
		return 1
	}
}

func (r *Runner) printUsage() {
	usage := `SecureMesh Operator CLI (securemesh-cli)

Usage:
  securemesh-cli <command> [subcommand] [flags]

Available Commands:
  health                     Check control plane liveness and database readiness
  workloads list [--env ID]  List registered workloads
  workloads get <ID>         Show detailed workload configuration
  policies list [--env ID]   List security policies
  policies get <ID>          Show detailed policy document
  policies simulate <ID>     Simulate zero-trust decision between workloads
  version                    Print CLI version information
  help                       Print this help message

Global Environment Variables:
  SECUREMESH_CP_URL          Control plane address (default: http://localhost:8080)
  SECUREMESH_TOKEN           Bearer JWT token for authentication
  SECUREMESH_ORG_ID          Organization context
  SECUREMESH_OUTPUT_FORMAT   Default output format: table | json
`
	fmt.Fprint(r.Stdout, usage)
}
