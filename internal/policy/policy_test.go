package policy

import (
	"testing"

	"github.com/securemesh/securemesh/internal/models"
)

func TestPolicyValidationAndConflictDetection(t *testing.T) {
	validator := NewValidator()
	trustDomain := "prod.acme.securemesh"

	// 1. Valid policy rules
	validRules := []models.PolicyRule{
		{
			SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
			DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			Protocol:            "http",
			Methods:             []string{"POST"},
			Paths:               []string{"/v1/charges"},
			Ports:               []int{8443},
			Action:              "ALLOW",
		},
	}

	res := validator.Validate(validRules, trustDomain)
	if !res.Valid {
		t.Fatalf("Expected valid policy, got errors: %v", res.Errors)
	}

	// 2. Conflicting rules (Contradictory ALLOW and DENY)
	conflictingRules := []models.PolicyRule{
		{
			SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
			DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			Protocol:            "http",
			Methods:             []string{"POST"},
			Paths:               []string{"/v1/charges"},
			Action:              "ALLOW",
		},
		{
			SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
			DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			Protocol:            "http",
			Methods:             []string{"POST"},
			Paths:               []string{"/v1/charges"},
			Action:              "DENY", // Direct conflict!
		},
	}

	res = validator.Validate(conflictingRules, trustDomain)
	if res.Valid {
		t.Fatal("SECURITY VIOLATION: Conflicting policy was approved!")
	}
	if len(res.Conflicts) == 0 {
		t.Fatal("Expected conflict explanation, got empty")
	}

	// 3. Trust domain violation (Attacker attempts to inject foreign identity)
	foreignRules := []models.PolicyRule{
		{
			SourceSPIFFEID:      "spiffe://malicious.evil.corp/ns/evil/sa/attacker",
			DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			Protocol:            "http",
			Action:              "ALLOW",
		},
	}

	res = validator.Validate(foreignRules, trustDomain)
	if res.Valid {
		t.Fatal("SECURITY VIOLATION: Foreign trust domain policy was approved!")
	}
}

func TestSimulatorZeroTrustDefaultDeny(t *testing.T) {
	simulator := NewSimulator()

	rules := []models.PolicyRule{
		{
			SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
			DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			Protocol:            "http",
			Methods:             []string{"POST"},
			Paths:               []string{"/v1/charges"},
			Action:              "ALLOW",
		},
		{
			SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
			DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			Protocol:            "http",
			Methods:             []string{"DELETE"},
			Paths:               []string{"/v1/charges"},
			Action:              "DENY",
		},
	}

	// 1. Test Authorized POST request
	resp := simulator.Evaluate(rules, SimulationRequest{
		SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
		DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		Protocol:            "http",
		Method:              "POST",
		Path:                "/v1/charges",
	})
	if !resp.Allowed || resp.Decision != "PERMITTED" {
		t.Fatalf("Expected PERMITTED for authorized request, got %s (%s)", resp.Decision, resp.Explanation)
	}

	// 2. Test Explicitly Denied DELETE request
	resp = simulator.Evaluate(rules, SimulationRequest{
		SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
		DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		Protocol:            "http",
		Method:              "DELETE",
		Path:                "/v1/charges",
	})
	if resp.Allowed || resp.Decision != "DENIED_EXPLICIT" {
		t.Fatalf("Expected DENIED_EXPLICIT for DELETE request, got %s (%s)", resp.Decision, resp.Explanation)
	}

	// 3. Test Zero-Trust Default Deny on untrusted caller
	resp = simulator.Evaluate(rules, SimulationRequest{
		SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/inventory-service",
		DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		Protocol:            "http",
		Method:              "POST",
		Path:                "/v1/charges",
	})
	if resp.Allowed || resp.Decision != "DENIED_DEFAULT" {
		t.Fatalf("SECURITY VIOLATION: Default-Deny failed! Expected DENIED_DEFAULT, got %s", resp.Decision)
	}

	// 4. Test Zero-Trust Default Deny on unauthorized path
	resp = simulator.Evaluate(rules, SimulationRequest{
		SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
		DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
		Protocol:            "http",
		Method:              "GET",
		Path:                "/v1/admin/keys",
	})
	if resp.Allowed || resp.Decision != "DENIED_DEFAULT" {
		t.Fatalf("SECURITY VIOLATION: Default-Deny failed on unauthorized path! Expected DENIED_DEFAULT, got %s", resp.Decision)
	}
}
