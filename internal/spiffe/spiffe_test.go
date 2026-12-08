package spiffe

import (
	"strings"
	"testing"
)

func TestParseValidSPIFFEID(t *testing.T) {
	raw := "spiffe://prod.acme.bastioneq/ns/prod/sa/payment-service"
	id, err := Parse(raw)
	if err != nil {
		t.Fatalf("Expected valid parse, got error: %v", err)
	}

	if id.TrustDomain != "prod.acme.bastioneq" {
		t.Errorf("Expected trust domain 'prod.acme.bastioneq', got '%s'", id.TrustDomain)
	}
	if id.Namespace != "prod" {
		t.Errorf("Expected namespace 'prod', got '%s'", id.Namespace)
	}
	if id.ServiceAccount != "payment-service" {
		t.Errorf("Expected service account 'payment-service', got '%s'", id.ServiceAccount)
	}
}

func TestParseInvalidSPIFFEIDs(t *testing.T) {
	invalidCases := []struct {
		uri string
		err string
	}{
		{"http://prod.acme.bastioneq/ns/prod/sa/order", "SPIFFE ID must start with spiffe://"},
		{"spiffe:///ns/prod/sa/order", "SPIFFE ID trust domain cannot be empty"},
		{"spiffe://prod.acme.bastioneq", "malformed SPIFFE ID workload path"},
		{"spiffe://prod.acme.bastioneq/../escape", "invalid segment"},
		{"spiffe://prod.acme.bastioneq/ns/prod/sa/illegal$char", "invalid segment"},
	}

	for _, tc := range invalidCases {
		_, err := Parse(tc.uri)
		if err == nil {
			t.Fatalf("Expected error for '%s', got nil", tc.uri)
		}
		if !strings.Contains(err.Error(), tc.err) {
			t.Errorf("For URI '%s', expected error containing '%s', got '%v'", tc.uri, tc.err, err)
		}
	}
}

func TestValidateAgainstTrustDomain(t *testing.T) {
	uri := "spiffe://staging.acme.bastioneq/ns/default/sa/web"

	// Correct trust domain
	_, err := ValidateAgainstTrustDomain(uri, "staging.acme.bastioneq")
	if err != nil {
		t.Fatalf("Expected successful validation, got: %v", err)
	}

	// Mismatched trust domain (Negative Security Test)
	_, err = ValidateAgainstTrustDomain(uri, "production.acme.bastioneq")
	if err == nil {
		t.Fatal("Expected trust domain mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "does not match environment approved trust domain") {
		t.Errorf("Unexpected error: %v", err)
	}
}
