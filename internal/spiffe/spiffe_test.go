package spiffe

import (
	"strings"
	"testing"
)

func TestParseValidSPIFFEID(t *testing.T) {
	raw := "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service"
	id, err := Parse(raw)
	if err != nil {
		t.Fatalf("Expected valid parse, got error: %v", err)
	}

	if id.TrustDomain != "prod.acme.securemesh" {
		t.Errorf("Expected trust domain 'prod.acme.securemesh', got '%s'", id.TrustDomain)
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
		{"http://prod.acme.securemesh/ns/prod/sa/order", "SPIFFE ID must start with spiffe://"},
		{"spiffe:///ns/prod/sa/order", "SPIFFE ID trust domain cannot be empty"},
		{"spiffe://prod.acme.securemesh", "malformed SPIFFE ID workload path"},
		{"spiffe://prod.acme.securemesh/../escape", "invalid segment"},
		{"spiffe://prod.acme.securemesh/ns/prod/sa/illegal$char", "invalid segment"},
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
	uri := "spiffe://staging.acme.securemesh/ns/default/sa/web"

	// Correct trust domain
	_, err := ValidateAgainstTrustDomain(uri, "staging.acme.securemesh")
	if err != nil {
		t.Fatalf("Expected successful validation, got: %v", err)
	}

	// Mismatched trust domain (Negative Security Test)
	_, err = ValidateAgainstTrustDomain(uri, "production.acme.securemesh")
	if err == nil {
		t.Fatal("Expected trust domain mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "does not match environment approved trust domain") {
		t.Errorf("Unexpected error: %v", err)
	}
}
