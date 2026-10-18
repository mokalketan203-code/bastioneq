package envoy

import (
	"testing"

	"github.com/securemesh/securemesh/internal/models"
)

func TestEnvoyTranslation(t *testing.T) {
	translator := NewTranslator()

	rules := []models.PolicyRule{
		{
			SourceSPIFFEID:      "spiffe://prod.acme.securemesh/ns/prod/sa/order-service",
			DestinationSPIFFEID: "spiffe://prod.acme.securemesh/ns/prod/sa/payment-service",
			Protocol:            "http",
			Methods:             []string{"POST"},
			Paths:               []string{"/v1/charges"},
			Action:              "ALLOW",
		},
	}

	bundle, err := translator.Compile("org-123", "env-456", "v1.0.0", "prod.acme.securemesh", rules)
	if err != nil {
		t.Fatalf("Envoy compilation failed: %v", err)
	}

	if bundle.Version != "v1.0.0" {
		t.Errorf("Expected version v1.0.0, got %s", bundle.Version)
	}
	if len(bundle.ConfigHash) != 64 {
		t.Errorf("Expected 64-char SHA256 config hash, got %s", bundle.ConfigHash)
	}

	// Verify TLS 1.3 is enforced
	tlsContext := bundle.TLSContext["common_tls_context"].(map[string]interface{})
	tlsParams := tlsContext["tls_params"].(map[string]interface{})
	if tlsParams["tls_minimum_protocol_version"] != "TLSv1_3" {
		t.Errorf("Expected TLSv1_3 minimum version, got %v", tlsParams["tls_minimum_protocol_version"])
	}

	// Verify client certificate requirement (mTLS)
	if bundle.TLSContext["require_client_certificate"] != true {
		t.Error("Expected require_client_certificate to be true for mTLS!")
	}
}
