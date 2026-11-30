package licensing

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestLicenseCryptographicVerification(t *testing.T) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 keypair: %v", err)
	}

	data := LicenseData{
		OrganizationID:   "org-enterprise-999",
		OrganizationName: "Enterprise Bank Corp",
		Tier:             "enterprise",
		MaxWorkloads:     500,
		ValidFrom:        time.Now().UTC().Add(-1 * time.Hour),
		ValidUntil:       time.Now().UTC().Add(365 * 24 * time.Hour),
	}

	token, err := GenerateLicense(privKey, data)
	if err != nil {
		t.Fatalf("Failed to generate license: %v", err)
	}

	// 1. Valid license verification
	verified, err := VerifyLicense(pubKey, token)
	if err != nil {
		t.Fatalf("Expected valid license, got error: %v", err)
	}
	if verified.OrganizationID != data.OrganizationID {
		t.Errorf("Expected org ID %s, got %s", data.OrganizationID, verified.OrganizationID)
	}

	// 2. NEGATIVE SECURITY TEST: Tampered license payload
	// Modifying a single character of the payload token
	tamperedToken := "A" + token[1:]
	_, err = VerifyLicense(pubKey, tamperedToken)
	if err == nil {
		t.Fatal("SECURITY VIOLATION: Tampered license was accepted as valid!")
	}
	if !strings.Contains(err.Error(), "signature verification failed") && !strings.Contains(err.Error(), "invalid license token format") {
		t.Errorf("Unexpected error: %v", err)
	}

	// 3. NEGATIVE SECURITY TEST: Expired license
	expiredData := LicenseData{
		OrganizationID: "org-expired",
		Tier:           "starter",
		ValidFrom:      time.Now().UTC().Add(-48 * time.Hour),
		ValidUntil:     time.Now().UTC().Add(-24 * time.Hour), // Expired!
	}
	expiredToken, _ := GenerateLicense(privKey, expiredData)
	_, err = VerifyLicense(pubKey, expiredToken)
	if err == nil {
		t.Fatal("SECURITY VIOLATION: Expired license was accepted!")
	}
	if err != ErrLicenseExpired {
		t.Errorf("Expected ErrLicenseExpired, got: %v", err)
	}
}

func TestQuotaEnforcement(t *testing.T) {
	// Starter allows 20 workloads
	if err := CheckWorkloadQuota("starter", 10); err != nil {
		t.Fatalf("Expected 10 workloads to be permitted on starter, got: %v", err)
	}

	if err := CheckWorkloadQuota("starter", 20); err == nil {
		t.Fatal("Expected quota exceeded error for 20 workloads on starter, got nil")
	}

	// Business allows 100 workloads
	if err := CheckWorkloadQuota("business", 50); err != nil {
		t.Fatalf("Expected 50 workloads permitted on business, got: %v", err)
	}

	if err := CheckWorkloadQuota("business", 100); err == nil {
		t.Fatal("Expected quota exceeded error for 100 workloads on business, got nil")
	}

	// Environment quota: Starter allows 2 environments
	if err := CheckEnvironmentQuota("starter", 1); err != nil {
		t.Fatalf("Expected 1 environment permitted on starter, got: %v", err)
	}
	if err := CheckEnvironmentQuota("starter", 2); err == nil {
		t.Fatal("Expected quota exceeded error for 2 environments on starter, got nil")
	}

	// Policy quota: Starter allows 50 policies
	if err := CheckPolicyQuota("starter", 49); err != nil {
		t.Fatalf("Expected 49 policies permitted on starter, got: %v", err)
	}
	if err := CheckPolicyQuota("starter", 50); err == nil {
		t.Fatal("Expected quota exceeded error for 50 policies on starter, got nil")
	}

	// Audit export permission: Starter disallowed, Business allowed
	if err := CheckAuditExportAllowed("starter"); err == nil {
		t.Fatal("Expected audit export to be disallowed on starter, got nil")
	}
	if err := CheckAuditExportAllowed("business"); err != nil {
		t.Fatalf("Expected audit export to be allowed on business, got: %v", err)
	}
}
