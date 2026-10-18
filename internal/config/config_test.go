package config

import (
	"os"
	"strings"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default config should be valid, got: %v", err)
	}

	if cfg.Server.Port != 8080 {
		t.Errorf("Expected default port 8080, got %d", cfg.Server.Port)
	}
	if cfg.Server.MaxBodyBytes != 10*1024*1024 {
		t.Errorf("Expected default max body 10MB, got %d", cfg.Server.MaxBodyBytes)
	}
}

func TestConfigValidation_ProductionSecurity(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Environment = "production"

	// Should fail because default secret is insecure
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Expected validation error in production with default JWT secret, got nil")
	}
	if !strings.Contains(err.Error(), "default insecure development JWT secret cannot be used in production") {
		t.Errorf("Unexpected error message: %v", err)
	}

	// Supply strong secret but disable SSL mode
	cfg.Security.JWTSecret = "strong-enterprise-secret-key-that-is-at-least-32-chars-long"
	cfg.Database.SSLMode = "disable"
	err = cfg.Validate()
	if err == nil {
		t.Fatal("Expected validation error in production with SSLMode=disable, got nil")
	}

	// Correct SSLMode
	cfg.Database.SSLMode = "require"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Expected valid production configuration, got: %v", err)
	}
}

func TestConfigValidation_InvalidPort(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Port = 99999
	if err := cfg.Validate(); err == nil {
		t.Fatal("Expected error for port > 65535, got nil")
	}

	cfg.Server.Port = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("Expected error for port < 0, got nil")
	}
}

func TestLoadFromEnv(t *testing.T) {
	os.Setenv("SECUREMESH_SERVER_PORT", "9090")
	os.Setenv("SECUREMESH_LOG_LEVEL", "debug")
	defer func() {
		os.Unsetenv("SECUREMESH_SERVER_PORT")
		os.Unsetenv("SECUREMESH_LOG_LEVEL")
	}()

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	if cfg.Server.Port != 9090 {
		t.Errorf("Expected port 9090 from env, got %d", cfg.Server.Port)
	}
	if cfg.Telemetry.LogLevel != "debug" {
		t.Errorf("Expected log level debug from env, got %s", cfg.Telemetry.LogLevel)
	}
}

func TestConfigStringMasksSecrets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Database.Password = "SuperSecretPassword123!"
	cfg.Security.JWTSecret = "UltraConfidentialJwtKey!!!"

	str := cfg.String()
	if strings.Contains(str, "SuperSecretPassword123!") {
		t.Error("cfg.String() leaked database password!")
	}
	if strings.Contains(str, "UltraConfidentialJwtKey!!!") {
		t.Error("cfg.String() leaked JWT secret!")
	}
}
