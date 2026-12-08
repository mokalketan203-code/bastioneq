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
	os.Setenv("BASTIONEQ_SERVER_PORT", "9090")
	os.Setenv("BASTIONEQ_LOG_LEVEL", "debug")
	defer func() {
		os.Unsetenv("BASTIONEQ_SERVER_PORT")
		os.Unsetenv("BASTIONEQ_LOG_LEVEL")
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

func TestLoadFromEnv_PaaSPortAndDatabaseURL(t *testing.T) {
	os.Setenv("PORT", "8000")
	os.Setenv("DATABASE_URL", "postgresql://bastion_app:S3cr3tPass@ep-test-123.neon.tech:5432/bastioneq?sslmode=require")
	defer func() {
		os.Unsetenv("PORT")
		os.Unsetenv("DATABASE_URL")
	}()

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv failed with DATABASE_URL: %v", err)
	}
	if cfg.Server.Port != 8000 {
		t.Errorf("Expected PaaS PORT fallback 8000, got %d", cfg.Server.Port)
	}
	if cfg.Database.Backend != "postgres" || cfg.Database.Host != "ep-test-123.neon.tech" ||
		cfg.Database.User != "bastion_app" || cfg.Database.DBName != "bastioneq" || cfg.Database.SSLMode != "require" {
		t.Errorf("Unexpected parsed DATABASE_URL config: %+v", cfg.Database)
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

func TestConfig_DatabaseBackendAndDSN(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Database.Password = "SuperSecretPassword123!"

	// Test DSN construction
	dsn := cfg.Database.DSN()
	if !strings.Contains(dsn, "user=postgres") || !strings.Contains(dsn, "dbname=bastioneq") {
		t.Errorf("Unexpected DSN output: %s", dsn)
	}
	if !strings.Contains(dsn, "password=SuperSecretPassword123!") {
		t.Errorf("Expected DSN to contain password for driver, got: %s", dsn)
	}

	// Test Redacted DSN
	redacted := cfg.Database.RedactedDSN()
	if strings.Contains(redacted, "SuperSecretPassword123!") {
		t.Errorf("RedactedDSN leaked password: %s", redacted)
	}
	if !strings.Contains(redacted, "password=***") {
		t.Errorf("Expected password=*** in redacted DSN: %s", redacted)
	}

	// Test Invalid backend
	cfg.Database.Backend = "redis"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Expected validation error for invalid backend 'redis', got nil")
	}

	// Test Postgres backend with missing fields
	cfg.Database.Backend = "postgres"
	cfg.Database.Host = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("Expected validation error for postgres backend with empty host, got nil")
	}

	cfg.Database.Host = "localhost"
	cfg.Database.DBName = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("Expected validation error for postgres backend with empty dbname, got nil")
	}

	cfg.Database.DBName = "bastioneq"
	cfg.Database.User = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("Expected validation error for postgres backend with empty user, got nil")
	}

	cfg.Database.User = "postgres"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Expected valid postgres config, got err: %v", err)
	}
}
