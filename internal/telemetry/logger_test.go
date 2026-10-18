package telemetry

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestLoggerRedactsSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger("info", &buf)

	logger.Info("User login attempt",
		"username", "alice@example.com",
		"password", "P@ssw0rd123!",
		"authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dummy",
		"cookie", "session_id=abcdef123456",
		"x-api-key", "secret-api-key-999",
	)

	output := buf.String()
	if strings.Contains(output, "P@ssw0rd123!") {
		t.Fatal("Logger leaked plain text password!")
	}
	if strings.Contains(output, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dummy") {
		t.Fatal("Logger leaked Bearer token payload!")
	}
	if strings.Contains(output, "session_id=abcdef123456") {
		t.Fatal("Logger leaked cookie session ID!")
	}
	if strings.Contains(output, "secret-api-key-999") {
		t.Fatal("Logger leaked X-API-Key!")
	}

	var entry LogEntry
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("Failed to parse log entry as JSON: %v", err)
	}

	if entry.Fields["password"] != "[REDACTED]" {
		t.Errorf("Expected password to be [REDACTED], got %v", entry.Fields["password"])
	}
	if entry.Fields["authorization"] != "[REDACTED]" {
		t.Errorf("Expected authorization to be [REDACTED], got %v", entry.Fields["authorization"])
	}
}

func TestLoggerLogLevelFiltering(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger("warn", &buf)

	logger.Debug("This is a debug message")
	logger.Info("This is an info message")
	if buf.Len() > 0 {
		t.Fatalf("Expected no logs at warn level, but got: %s", buf.String())
	}

	logger.Warn("This is a warning")
	if !strings.Contains(buf.String(), "This is a warning") {
		t.Errorf("Expected warning message to be recorded, got: %s", buf.String())
	}
}
