package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config represents the complete runtime configuration for BastionEQ Control Plane.
type Config struct {
	Environment string          `json:"environment"`
	Server      ServerConfig    `json:"server"`
	Database    DatabaseConfig  `json:"database"`
	Security    SecurityConfig  `json:"security"`
	Telemetry   TelemetryConfig `json:"telemetry"`
}

// ServerConfig defines HTTP server listening parameters and strict protection limits.
type ServerConfig struct {
	Host           string        `json:"host"`
	Port           int           `json:"port"`
	ReadTimeout    time.Duration `json:"read_timeout"`
	WriteTimeout   time.Duration `json:"write_timeout"`
	IdleTimeout    time.Duration `json:"idle_timeout"`
	MaxHeaderBytes int           `json:"max_header_bytes"`
	MaxBodyBytes   int64         `json:"max_body_bytes"`
}

// DatabaseConfig holds PostgreSQL connection pooling and credential parameters.
type DatabaseConfig struct {
	Backend         string        `json:"backend"` // "memory" or "postgres"
	Host            string        `json:"host"`
	Port            int           `json:"port"`
	User            string        `json:"user"`
	Password        string        `json:"-"` // Never serialized in logs or JSON
	DBName          string        `json:"dbname"`
	SSLMode         string        `json:"sslmode"`
	MaxOpenConns    int           `json:"max_open_conns"`
	MaxIdleConns    int           `json:"max_idle_conns"`
	ConnMaxLifetime time.Duration `json:"conn_max_lifetime"`
}

// DSN returns the PostgreSQL connection string formatted for the pg driver.
func (d DatabaseConfig) DSN() string {
	return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s connect_timeout=5",
		d.Host, d.Port, d.User, d.Password, d.DBName, d.SSLMode)
}

// RedactedDSN returns the connection string with the password masked.
func (d DatabaseConfig) RedactedDSN() string {
	return fmt.Sprintf("host=%s port=%d user=%s password=*** dbname=%s sslmode=%s",
		d.Host, d.Port, d.User, d.DBName, d.SSLMode)
}

// SecurityConfig holds cryptographic keys and tenant isolation parameters.
type SecurityConfig struct {
	JWTSecret            string        `json:"-"` // Never serialized
	TokenIssuer          string        `json:"token_issuer"`
	CORSAllowedOrigins   []string      `json:"cors_allowed_origins,omitempty"`
	MaxPolicyStaleness   time.Duration `json:"max_policy_staleness"`
	AuditTamperDetection bool          `json:"audit_tamper_detection"`
}

// TelemetryConfig defines structured logging and OpenTelemetry collection.
type TelemetryConfig struct {
	LogLevel     string `json:"log_level"`
	OTelExporter string `json:"otel_exporter"`
}

// DefaultConfig returns safe baseline configuration values.
func DefaultConfig() *Config {
	return &Config{
		Environment: "development",
		Server: ServerConfig{
			Host:           "0.0.0.0",
			Port:           8080,
			ReadTimeout:    10 * time.Second,
			WriteTimeout:   10 * time.Second,
			IdleTimeout:    60 * time.Second,
			MaxHeaderBytes: 16 * 1024,      // 16KB
			MaxBodyBytes:   10 * 1024 * 1024, // 10MB
		},
		Database: DatabaseConfig{
			Backend:         "memory",
			Host:            "localhost",
			Port:            5432,
			User:            "postgres",
			Password:        "",
			DBName:          "bastioneq",
			SSLMode:         "disable",
			MaxOpenConns:    25,
			MaxIdleConns:    10,
			ConnMaxLifetime: 5 * time.Minute,
		},
		Security: SecurityConfig{
			JWTSecret:            "insecure-dev-secret-change-in-production-32chars",
			TokenIssuer:          "bastioneq-controlplane",
			MaxPolicyStaleness:   24 * time.Hour,
			AuditTamperDetection: true,
		},
		Telemetry: TelemetryConfig{
			LogLevel:     "info",
			OTelExporter: "stdout",
		},
	}
}

// LoadFromEnv loads configuration from defaults and overrides via environment variables.
func LoadFromEnv() (*Config, error) {
	cfg := DefaultConfig()

	if env := os.Getenv("BASTIONEQ_ENV"); env != "" {
		cfg.Environment = strings.ToLower(env)
	}

	if backend := os.Getenv("BASTIONEQ_STORAGE_BACKEND"); backend != "" {
		cfg.Database.Backend = strings.ToLower(backend)
	} else if backend := os.Getenv("BASTIONEQ_DB_BACKEND"); backend != "" {
		cfg.Database.Backend = strings.ToLower(backend)
	} else if cfg.Environment == "production" {
		cfg.Database.Backend = "postgres"
	}

	if host := os.Getenv("BASTIONEQ_SERVER_HOST"); host != "" {
		cfg.Server.Host = host
	}
	if portStr := os.Getenv("BASTIONEQ_SERVER_PORT"); portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil {
			cfg.Server.Port = p
		}
	} else if portStr := os.Getenv("PORT"); portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil {
			cfg.Server.Port = p
		}
	}

	dbURL := os.Getenv("BASTIONEQ_DATABASE_URL")
	if dbURL == "" {
		dbURL = os.Getenv("DATABASE_URL")
	}
	if dbURL != "" {
		if u, err := url.Parse(dbURL); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
			if cfg.Database.Backend == "memory" {
				cfg.Database.Backend = "postgres"
			}
			if h := u.Hostname(); h != "" {
				cfg.Database.Host = h
			}
			if ps := u.Port(); ps != "" {
				if p, err := strconv.Atoi(ps); err == nil {
					cfg.Database.Port = p
				}
			}
			if u.User != nil {
				if usr := u.User.Username(); usr != "" {
					cfg.Database.User = usr
				}
				if pwd, ok := u.User.Password(); ok {
					cfg.Database.Password = pwd
				}
			}
			if dbn := strings.TrimPrefix(u.Path, "/"); dbn != "" {
				cfg.Database.DBName = dbn
			}
			if sslm := u.Query().Get("sslmode"); sslm != "" {
				cfg.Database.SSLMode = sslm
			}
		}
	}

	if dbHost := os.Getenv("BASTIONEQ_DB_HOST"); dbHost != "" {
		cfg.Database.Host = dbHost
	}
	if dbPortStr := os.Getenv("BASTIONEQ_DB_PORT"); dbPortStr != "" {
		if p, err := strconv.Atoi(dbPortStr); err == nil {
			cfg.Database.Port = p
		}
	}
	if dbUser := os.Getenv("BASTIONEQ_DB_USER"); dbUser != "" {
		cfg.Database.User = dbUser
	}
	if dbPass := os.Getenv("BASTIONEQ_DB_PASSWORD"); dbPass != "" {
		cfg.Database.Password = dbPass
	}
	if dbName := os.Getenv("BASTIONEQ_DB_NAME"); dbName != "" {
		cfg.Database.DBName = dbName
	}
	if sslMode := os.Getenv("BASTIONEQ_DB_SSLMODE"); sslMode != "" {
		cfg.Database.SSLMode = sslMode
	}

	if jwtSecret := os.Getenv("BASTIONEQ_JWT_SECRET"); jwtSecret != "" {
		cfg.Security.JWTSecret = jwtSecret
	}
	if jwtIssuer := os.Getenv("BASTIONEQ_JWT_ISSUER"); jwtIssuer != "" {
		cfg.Security.TokenIssuer = jwtIssuer
	}
	if corsEnv := os.Getenv("BASTIONEQ_CORS_ALLOWED_ORIGINS"); corsEnv != "" {
		for _, o := range strings.Split(corsEnv, ",") {
			trimmed := strings.TrimSpace(o)
			if trimmed != "" {
				cfg.Security.CORSAllowedOrigins = append(cfg.Security.CORSAllowedOrigins, trimmed)
			}
		}
	}

	if logLevel := os.Getenv("BASTIONEQ_LOG_LEVEL"); logLevel != "" {
		cfg.Telemetry.LogLevel = strings.ToLower(logLevel)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuration validation failed: %w", err)
	}

	return cfg, nil
}

// Validate verifies that required fields are present and safe.
func (c *Config) Validate() error {
	if c.Server.Port <= 0 || c.Server.Port > 65535 {
		return errors.New("server port must be between 1 and 65535")
	}

	if c.Server.MaxBodyBytes <= 0 {
		return errors.New("max body bytes must be greater than 0")
	}

	if c.Database.Backend != "memory" && c.Database.Backend != "postgres" {
		return fmt.Errorf("invalid storage backend: %s (must be 'memory' or 'postgres')", c.Database.Backend)
	}

	if c.Database.Backend == "postgres" {
		if c.Database.Host == "" {
			return errors.New("database host cannot be empty when postgres backend is selected")
		}
		if c.Database.DBName == "" {
			return errors.New("database dbname cannot be empty when postgres backend is selected")
		}
		if c.Database.User == "" {
			return errors.New("database user cannot be empty when postgres backend is selected")
		}
	}

	if c.Environment == "production" {
		if len(c.Security.JWTSecret) < 32 {
			return errors.New("in production, BASTIONEQ_JWT_SECRET must be at least 32 characters long")
		}
		if c.Security.JWTSecret == "insecure-dev-secret-change-in-production-32chars" {
			return errors.New("default insecure development JWT secret cannot be used in production")
		}
		if strings.Contains(c.Security.JWTSecret, "replace_with") ||
			strings.Contains(c.Security.JWTSecret, "change_in_real_prod") {
			return errors.New("placeholder JWT secret cannot be used in production")
		}
		if c.Database.SSLMode == "disable" {
			return errors.New("database SSLMode cannot be 'disable' in production")
		}
		if c.Database.Backend == "postgres" && strings.TrimSpace(c.Database.Password) == "" {
			return errors.New("database password cannot be empty in production")
		}
	}

	validLogLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	if !validLogLevels[c.Telemetry.LogLevel] {
		return fmt.Errorf("invalid log level: %s (must be debug, info, warn, or error)", c.Telemetry.LogLevel)
	}

	return nil
}

// String returns a safe, redacted representation of configuration.
func (c *Config) String() string {
	return fmt.Sprintf("Config[Env=%s Backend=%s Server=%s:%d DB=%s@%s:%d/%s SSL=%s LogLevel=%s]",
		c.Environment,
		c.Database.Backend,
		c.Server.Host,
		c.Server.Port,
		c.Database.User,
		c.Database.Host,
		c.Database.Port,
		c.Database.DBName,
		c.Database.SSLMode,
		c.Telemetry.LogLevel,
	)
}
