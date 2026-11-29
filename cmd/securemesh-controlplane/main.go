package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/securemesh/securemesh/internal/api"
	"github.com/securemesh/securemesh/internal/auth"
	"github.com/securemesh/securemesh/internal/config"
	"github.com/securemesh/securemesh/internal/database"
	"github.com/securemesh/securemesh/internal/telemetry"
)

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		os.Exit(1)
	}

	logger := telemetry.NewLogger(cfg.Telemetry.LogLevel, os.Stdout)
	logger.Info("Initializing SecureMesh Control Plane", "config", cfg.String())

	// Store initialization based on configured backend (PostgreSQL for durable persistence, MemoryStore for dev/testing)
	var store database.Store
	if cfg.Database.Backend == "postgres" {
		logger.Info("Connecting to PostgreSQL persistence store", "dsn", cfg.Database.RedactedDSN())
		pgStore, err := database.NewPostgresStore(cfg.Database)
		if err != nil {
			logger.Error("Failed to connect to PostgreSQL database", "error", err.Error(), "dsn", cfg.Database.RedactedDSN())
			os.Exit(1)
		}
		// Run versioned migrations
		migrateCtx, migrateCancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := pgStore.Migrate(migrateCtx); err != nil {
			migrateCancel()
			logger.Error("Database schema migration failed", "error", err.Error())
			_ = pgStore.Close()
			os.Exit(1)
		}
		migrateCancel()
		if cfg.Environment != "production" || strings.EqualFold(os.Getenv("SECUREMESH_SEED_DEFAULTS"), "true") {
			seedCtx, seedCancel := context.WithTimeout(context.Background(), 15*time.Second)
			if err := pgStore.SeedDefaults(seedCtx); err != nil {
				logger.Warn("PostgreSQL default bootstrap seeding failed", "error", err.Error())
			} else {
				logger.Info("PostgreSQL default bootstrap state ready")
			}
			seedCancel()
		}
		store = pgStore
		logger.Info("PostgreSQL store initialized and migrations applied successfully")
	} else {
		logger.Info("Initializing in-memory development store with default bootstrap seed")
		store = database.NewMemoryStore()
	}
	defer func() {
		_ = store.Close()
	}()

	tokenManager, err := auth.NewTokenManager(cfg.Security.JWTSecret, cfg.Security.TokenIssuer)
	if err != nil {
		logger.Error("Failed to initialize TokenManager", "error", err.Error())
		os.Exit(1)
	}

	server := api.NewServer(cfg, store, tokenManager, logger)

	serverErr := make(chan error, 1)
	go func() {
		if err := server.Start(); err != nil {
			serverErr <- err
		}
	}()

	// Graceful shutdown handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-serverErr:
		logger.Error("Server encountered fatal error", "error", err.Error())
		os.Exit(1)
	case sig := <-sigChan:
		logger.Info("Received termination signal", "signal", sig.String())
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("Server graceful shutdown failed", "error", err.Error())
		os.Exit(1)
	}

	logger.Info("SecureMesh Control Plane exited cleanly")
}
