package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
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

	// Store initialization (MemoryStore for local/testing, PostgreSQL in production)
	store := database.NewMemoryStore()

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
