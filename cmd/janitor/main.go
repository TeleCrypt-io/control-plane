// Command janitor performs scheduled MAS/Synapse lifecycle cleanup and signup digest reporting.
// It runs once and opens no network listener.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/config"
	"github.com/TeleCrypt-io/controlplane/internal/janitor"
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"github.com/TeleCrypt-io/controlplane/internal/synapseadmin"
)

const janitorSMTPPort = "587"

func main() {
	if err := run(); err != nil {
		os.Exit(1)
	}
}

func run() error {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	cfg, err := config.LoadJanitor()
	if err != nil {
		slog.Error("config", "error", err.Error())
		return err
	}

	if cfg.LifecycleLockFile == "" {
		slog.Warn("LIFECYCLE_LOCK_FILE is unset; Cashier/Janitor cross-process lifecycle lock is disabled")
	}

	signalCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, 10*time.Minute)
	defer cancel()

	masClient := masadmin.NewClient(cfg.MASAdminURL, cfg.MASAdminClientID, cfg.MASAdminClientSecret)
	synapseClient := synapseadmin.NewClient(cfg.SynapseAdminURL, cfg.SynapseAdminToken)
	var mailer janitor.Mailer
	if cfg.OperatorEmail != "" {
		mailer = &janitor.SMTPMailer{
			Host:      cfg.SMTPHost,
			Port:      janitorSMTPPort,
			HelloHost: cfg.ServerName,
			Username:  cfg.SMTPUsername,
			Password:  cfg.SMTPPassword,
			From:      cfg.SMTPFrom,
		}
	}
	sweeper := janitor.NewLifecycleSweeper(masClient, synapseClient, mailer, janitor.Config{
		ServerName:        cfg.ServerName,
		OperatorEmail:     cfg.OperatorEmail,
		ProtectedMXIDs:    cfg.ProtectedMXIDs,
		LifecycleLockFile: cfg.LifecycleLockFile,
	})

	if err := sweeper.Sweep(ctx); err != nil {
		slog.Error("sweep", "error", err.Error())
		return err
	}
	slog.Info("janitor sweep complete")
	return nil
}
