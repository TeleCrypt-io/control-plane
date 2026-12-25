// Command controlplane runs TeleCrypt's private Cashier webhook server or scheduled Janitor sweep.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/cashier"
	"github.com/TeleCrypt-io/controlplane/internal/config"
	"github.com/TeleCrypt-io/controlplane/internal/httpx"
	"github.com/TeleCrypt-io/controlplane/internal/janitor"
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"github.com/TeleCrypt-io/controlplane/internal/synapseadmin"
)

const janitorSMTPPort = "587"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: controlplane <cashier|janitor|healthcheck>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "cashier":
		if len(os.Args) == 3 && os.Args[2] == "healthcheck" {
			err = runHealthcheck()
		} else if len(os.Args) == 2 {
			err = runCashier()
		} else {
			fmt.Fprintln(os.Stderr, "usage: controlplane cashier [healthcheck]")
			os.Exit(2)
		}
	case "janitor":
		if len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: controlplane janitor")
			os.Exit(2)
		}
		err = runJanitor()
	case "healthcheck":
		if len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: controlplane healthcheck")
			os.Exit(2)
		}
		err = runHealthcheck()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q; expected cashier, janitor, or healthcheck\n", os.Args[1])
		os.Exit(2)
	}
	if err != nil {
		os.Exit(1)
	}
}

func runHealthcheck() error {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = config.DefaultCashierAddr
	}
	if host, port, err := net.SplitHostPort(addr); err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := httpx.NewClient(2*time.Second, "healthcheck").Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
		return httpx.NewResponseError("healthcheck", resp.StatusCode, body, readErr, closeErr)
	}
	readErr, closeErr := httpx.DrainAndClose(resp.Body)
	return errors.Join(readErr, closeErr)
}

func runCashier() error {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	cfg, err := config.LoadCashier()
	if err != nil {
		slog.Error("config", "error", err.Error())
		return err
	}
	if cfg.LifecycleLockFile == "" {
		slog.Warn("LIFECYCLE_LOCK_FILE is unset; Cashier/Janitor cross-process lifecycle lock is disabled")
	}
	synapse := synapseadmin.NewClient(cfg.SynapseAdminURL, cfg.SynapseAdminToken)
	mas := masadmin.NewClient(cfg.MASAdminURL, cfg.MASAdminClientID, cfg.MASAdminClientSecret)
	dodo := cashier.NewDodoClient(cfg.DodoAPIBaseURL, cfg.DodoAPIKey)
	srv, err := cashier.NewServer(cfg, dodo, synapse, mas)
	if err != nil {
		slog.Error("init", "error", err.Error())
		return err
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		slog.Info("cashier listening", "addr", cfg.ListenAddr, "server_name", cfg.ServerName, "billing_environment", cfg.BillingEnvironment)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			slog.Error("serve", "error", err.Error())
			return err
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	}
}

func runJanitor() error {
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
