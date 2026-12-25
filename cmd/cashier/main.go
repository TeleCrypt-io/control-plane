// Command cashier runs TeleCrypt's private webhook-only Dodo billing worker.
package main

import (
	"context"
	"errors"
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
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"github.com/TeleCrypt-io/controlplane/internal/synapseadmin"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if err := runHealthcheck(); err != nil {
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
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

func run() error {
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
