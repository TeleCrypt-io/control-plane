// Command plan is TeleCrypt's public account, plan, and subscription-management service.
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

	"github.com/TeleCrypt-io/controlplane/internal/config"
	"github.com/TeleCrypt-io/controlplane/internal/healthcheck"
	"github.com/TeleCrypt-io/controlplane/internal/plan"
)

func main() {
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "healthcheck" {
			fmt.Fprintln(os.Stderr, "usage: plan [healthcheck]")
			os.Exit(2)
		}
		if err := healthcheck.Check("http://plan/health", plan.SocketTransport(plan.ListenerSocket)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if err := run(); err != nil {
		slog.Error("plan stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.LoadPlan()
	if err != nil {
		slog.Error("config", "error", err.Error())
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	transport := plan.SocketTransport(plan.EgressSocket)
	cashierClient, err := plan.NewHTTPCashierClient(plan.CashierOrigin, &http.Client{Transport: transport, Timeout: 15 * time.Second})
	if err != nil {
		slog.Error("cashier client", "error", err.Error())
		return err
	}

	if err := os.Remove(plan.ListenerSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", plan.ListenerSocket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(plan.ListenerSocket, 0666); err != nil {
		return err
	}
	srv := &http.Server{
		Handler: plan.NewServer(plan.Config{
			Transport:          transport,
			BillingEnvironment: cfg.BillingEnvironment,
			ServerName:         cfg.ServerName,
			BackendPublicURL:   cfg.BackendPublicURL,
			MASInternalURL:     plan.MASOrigin,
			PlanPublicURL:      cfg.PlanPublicURL,
			MASClientID:        cfg.MASClientID,
			MASClientSecret:    cfg.MASClientSecret,
			BillingPortalURL:   cfg.BillingPortalURL,
		}, cashierClient),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      70 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	serverErrors := make(chan error, 1)
	go func() {
		slog.Info("plan listening", "socket", plan.ListenerSocket)
		serverErrors <- srv.Serve(listener)
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-serverErrors:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		slog.Error("server", "error", err.Error())
		stop()
		return shutdownPlanAfterFailure(srv, err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := shutdownHTTPServer(shutdownCtx, srv); err != nil {
			slog.Error("shutdown", "error", err.Error())
			return err
		}
		return nil
	}
}

func shutdownPlanAfterFailure(server *http.Server, serveErr error) error {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := shutdownHTTPServer(shutdownCtx, server); err != nil {
		slog.Error("shutdown", "error", err.Error())
		return errors.Join(serveErr, err)
	}
	return serveErr
}

func shutdownHTTPServer(ctx context.Context, server *http.Server) error {
	if err := server.Shutdown(ctx); err != nil {
		return errors.Join(errors.New("Plan HTTP shutdown failed"), err)
	}
	return nil
}
