package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/igorrius/resend-railway-gateway/internal/adapters/health"
	resendclient "github.com/igorrius/resend-railway-gateway/internal/adapters/resend"
	smtpserver "github.com/igorrius/resend-railway-gateway/internal/adapters/smtp"
	"github.com/igorrius/resend-railway-gateway/internal/app"
	"github.com/igorrius/resend-railway-gateway/internal/config"
	"github.com/igorrius/resend-railway-gateway/internal/logging"
)

func main() {
	os.Exit(run())
}

func run() int {
	root := logging.NewConfiguredLogger()
	slog.SetDefault(root)

	// Smoke-test subcommand: probe the local /health endpoint and exit 0/1.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck", "--check", "-check":
			return runHealthcheck(root)
		}
	}

	cfg, err := config.Load()
	if err != nil {
		// Fail fast with a clear message and non-zero exit (no panic).
		root.Error("config_load_failed", "error", err)
		return 1
	}

	logger := logging.New(root)
	sender := resendclient.NewClient(cfg.ResendAPIKey, cfg.MaxRetries, logger)
	svc := app.NewService(sender, logger, cfg.SendTimeout)

	tlsCfg := buildTLSConfig(root, cfg)
	smtpSrv := smtpserver.NewServer(cfg.SMTPListenAddr, svc, smtpserver.Options{
		RequireAuth:        cfg.RequireAuth,
		Username:           cfg.SMTPUser,
		Password:           cfg.SMTPPass,
		AllowedFromDomains: cfg.AllowedFromDomains,
		TLSConfig:          tlsCfg,
	})

	ready := func() bool { return strings.TrimSpace(cfg.ResendAPIKey) != "" }
	healthSrv := health.NewServer(cfg.HealthAddr, ready)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Run both listeners concurrently; a fatal error from either triggers shutdown.
	errCh := make(chan error, 2)
	go func() {
		if cfg.TLSImplicit {
			root.Info("smtp_listen", "addr", cfg.SMTPListenAddr, "require_auth", cfg.RequireAuth, "tls", "implicit")
			if err := smtpSrv.ListenAndServeTLS(); err != nil {
				errCh <- fmt.Errorf("smtp server: %w", err)
			}
		} else {
			mode := "starttls"
			if tlsCfg == nil {
				mode = "plain"
			}
			root.Info("smtp_listen", "addr", cfg.SMTPListenAddr, "require_auth", cfg.RequireAuth, "tls", mode)
			// Serve returns nil on graceful shutdown; any non-nil error is fatal.
			if err := smtpSrv.ListenAndServe(); err != nil {
				errCh <- fmt.Errorf("smtp server: %w", err)
			}
		}
	}()
	go func() {
		root.Info("health_listen", "addr", cfg.HealthAddr)
		if err := healthSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("health server: %w", err)
		}
	}()

	exitCode := 0
	select {
	case <-ctx.Done():
		root.Info("shutdown_signal_received")
	case err := <-errCh:
		root.Error("server_error", "error", err)
		exitCode = 1
	}

	// Stop intercepting signals so a second Ctrl-C can force-kill.
	stop()

	// Graceful shutdown: stop accepting new connections and drain in-flight
	// sends (bounded by the send timeout plus a small margin).
	grace := cfg.SendTimeout + 5*time.Second
	if grace > 30*time.Second {
		grace = 30 * time.Second
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := smtpSrv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, smtpserver.ErrServerClosed) {
			root.Error("smtp_shutdown_error", "error", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := healthSrv.Shutdown(shutdownCtx); err != nil {
			root.Error("health_shutdown_error", "error", err)
		}
	}()
	wg.Wait()

	root.Info("shutdown_complete")
	return exitCode
}

// runHealthcheck performs an HTTP GET against the local /health endpoint and
// returns 0 when it reports healthy (HTTP 200), non-zero otherwise. It does not
// require the full service configuration, so it is safe to use as a container
// HEALTHCHECK or manual smoke test.
func runHealthcheck(root *slog.Logger) int {
	addr := config.HealthAddrFromEnv()
	host := addr
	if strings.HasPrefix(addr, ":") {
		host = "127.0.0.1" + addr
	}
	url := "http://" + host + "/health"

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		root.Error("healthcheck_failed", "url", url, "error", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		root.Error("healthcheck_unhealthy", "url", url, "status", resp.StatusCode)
		return 1
	}
	root.Info("healthcheck_ok", "url", url)
	return 0
}

// buildTLSConfig returns a *tls.Config for the SMTP server.
//
// Priority order:
//  1. Manual cert files (SMTP_TLS_CERT + SMTP_TLS_KEY): load from disk.
//     Use this for self-hosted deployments with a real CA-signed certificate.
//  2. Auto-generated self-signed cert (default): an ephemeral certificate is
//     created in memory at startup. This makes STARTTLS work automatically on
//     Railway's private network with zero configuration. The cert is re-generated
//     on every restart, which is fine for private-network use. SMTP clients that
//     validate the certificate chain must set their TLS reject-unauthorized flag
//     to false (e.g. SMTP_TLS_REJECT_UNAUTHORIZED=false in Infisical).
func buildTLSConfig(log *slog.Logger, cfg config.Config) *tls.Config {
	if cfg.TLSCertFile != "" {
		// Manual cert: load a real CA-signed PEM pair from disk.
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Error("tls_load_keypair_failed",
				"cert", cfg.TLSCertFile, "key", cfg.TLSKeyFile, "error", err)
			os.Exit(1)
		}
		log.Info("tls_cert_loaded", "cert", cfg.TLSCertFile)
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	}

	// Default: generate an ephemeral self-signed certificate in memory.
	// This enables STARTTLS automatically — no cert files or env vars needed.
	tlsCfg, err := generateSelfSignedTLS()
	if err != nil {
		log.Error("tls_selfSigned_failed", "error", err)
		os.Exit(1)
	}
	log.Info("tls_self_signed",
		"note", "ephemeral self-signed cert generated; "+
			"set SMTP_TLS_REJECT_UNAUTHORIZED=false in your SMTP client")
	return tlsCfg
}

// generateSelfSignedTLS creates an in-memory ECDSA P-256 certificate valid for
// 10 years. It uses only standard-library packages — no external dependencies.
func generateSelfSignedTLS() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "resend-railway-gateway"},
		NotBefore:    time.Now().Add(-time.Minute), // small backdate for clock skew
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  key,
		}},
		MinVersion: tls.VersionTLS12,
	}, nil
}
