// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Command pkg runs the optional standalone stateless Hanzo package registry
// (npm/Bun, Go GOPROXY, Cargo sparse index, PyPI, generic artifacts) over
// Pure-PQ mTLS 1.3 ZAP (:9653) and optional HTTP/h2c, backed by Hanzo S3 and
// optional hanzod :9182 Pure-PQ ZAP KV cache.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	zaphttp "zap-proto.io/http"

	"hanzo.ai/pkg/pkg"
)

var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	if err := run(logger); err != nil {
		logger.Error("pkg server exited with error", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	zapListen := envOr("PKG_ZAP_LISTEN", ":9653")
	httpListen := strings.TrimSpace(os.Getenv("PKG_HTTP_LISTEN"))
	if zapListen == "" && httpListen == "" {
		return errors.New("pkg: at least one of PKG_ZAP_LISTEN or PKG_HTTP_LISTEN must be set")
	}

	store, err := pkg.NewS3StoreFromEnv()
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	iamIssuer := strings.TrimRight(envOr("IAM_ISSUER", pkg.DefaultIAMIssuer), "/")
	authRealm := envOr("PKG_AUTH_REALM", iamIssuer+"/v1/iam/registry/token")
	authService := envOr("PKG_AUTH_SERVICE", pkg.DefaultAuthService)

	jwksURLs := splitCSV(os.Getenv("PKG_AUTH_JWKS_URL"))
	if len(jwksURLs) == 0 {
		jwksURLs = []string{
			iamIssuer + "/v1/iam/registry/jwks",
			iamIssuer + "/.well-known/jwks.json",
		}
	}
	issuers := splitCSV(os.Getenv("PKG_AUTH_ISSUERS"))
	if len(issuers) == 0 {
		issuers = []string{pkg.DefaultRegistryIssuer, iamIssuer}
	}

	verifier := pkg.NewIAMVerifier(pkg.IAMVerifierConfig{
		Service:  authService,
		Issuers:  issuers,
		JWKSURLs: jwksURLs,
	})
	if certFile := strings.TrimSpace(os.Getenv("PKG_AUTH_CERT_FILE")); certFile != "" {
		if err := verifier.LoadPEMFile(certFile); err != nil {
			return err
		}
	}

	handler, err := pkg.NewHandler(store, verifier, pkg.Config{
		PublicURL:       strings.TrimSpace(os.Getenv("PKG_PUBLIC_URL")),
		BasePath:        strings.TrimSpace(os.Getenv("PKG_BASE_PATH")),
		Realm:           authRealm,
		Service:         authService,
		DefaultOrg:      strings.TrimSpace(os.Getenv("PKG_DEFAULT_ORG")),
		AllowPublicRead: envBool("PKG_PUBLIC_READ", false),
		AllowOverwrite:  envBool("PKG_ALLOW_OVERWRITE", false),
	})
	if err != nil {
		return err
	}

	errCh := make(chan error, 2)
	var (
		zapSrv  *zaphttp.Server
		httpSrv *http.Server
	)

	if zapListen != "" {
		tlsDir := envOr("PKG_ZAP_TLS_DIR", envOr("HANZO_ZAP_TLS_DIR", pkg.DefaultZAPTLSDir))
		pqTLS, err := pkg.LoadPurePQServerTLSConfig(tlsDir)
		if err != nil {
			return fmt.Errorf("pkg: Pure-PQ ZAP TLS (%s): %w", tlsDir, err)
		}
		rawLn, err := net.Listen("tcp", zapListen)
		if err != nil {
			return fmt.Errorf("pkg: listen ZAP %s: %w", zapListen, err)
		}
		pqLn := tls.NewListener(rawLn, pqTLS)
		zapSrv = &zaphttp.Server{
			Addr:        zapListen,
			Handler:     zaphttp.Adapt(handler),
			ReadTimeout: 10 * time.Minute,
			IdleTimeout: 2 * time.Minute,
		}
		logger.Info("listening Pure-PQ mTLS 1.3 ZAP",
			"addr", zapListen,
			"version", version,
			"commit", commit,
			"crypto", "mlkem1024-mldsa65",
		)
		go func() {
			if err := zapSrv.Serve(pqLn); err != nil {
				errCh <- fmt.Errorf("zap serve: %w", err)
			}
		}()
	}

	if httpListen != "" {
		h2s := &http2.Server{}
		httpSrv = &http.Server{
			Addr:              httpListen,
			Handler:           h2c.NewHandler(handler, h2s),
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       2 * time.Minute,
		}
		logger.Info("listening HTTP/h2c",
			"addr", httpListen,
			"version", version,
			"commit", commit,
		)
		go func() {
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("http serve: %w", err)
			}
		}()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		logger.Info("received shutdown signal; draining /readyz", "signal", sig.String())
		handler.SetDraining(true)
		if delay := envDuration("PKG_DRAIN_DELAY", 5*time.Second); delay > 0 {
			time.Sleep(delay)
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if httpSrv != nil {
			_ = httpSrv.Shutdown(shutdownCtx)
		}
		if zapSrv != nil {
			_ = zapSrv.Close()
		}
		logger.Info("pkg server stopped cleanly")
		return nil
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func splitCSV(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}
