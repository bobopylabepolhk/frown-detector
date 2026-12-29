package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"frown-detector/tls-ingress/internal/asn"
	"frown-detector/tls-ingress/internal/config"
	"frown-detector/tls-ingress/internal/proxy"
	"frown-detector/tls-ingress/internal/verifiedbot"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.LoadFromEnv()
	if err != nil {
		logger.Error("invalid_config", "error", err.Error())
		os.Exit(1)
	}

	var classifier asn.Classifier = asn.NewLocalClassifier(nil)
	if cfg.GeoMMDBPath != "" {
		mmdb, err := asn.LoadMMDB(cfg.GeoMMDBPath)
		if err != nil {
			logger.Error("geo_mmdb_load_failed", "path", cfg.GeoMMDBPath, "error", err.Error())
			os.Exit(1)
		}
		classifier = mmdb
		logger.Info("geo_mmdb_loaded", "path", cfg.GeoMMDBPath)
	}
	vbVerifier := verifiedbot.New(verifiedbot.Options{
		EnableFCrDNS:  cfg.VerifiedBotEnableFCrDNS,
		FCrDNSTimeout: cfg.VerifiedBotFCrDNSTimeout,
		CacheHMACKey:  []byte(cfg.DailyIPSalt),
	})
	if cfg.VerifiedBotCIDRsPath != "" {
		if err := vbVerifier.LoadCIDRFile(cfg.VerifiedBotCIDRsPath); err != nil {
			logger.Error("verified_bot_cidrs_load_failed", "path", cfg.VerifiedBotCIDRsPath, "error", err.Error())
			os.Exit(1)
		}
		logger.Info("verified_bot_cidrs_loaded", "path", cfg.VerifiedBotCIDRsPath, "prefix_count", vbVerifier.CIDRPrefixCount())
	}

	srv := proxy.NewServer(cfg, classifier, logger)
	srv.SetVerifiedBotVerifier(vbVerifier)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("tls_ingress_starting",
			"listen_addr", cfg.ListenAddr,
			"upstream_scheme", cfg.UpstreamURL.Scheme,
			"upstream_host", cfg.UpstreamURL.Host,
			"allowed_cname_count", len(cfg.AllowedCNAMEHosts),
			"ech_enabled", false,
			"pass_transient_ip", cfg.PassTransientIP,
			"verified_bot_fcrdns", cfg.VerifiedBotEnableFCrDNS,
		)
		errCh <- srv.ListenAndServe(ctx)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("tls_ingress_failed", "error", err.Error())
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("tls_ingress_shutting_down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("tls_ingress_shutdown_error", "error", err.Error())
			os.Exit(1)
		}
		logger.Info("tls_ingress_stopped")
	}
}
