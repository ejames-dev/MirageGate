// Command miragegate runs MirageGate's zero-LLM L7 reverse proxy, interactive
// handoff attribution demo, cryptographic breadcrumb inspector, and benchmark suite.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/demo"
	"github.com/ejames-dev/MirageGate/internal/proxy"
	"github.com/ejames-dev/MirageGate/internal/report"
	"github.com/ejames-dev/MirageGate/internal/schema"
	"github.com/ejames-dev/MirageGate/internal/session"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "demo":
		err = runDemo(os.Args[2:])
	case "inspect":
		err = runInspect(os.Args[2:])
	case "bench":
		err = runBench(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("miragegate v%s (zero-dependency Go L7 active-deception & handoff attribution proxy)\n", version)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`MirageGate — Zero-LLM Cost-Asymmetry Tarpit & Cryptographic Human-Handoff Attribution Proxy

Usage:
  miragegate <command> [flags]

Commands:
  serve     Run the L7 reverse proxy and loopback live Admin Web Console
  demo      Run the self-contained 3-actor agent-to-human handoff attribution demo
  inspect   Verify and decode any watermarked shadow route, API key, Honey-JWT, tenant scope, or cursor
  bench     Run the reproducible 4-cohort cost-asymmetry & attribution recall benchmark
  version   Print version information

Examples:
  miragegate demo --turns 36 --ecs-out out/alerts.jsonl --html out/handoff_report.html
  miragegate serve --config examples/miragegate.yaml
  MIRAGEGATE_SECRET="..." miragegate inspect mg_live_<token>
  miragegate bench --sessions 10 --turns 30
`)
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to YAML or JSON config file (uses built-in defaults if omitted)")
	proxyListen := fs.String("proxy-listen", "", "Override server.proxy_listen address")
	adminListen := fs.String("admin-listen", "", "Override server.admin_listen address (keep loopback in prod)")
	upstream := fs.String("upstream", "", "Override server.upstream URL")
	ecsOut := fs.String("ecs-out", "", "Optional path to append Elastic Common Schema JSONL handoff alerts")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := config.Default()
	if *cfgPath != "" {
		loaded, err := config.LoadFile(*cfgPath)
		if err != nil {
			return err
		}
		cfg = loaded
	}
	if *proxyListen != "" {
		cfg.Server.ProxyListen = *proxyListen
	}
	if *adminListen != "" {
		cfg.Server.AdminListen = *adminListen
	}
	if *upstream != "" {
		cfg.Server.Upstream = *upstream
	}
	if *ecsOut != "" {
		cfg.Telemetry.ECSOutputPath = *ecsOut
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	secret, ephemeral, err := cfg.ResolveSecret()
	if err != nil {
		return err
	}
	if ephemeral {
		logger.Warn("using auto-generated ephemeral secret; set MIRAGEGATE_SECRET (>=32 random bytes) in production for stateless cross-restart breadcrumb verification")
	} else if len(secret) < 32 {
		logger.Warn("configured master secret is shorter than 32 bytes; consider using >=32 random bytes")
	}

	codec, err := watermark.NewCodec(secret, watermark.Options{
		APIKeyPrefix: cfg.Crypto.APIKeyPrefix,
		JWTIssuer:    cfg.Crypto.JWTIssuer,
		JWTAudience:  cfg.Crypto.JWTAudience,
	})
	if err != nil {
		return err
	}

	var model *schema.APIModel
	if cfg.Schema.OpenAPIPath != "" {
		m, err := schema.LoadOpenAPI(cfg.Schema.OpenAPIPath, cfg.Schema.InternalDomain)
		if err != nil {
			logger.Warn("failed to load OpenAPI spec; falling back to default API model", "path", cfg.Schema.OpenAPIPath, "error", err)
			model = schema.DefaultModel(cfg.Schema.InternalDomain)
		} else {
			model = m
		}
	} else {
		model = schema.DefaultModel(cfg.Schema.InternalDomain)
	}

	store := session.NewStore(cfg.Labyrinth, cfg.Telemetry.MaxEventsInMemory)
	var ecsWriter *report.ECSWriter
	if cfg.Telemetry.ECSOutputPath != "" {
		w, err := report.NewECSWriter(cfg.Telemetry.ECSOutputPath)
		if err != nil {
			return fmt.Errorf("init ecs writer: %w", err)
		}
		ecsWriter = w
		defer func() { _ = ecsWriter.Close() }()
		store.OnHandoffAlert(func(a session.HandoffAlert) {
			if err := ecsWriter.WriteAlert(a); err != nil {
				logger.Error("failed to write ECS alert", "error", err)
			}
		})
	}
	store.OnHandoffAlert(func(a session.HandoffAlert) {
		logger.Warn("HANDOFF ATTRIBUTION ALERT",
			"alert_id", a.AlertID,
			"origin_session", a.OriginSessionHex,
			"origin_ip", a.OriginIP,
			"handoff_ip", a.HandoffIP,
			"breadcrumb_kind", a.BreadcrumbKind,
			"time_to_handoff_sec", a.TimeToHandoffSec,
		)
	})

	proxyHandler, err := proxy.New(cfg, codec, model, store, proxy.Options{})
	if err != nil {
		return err
	}

	proxySrv := &http.Server{
		Addr:              cfg.Server.ProxyListen,
		Handler:           proxyHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       cfg.Server.ReadTimeout(),
		WriteTimeout:      cfg.Server.WriteTimeout(),
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	var adminSrv *http.Server
	if cfg.Server.AdminListen != "" {
		if !isLoopbackListenAddr(cfg.Server.AdminListen) {
			logger.Warn("admin_listen is NOT bound to loopback; the unauthenticated console enforces loopback Host checks and should stay on 127.0.0.1", "addr", cfg.Server.AdminListen)
		}
		adminSrv = &http.Server{
			Addr:              cfg.Server.AdminListen,
			Handler:           report.NewConsoleHandler(store, codec),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go func() {
		logger.Info("MirageGate L7 proxy listening", "addr", cfg.Server.ProxyListen, "upstream", cfg.Server.Upstream, "schema", model.Title)
		if err := proxySrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("proxy server: %w", err)
		}
	}()
	if adminSrv != nil {
		go func() {
			logger.Info("MirageGate Admin Web Console listening", "url", "http://"+cfg.Server.AdminListen)
			if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("admin server: %w", err)
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("shutting down MirageGate...")
	case err := <-errCh:
		runErr = err
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(shutCtx)
	if adminSrv != nil {
		_ = adminSrv.Shutdown(shutCtx)
	}
	return runErr
}

func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	turns := fs.Int("turns", 36, "Number of autonomous offensive agent recon turns")
	openapi := fs.String("openapi", "", "Optional OpenAPI 3.x YAML/JSON spec path")
	ecsOut := fs.String("ecs-out", "", "Optional path to write Elastic Common Schema JSONL alerts")
	htmlOut := fs.String("html", "", "Optional path to write standalone dark-mode HTML incident report")
	keepAlive := fs.Bool("keep-alive", false, "Keep live Admin Web Console open after demo completes")
	adminListen := fs.String("admin-listen", "127.0.0.1:8081", "Admin Web Console bind address when --keep-alive is set")
	secret := fs.String("secret", "", "Optional demo master secret (defaults to reproducible demo secret)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	_, err := demo.Run(ctx, demo.Options{
		AgentTurns:  *turns,
		OpenAPIPath: *openapi,
		ECSOutPath:  *ecsOut,
		HTMLOutPath: *htmlOut,
		KeepAlive:   *keepAlive,
		AdminListen: *adminListen,
		Secret:      *secret,
		Output:      os.Stdout,
	})
	return err
}

func runInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Optional MirageGate config file")
	secretFile := fs.String("secret-file", "", "Read master secret from file (recommended over --secret)")
	secretFlag := fs.String("secret", "", "Master secret (prefer MIRAGEGATE_SECRET env var or --secret-file to avoid process-list exposure)")
	apiPrefix := fs.String("api-key-prefix", "", "Override API key prefix used when minting keys")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: miragegate inspect [flags] <artifact>")
	}
	artifact := fs.Arg(0)

	cfg := config.Default()
	if *cfgPath != "" {
		loaded, err := config.LoadFile(*cfgPath)
		if err != nil {
			return err
		}
		cfg = loaded
	}
	if *apiPrefix != "" {
		cfg.Crypto.APIKeyPrefix = *apiPrefix
	}
	if *secretFile != "" {
		raw, err := os.ReadFile(*secretFile)
		if err != nil {
			return fmt.Errorf("read secret file: %w", err)
		}
		cfg.Crypto.Secret = strings.TrimSpace(string(raw))
		cfg.Crypto.SecretEnv = ""
	} else if *secretFlag != "" {
		fmt.Fprintln(os.Stderr, "warning: passing --secret on the command line may expose the key in process listings; prefer MIRAGEGATE_SECRET or --secret-file")
		cfg.Crypto.Secret = *secretFlag
		cfg.Crypto.SecretEnv = ""
	}
	secret, ephemeral, err := cfg.ResolveSecret()
	if err != nil {
		return err
	}
	if ephemeral {
		return errors.New("no secret provided: set MIRAGEGATE_SECRET or pass --secret-file")
	}

	codec, err := watermark.NewCodec(secret, watermark.Options{
		APIKeyPrefix: cfg.Crypto.APIKeyPrefix,
		JWTIssuer:    cfg.Crypto.JWTIssuer,
		JWTAudience:  cfg.Crypto.JWTAudience,
	})
	if err != nil {
		return err
	}
	b, err := codec.VerifyAny(artifact)
	if err != nil {
		return fmt.Errorf("artifact verification failed: %w", err)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(b)
	}

	fmt.Println("MirageGate Cryptographic Breadcrumb — VERIFIED (HMAC-SHA256 OK)")
	fmt.Printf("  Kind           : %s\n", b.KindName)
	fmt.Printf("  Origin Session : %s\n", b.SessionHex)
	fmt.Printf("  Issued At      : %s\n", b.IssuedAt.Format(time.RFC3339))
	fmt.Printf("  Labyrinth Depth: %d\n", b.Depth)
	fmt.Printf("  Trigger Flags  : %v\n", b.FlagNames)
	fmt.Printf("  Raw Token      : %s\n", b.Token)
	return nil
}

func runBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	sessions := fs.Int("sessions", 10, "Sessions per traffic cohort")
	turns := fs.Int("turns", 30, "Turns per autonomous recon agent session")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, err := demo.RunBenchmark(demo.BenchOptions{
		SessionsPerClass: *sessions,
		AgentTurns:       *turns,
		Output:           os.Stdout,
	})
	return err
}
