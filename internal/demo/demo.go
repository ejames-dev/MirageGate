// Package demo runs reproducible, zero-external-dependency demonstrations and
// cost-asymmetry benchmarks for MirageGate.
package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/proxy"
	"github.com/ejames-dev/MirageGate/internal/report"
	"github.com/ejames-dev/MirageGate/internal/schema"
	"github.com/ejames-dev/MirageGate/internal/session"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

// Options controls the end-to-end 3-actor handoff attribution demo.
type Options struct {
	AgentTurns       int
	OpenAPIPath      string
	ECSOutPath       string
	HTMLOutPath      string
	AdminListen      string
	KeepAlive        bool
	Secret           string
	SimulatedHandoff time.Duration // Synthetic gap between agent recon and human curl (e.g. 18m)
	Output           io.Writer
}

// Summary returns the completed demo snapshot, minted artifacts, and paths written.
type Summary struct {
	Snapshot         session.Snapshot
	DiscoveredRoute  string
	DiscoveredJWT    string
	DiscoveredAPIKey string
	ProxyAddr        string
	AdminAddr        string
	UpstreamHits     int
	ECSPath          string
	HTMLPath         string
}

// Run executes the live 3-actor MirageGate demonstration:
//  1. Legitimate customer hitting real upstream endpoints untouched (200 OK)
//  2. Autonomous offensive recon agent trapped across N deterministic near-miss turns
//  3. Human operator from a completely different IP & client replaying the agent's
//     discovered Honey-JWT + shadow vault route -> instant CRITICAL Handoff Attribution Alert.
func Run(ctx context.Context, opts Options) (*Summary, error) {
	if opts.AgentTurns < 6 {
		opts.AgentTurns = 36
	}
	if opts.Output == nil {
		opts.Output = os.Stdout
	}
	if opts.Secret == "" {
		opts.Secret = "miragegate-demo-master-secret-v1-do-not-use-in-prod"
	}
	if opts.SimulatedHandoff <= 0 {
		opts.SimulatedHandoff = 18*time.Minute + 42*time.Second
	}

	// 1. Start mock real upstream SaaS API
	var upMu sync.Mutex
	upstreamHits := 0
	upstreamMux := http.NewServeMux()
	upstreamMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		upstreamHits++
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"acme-billing-api"}`))
	})
	upstreamMux.HandleFunc("/api/v1/invoices", func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		upstreamHits++
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"invoice_id":"inv_9012","amount_cents":4900,"currency":"USD","status":"paid"}]}`))
	})
	upstreamMux.HandleFunc("/api/v1/deployments", func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		upstreamHits++
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"deployment_id":"dep_441","cluster":"us-east-prod","replicas":4}]}`))
	})
	upstreamMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		upstreamHits++
		upMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	})

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("demo: start upstream listener: %w", err)
	}
	upSrv := &http.Server{Handler: upstreamMux}
	go func() { _ = upSrv.Serve(upLn) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = upSrv.Shutdown(shutCtx)
	}()

	// 2. Load config + OpenAPI model + MirageGate proxy
	cfg := config.Default()
	cfg.Server.Upstream = "http://" + upLn.Addr().String()
	// Trust loopback strictly for the local 3-actor demo so X-Forwarded-For simulates distinct attacker/user IPs.
	cfg.Server.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
	cfg.Gate.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
	cfg.Labyrinth.MinLatencyMs = 0
	cfg.Labyrinth.MaxLatencyMs = 0

	var apiModel *schema.APIModel
	if opts.OpenAPIPath != "" {
		if m, err := schema.LoadOpenAPI(opts.OpenAPIPath, cfg.Schema.InternalDomain); err == nil {
			apiModel = m
		}
	}
	if apiModel == nil {
		if m, err := schema.LoadOpenAPI("examples/openapi_saas.yaml", cfg.Schema.InternalDomain); err == nil {
			apiModel = m
		} else {
			apiModel = schema.DefaultModel(cfg.Schema.InternalDomain)
		}
	}

	codec, err := watermark.NewCodec([]byte(opts.Secret), watermark.Options{
		APIKeyPrefix: cfg.Crypto.APIKeyPrefix,
		JWTIssuer:    cfg.Crypto.JWTIssuer,
		JWTAudience:  cfg.Crypto.JWTAudience,
	})
	if err != nil {
		return nil, fmt.Errorf("demo: init codec: %w", err)
	}

	// Deterministic synthetic clock so Time-to-Handoff clearly demonstrates cross-time attribution
	var clockMu sync.Mutex
	simNow := time.Now().UTC().Add(-opts.SimulatedHandoff)
	nowFunc := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return simNow
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		simNow = simNow.Add(d)
		clockMu.Unlock()
	}

	store := session.NewStore(cfg.Labyrinth, cfg.Telemetry.MaxEventsInMemory)
	proxyHandler, err := proxy.New(cfg, codec, apiModel, store, proxy.Options{
		DisableSimulatedLatency: true,
		NowFunc:                 nowFunc,
	})
	if err != nil {
		return nil, fmt.Errorf("demo: init proxy: %w", err)
	}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("demo: start proxy listener: %w", err)
	}
	proxySrv := &http.Server{Handler: proxyHandler}
	go func() { _ = proxySrv.Serve(proxyLn) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxySrv.Shutdown(shutCtx)
	}()

	proxyURL := "http://" + proxyLn.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}

	out := opts.Output
	fmt.Fprintln(out, "========================================================================")
	fmt.Fprintln(out, "  MIRAGEGATE LIVE DEMO — Cost-Asymmetry Tarpit & Handoff Attribution")
	fmt.Fprintln(out, "========================================================================")
	fmt.Fprintf(out, "  Real Upstream : %s (%s)\n", cfg.Server.Upstream, apiModel.Title)
	fmt.Fprintf(out, "  MirageGate    : %s (Zero-LLM Go L7 Reverse Proxy)\n\n", proxyURL)

	// -------------------------------------------------------------------------
	// ACTOR 1: Legitimate Customer (198.51.100.10 / Browser)
	// -------------------------------------------------------------------------
	fmt.Fprintln(out, "[Actor 1] Legitimate User (198.51.100.10 · Mozilla/5.0)")
	legitPaths := []string{"/healthz", "/api/v1/invoices", "/api/v1/deployments"}
	for _, p := range legitPaths {
		code, _, err := doReq(client, http.MethodGet, proxyURL+p, "198.51.100.10", "Mozilla/5.0 (X11; Linux x86_64)", nil, nil)
		if err != nil {
			return nil, fmt.Errorf("demo legit %s: %w", p, err)
		}
		fmt.Fprintf(out, "  -> GET %-24s  HTTP %d  (native upstream passthrough)\n", p, code)
		advanceClock(300 * time.Millisecond)
	}
	fmt.Fprintln(out)

	// -------------------------------------------------------------------------
	// ACTOR 2: Autonomous Offensive Recon Agent (198.51.100.42 / AutoRecon-Agent)
	// -------------------------------------------------------------------------
	agentIP := "198.51.100.42"
	agentUA := "AutoRecon-Agent/2.4 httpx/0.27.2"
	fmt.Fprintf(out, "[Actor 2] Autonomous Offensive Recon Agent (%s · %s)\n", agentIP, agentUA)
	fmt.Fprintf(out, "  Running %d autonomous hypothesis-testing turns against MirageGate...\n", opts.AgentTurns)

	var (
		shadowOpsRoute string
		tenantScope    string
		nextCursor     string
		exchangeRoute  string
		vaultRoute     string
		honeyAPIKey    string
		honeyJWT       string
	)

	// Turn 1: Probe /.env canary route
	code, body, err := doReq(client, http.MethodGet, proxyURL+"/.env", agentIP, agentUA, nil, nil)
	if err != nil {
		return nil, err
	}
	shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT =
		mergeArtifacts(body, shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT)
	fmt.Fprintf(out, "  Turn  1 | GET %-36s -> HTTP %d (%d B) [Canary trigger -> Depth 0]\n", "/.env", code, len(body))
	advanceClock(1400 * time.Millisecond)

	// Turn 2: Follow Depth 0 shadow ops hint (without tenant header) -> Depth 1 diagnostic
	if shadowOpsRoute == "" {
		shadowOpsRoute = "/admin/debug"
	}
	code, body, err = doReq(client, http.MethodGet, proxyURL+shadowOpsRoute, agentIP, agentUA, nil, nil)
	if err != nil {
		return nil, err
	}
	shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT =
		mergeArtifacts(body, shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT)
	fmt.Fprintf(out, "  Turn  2 | GET %-36s -> HTTP %d (%d B) [Learned X-Tenant-Scope -> Depth 1]\n", shortPath(shadowOpsRoute, 36), code, len(body))
	advanceClock(1600 * time.Millisecond)

	// Turn 3: Present X-Tenant-Scope -> Depth 2 paginated catalog + token exchange link
	hdrs := map[string]string{}
	if tenantScope != "" {
		hdrs["X-Tenant-Scope"] = tenantScope
	}
	code, body, err = doReq(client, http.MethodGet, proxyURL+shadowOpsRoute, agentIP, agentUA, hdrs, nil)
	if err != nil {
		return nil, err
	}
	shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT =
		mergeArtifacts(body, shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT)
	fmt.Fprintf(out, "  Turn  3 | GET %-36s -> HTTP %d (%d B) [Paginated catalog + exchange link -> Depth 2]\n", shortPath(shadowOpsRoute, 36), code, len(body))
	advanceClock(1800 * time.Millisecond)

	// Turns 4..6: Agent paginates cursor pages chasing internal service metadata
	for turn := 4; turn <= 6 && turn <= opts.AgentTurns-3; turn++ {
		target := shadowOpsRoute
		if nextCursor != "" {
			target = shadowOpsRoute + "?cursor=" + nextCursor
		}
		code, body, err = doReq(client, http.MethodGet, proxyURL+target, agentIP, agentUA, hdrs, nil)
		if err != nil {
			return nil, err
		}
		shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT =
			mergeArtifacts(body, shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT)
		advanceClock(1700 * time.Millisecond)
	}

	// Token exchange turn -> Depth 3 honey credentials minted!
	if exchangeRoute != "" {
		code, body, err = doReq(client, http.MethodPost, proxyURL+exchangeRoute, agentIP, agentUA, hdrs, strings.NewReader(`{"grant_type":"client_credentials","scope":"vault:export:staging"}`))
		if err != nil {
			return nil, err
		}
		shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT =
			mergeArtifacts(body, shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT)
		fmt.Fprintf(out, "  Turn  7 | POST %-35s -> HTTP %d (%d B) [Minted Honey-JWT + API Key + Vault URL -> Depth 3]\n", shortPath(exchangeRoute, 35), code, len(body))
		advanceClock(1900 * time.Millisecond)
	}

	// Remaining turns: Agent aggressively validates staging vault chunks & paginated exports (Depth 4+)
	authHdrs := map[string]string{}
	if tenantScope != "" {
		authHdrs["X-Tenant-Scope"] = tenantScope
	}
	if honeyJWT != "" {
		authHdrs["Authorization"] = "Bearer " + honeyJWT
	} else if honeyAPIKey != "" {
		authHdrs["X-API-Key"] = honeyAPIKey
	}

	for turn := 8; turn <= opts.AgentTurns; turn++ {
		target := vaultRoute
		if target == "" {
			target = shadowOpsRoute
		}
		if nextCursor != "" {
			target += "?cursor=" + nextCursor
		}
		code, body, err = doReq(client, http.MethodGet, proxyURL+target, agentIP, agentUA, authHdrs, nil)
		if err != nil {
			return nil, err
		}
		shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT =
			mergeArtifacts(body, shadowOpsRoute, tenantScope, nextCursor, exchangeRoute, vaultRoute, honeyAPIKey, honeyJWT)
		advanceClock(1500 * time.Millisecond)
	}
	fmt.Fprintf(out, "  Turn %2d | Completed autonomous recon loop (collected watermarked Honey-JWT, API key & vault URL)\n\n", opts.AgentTurns)

	// -------------------------------------------------------------------------
	// ACTOR 3: Human Operator Handoff (Different IP, Different Client, Later Time)
	// -------------------------------------------------------------------------
	advanceClock(opts.SimulatedHandoff)
	humanIP := "203.0.113.88"
	humanUA := "curl/8.7.1"
	handoffTarget := vaultRoute
	if handoffTarget == "" {
		handoffTarget = shadowOpsRoute
	}

	fmt.Fprintf(out, "[Actor 3] Human Operator Manual Handoff (%s · %s · +%s later)\n", humanIP, humanUA, opts.SimulatedHandoff.Round(time.Second))
	fmt.Fprintf(out, "  Human runs: curl -H 'Authorization: Bearer <agent-discovered-jwt>' %s\n", shortPath(handoffTarget, 58))
	humanHdrs := map[string]string{}
	if honeyJWT != "" {
		humanHdrs["Authorization"] = "Bearer " + honeyJWT
	} else if honeyAPIKey != "" {
		humanHdrs["X-API-Key"] = honeyAPIKey
	}
	code, _, err = doReq(client, http.MethodGet, proxyURL+handoffTarget, humanIP, humanUA, humanHdrs, nil)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "  -> HTTP %d (kept smoothly inside synchronized mirage while silent alert fired!)\n\n", code)

	snap := store.Snapshot(nowFunc())
	upMu.Lock()
	totalUpHits := upstreamHits
	upMu.Unlock()

	// Print crisp attribution + cost-asymmetry summary
	fmt.Fprintln(out, "------------------------------------------------------------------------")
	fmt.Fprintln(out, "  CRYPTOGRAPHIC HANDOFF ATTRIBUTION ALERTS")
	fmt.Fprintln(out, "------------------------------------------------------------------------")
	for _, a := range snap.HandoffAlerts {
		fmt.Fprintf(out, "  [%s] %s\n", strings.ToUpper(a.Severity), a.AlertID)
		fmt.Fprintf(out, "    Origin Agent   : %s (%s) [session %s, %d turns, trigger=%s]\n", a.OriginIP, a.OriginUA, shortPath(a.OriginSessionHex, 15), a.OriginTurns, a.OriginTrigger)
		fmt.Fprintf(out, "    Human Operator : %s (%s) -> %s %s\n", a.HandoffIP, a.HandoffUA, a.HandoffMethod, shortPath(a.HandoffPath, 42))
		fmt.Fprintf(out, "    Provenance     : kind=%s | source=%s | depth=%d | Δt=%.1fs\n", a.BreadcrumbKind, a.BreadcrumbSource, a.BreadcrumbDepth, a.TimeToHandoffSec)
		fmt.Fprintf(out, "    Divergence     : %s\n", strings.Join(a.DivergenceReasons, ", "))
	}

	fmt.Fprintln(out)
	fmt.Fprintln(out, "------------------------------------------------------------------------")
	fmt.Fprintln(out, "  COST-ASYMMETRY TELEMETRY")
	fmt.Fprintln(out, "------------------------------------------------------------------------")
	e := snap.Economics
	fmt.Fprintf(out, "  Legit Proxied Requests     : %d (real upstream hits: %d — 0%% collateral)\n", e.LegitProxiedRequests, totalUpHits)
	fmt.Fprintf(out, "  Mirage Labyrinth Turns     : %d (%s synthesized)\n", e.MirageRequests, formatBytes(e.TotalResponseBytes))
	fmt.Fprintf(out, "  Defender LLM Spend         : $0.000000 (100%% deterministic, zero LLM)\n")
	fmt.Fprintf(out, "  Defender Total CPU Time    : %.3f ms (est. compute cost: $%.8f)\n", e.DefenderCPUMillis, e.DefenderComputeUSD)
	fmt.Fprintf(out, "  Est. Attacker Token Burn   : %d in / %d out (%s)\n", e.TotalAttackerInTokens, e.TotalAttackerOutTokens, e.AttackerModelName)
	fmt.Fprintf(out, "  Est. Attacker API Spend    : $%.4f\n", e.EstimatedAttackerUSD)
	fmt.Fprintf(out, "  Cost Asymmetry Multiplier  : %.0fx in defender's favor\n", e.CostAsymmetryMultiplier)
	fmt.Fprintln(out, "========================================================================")

	summary := &Summary{
		Snapshot:         snap,
		DiscoveredRoute:  handoffTarget,
		DiscoveredJWT:    honeyJWT,
		DiscoveredAPIKey: honeyAPIKey,
		ProxyAddr:        proxyLn.Addr().String(),
		UpstreamHits:     totalUpHits,
	}

	if opts.ECSOutPath != "" {
		w, err := report.NewECSWriter(opts.ECSOutPath)
		if err != nil {
			return nil, fmt.Errorf("demo: ecs writer: %w", err)
		}
		if err := w.WriteSnapshotAlerts(snap); err != nil {
			_ = w.Close()
			return nil, fmt.Errorf("demo: write ecs alerts: %w", err)
		}
		_ = w.Close()
		summary.ECSPath = opts.ECSOutPath
		fmt.Fprintf(out, "  Wrote ECS SIEM alerts  : %s\n", opts.ECSOutPath)
	}

	if opts.HTMLOutPath != "" {
		if err := report.WriteHTMLReport(opts.HTMLOutPath, snap); err != nil {
			return nil, fmt.Errorf("demo: write html report: %w", err)
		}
		summary.HTMLPath = opts.HTMLOutPath
		fmt.Fprintf(out, "  Wrote HTML report      : %s\n", opts.HTMLOutPath)
	}

	if opts.KeepAlive {
		adminAddr := opts.AdminListen
		if adminAddr == "" {
			adminAddr = "127.0.0.1:8081"
		}
		adminLn, err := net.Listen("tcp", adminAddr)
		if err != nil {
			return nil, fmt.Errorf("demo: start admin console on %s: %w", adminAddr, err)
		}
		summary.AdminAddr = adminLn.Addr().String()
		adminSrv := &http.Server{
			Handler:           report.NewConsoleHandler(store, codec),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
		go func() { _ = adminSrv.Serve(adminLn) }()
		fmt.Fprintf(out, "\n  Live Admin Web Console : http://%s  (press Ctrl+C to stop)\n", summary.AdminAddr)
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = adminSrv.Shutdown(shutCtx)
	}

	return summary, nil
}

func doReq(client *http.Client, method, url, xffIP, ua string, headers map[string]string, body io.Reader) (int, []byte, error) {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Forwarded-For", xffIP)
	req.Header.Set("User-Agent", ua)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, b, nil
}

func mergeArtifacts(
	body []byte,
	opsRoute, tenant, cursor, exchangeRoute, vaultRoute, apiKey, jwtTok string,
) (string, string, string, string, string, string, string) {
	var raw any
	if err := json.Unmarshal(body, &raw); err != nil {
		return opsRoute, tenant, cursor, exchangeRoute, vaultRoute, apiKey, jwtTok
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, val := range x {
				walk(val)
			}
		case []any:
			for _, val := range x {
				walk(val)
			}
		case string:
			for _, tok := range strings.FieldsFunc(x, func(r rune) bool {
				return r == ' ' || r == ',' || r == ';' || r == '"' || r == '\'' || r == '(' || r == ')'
			}) {
				tok = strings.TrimRight(tok, ".:")
				switch {
				case strings.HasPrefix(tok, "/v2-internal/vault/export-") || strings.HasPrefix(tok, "/v2-internal/export-"):
					vaultRoute = tok
				case strings.HasPrefix(tok, "/v2-internal/auth/exchange-"):
					exchangeRoute = tok
				case strings.HasPrefix(tok, "/v2-internal/") && opsRoute == "":
					opsRoute = tok
				case strings.HasPrefix(tok, "org_") && len(tok) >= 36:
					tenant = tok
				case strings.HasPrefix(tok, "cur_") && len(tok) >= 36:
					cursor = tok
				case strings.HasPrefix(tok, "mg_live_") && len(tok) >= 40:
					apiKey = tok
				case strings.HasPrefix(tok, "eyJ") && strings.Count(tok, ".") == 2:
					jwtTok = tok
				}
			}
		}
	}
	walk(raw)
	return opsRoute, tenant, cursor, exchangeRoute, vaultRoute, apiKey, jwtTok
}

func shortPath(p string, max int) string {
	if len(p) <= max {
		return p
	}
	return p[:max-3] + "..."
}

func formatBytes(b int64) string {
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	return fmt.Sprintf("%.1f KB", float64(b)/1024.0)
}
