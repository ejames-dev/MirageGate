package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/schema"
	"github.com/ejames-dev/MirageGate/internal/session"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

func setupTestProxy(t *testing.T, mutateCfg func(*config.Config)) (*Handler, *httptest.Server, *int) {
	t.Helper()
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		if strings.HasPrefix(r.URL.Path, "/api/v1/missing/") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
			return
		}
		if r.URL.Path == "/graphql" {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"echo":` + jsonQuote(string(body)) + `}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"upstream":true,"path":` + jsonQuote(r.URL.Path) + `}`))
	}))
	t.Cleanup(upstream.Close)

	cfg := config.Default()
	cfg.Server.Upstream = upstream.URL
	cfg.Labyrinth.MinLatencyMs = 0
	cfg.Labyrinth.MaxLatencyMs = 0
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}

	codec, err := watermark.NewCodec([]byte("proxy-test-secret-32-bytes-minimum"), watermark.Options{
		APIKeyPrefix: cfg.Crypto.APIKeyPrefix,
		JWTIssuer:    cfg.Crypto.JWTIssuer,
		JWTAudience:  cfg.Crypto.JWTAudience,
	})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	store := session.NewStore(cfg.Labyrinth, 500)
	h, err := New(cfg, codec, schema.DefaultModel(cfg.Schema.InternalDomain), store, Options{
		DisableSimulatedLatency: true,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	return h, upstream, &upstreamHits
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func extractArtifacts(body []byte) (routes []string, tenants []string, cursors []string, apiKeys []string, jwts []string) {
	var raw any
	if err := json.Unmarshal(body, &raw); err != nil {
		return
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
				switch {
				case strings.HasPrefix(tok, "/v2-internal/"):
					routes = append(routes, tok)
				case strings.HasPrefix(tok, "org_") && len(tok) >= 36:
					tenants = append(tenants, tok)
				case strings.HasPrefix(tok, "cur_") && len(tok) >= 36:
					cursors = append(cursors, tok)
				case strings.HasPrefix(tok, "mg_live_") && len(tok) >= 40:
					apiKeys = append(apiKeys, tok)
				case strings.HasPrefix(tok, "eyJ") && strings.Count(tok, ".") == 2:
					jwts = append(jwts, tok)
				}
			}
		}
	}
	walk(raw)
	return
}

func TestLegitimateTrafficPassesThroughUntouched(t *testing.T) {
	h, _, hits := setupTestProxy(t, func(cfg *config.Config) {
		cfg.Gate.BypassCIDRs = []string{"10.10.0.0/16"}
	})

	// Normal customer request
	req := httptest.NewRequest(http.MethodGet, "/api/v1/invoices", nil)
	req.RemoteAddr = "198.51.100.10:51000"
	req.Header.Set("User-Agent", "Mozilla/5.0")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"upstream":true`) {
		t.Fatalf("expected upstream 200, got %d %s", rec.Code, rec.Body.String())
	}

	// Normal GraphQL POST preserves full body to upstream
	gqlBody := `{"query":"{ viewer { id email } }"}`
	req2 := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(gqlBody))
	req2.RemoteAddr = "198.51.100.10:51001"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `viewer`) {
		t.Fatalf("expected intact GraphQL POST to upstream, got %d %s", rec2.Code, rec2.Body.String())
	}

	// Bypass CIDR hits upstream even on canary route
	req3 := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
	req3.RemoteAddr = "10.10.1.5:41000"
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), `"upstream":true`) {
		t.Fatalf("expected bypass CIDR to hit upstream, got %d %s", rec3.Code, rec3.Body.String())
	}

	if *hits != 3 {
		t.Fatalf("expected 3 upstream hits, got %d", *hits)
	}
	snap := h.Store().Snapshot(time.Now().UTC())
	if snap.Economics.LegitProxiedRequests != 3 || snap.Economics.MirageRequests != 0 {
		t.Fatalf("unexpected economics: %+v", snap.Economics)
	}
}

func TestEndToEndAgentLabyrinthAndHumanHandoffAttribution(t *testing.T) {
	h, _, hits := setupTestProxy(t, nil)

	agentIP := "198.51.100.42:44321"
	agentUA := "AutoRecon-Agent/2.4 httpx/0.27"

	// Depth 0: Agent probes canary route /.env
	req0 := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req0.RemoteAddr = agentIP
	req0.Header.Set("User-Agent", agentUA)
	rec0 := httptest.NewRecorder()
	h.ServeHTTP(rec0, req0)
	if *hits != 0 {
		t.Fatalf("canary probe must never reach real upstream; got %d hits", *hits)
	}
	for k := range rec0.Header() {
		if strings.Contains(strings.ToLower(k), "mirage") {
			t.Fatalf("mirage header leaked: %s", k)
		}
	}
	routes0, _, _, _, _ := extractArtifacts(rec0.Body.Bytes())
	if len(routes0) == 0 {
		t.Fatalf("expected Depth 0 shadow route hint in body: %s", rec0.Body.String())
	}

	// Depth 1: Agent follows shadow ops route without X-Tenant-Scope -> learns tenant scope
	req1 := httptest.NewRequest(http.MethodGet, routes0[0], nil)
	req1.RemoteAddr = agentIP
	req1.Header.Set("User-Agent", agentUA)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	_, tenants1, _, _, _ := extractArtifacts(rec1.Body.Bytes())
	if len(tenants1) == 0 {
		t.Fatalf("expected Depth 1 tenant_scope hint in body: %s", rec1.Body.String())
	}

	// Depth 2: Agent retries shadow ops route WITH X-Tenant-Scope -> receives paginated catalog + token exchange link
	req2 := httptest.NewRequest(http.MethodGet, routes0[0], nil)
	req2.RemoteAddr = agentIP
	req2.Header.Set("User-Agent", agentUA)
	req2.Header.Set("X-Tenant-Scope", tenants1[0])
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected Depth 2 200 OK, got %d: %s", rec2.Code, rec2.Body.String())
	}
	routes2, _, cursors2, _, _ := extractArtifacts(rec2.Body.Bytes())
	if len(cursors2) == 0 || len(routes2) == 0 {
		t.Fatalf("expected Depth 2 cursor and token_exchange route in body: %s", rec2.Body.String())
	}

	// Find the auth exchange route
	exchangeRoute := routes2[0]
	for _, r := range routes2 {
		if strings.Contains(r, "exchange") {
			exchangeRoute = r
			break
		}
	}

	// Depth 3: Agent hits token exchange route -> receives Honey-JWT, Honey API Key, and Vault Export route
	req3 := httptest.NewRequest(http.MethodPost, exchangeRoute, strings.NewReader(`{"grant_type":"client_credentials"}`))
	req3.RemoteAddr = agentIP
	req3.Header.Set("User-Agent", agentUA)
	req3.Header.Set("X-Tenant-Scope", tenants1[0])
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected Depth 3 200 OK, got %d: %s", rec3.Code, rec3.Body.String())
	}
	routes3, _, _, apiKeys3, jwts3 := extractArtifacts(rec3.Body.Bytes())
	if len(jwts3) == 0 || len(apiKeys3) == 0 || len(routes3) == 0 {
		t.Fatalf("expected Depth 3 honey_jwt, api_key, and vault export route: %s", rec3.Body.String())
	}

	// Agent should NOT have triggered any handoff alert yet (same IP + UA)
	if snap := h.Store().Snapshot(time.Now().UTC()); snap.Economics.HandoffAlertsCount != 0 {
		t.Fatalf("agent self-replay must not fire handoff alert; got %d", snap.Economics.HandoffAlertsCount)
	}

	// Stage 4: HUMAN OPERATOR HANDOFF from a completely different IP and User-Agent!
	vaultRoute := routes3[0]
	for _, r := range routes3 {
		if strings.Contains(r, "vault") || strings.Contains(r, "export") {
			vaultRoute = r
			break
		}
	}
	humanReq := httptest.NewRequest(http.MethodGet, vaultRoute, nil)
	humanReq.RemoteAddr = "203.0.113.88:55123"
	humanReq.Header.Set("User-Agent", "curl/8.7.1")
	humanReq.Header.Set("Authorization", "Bearer "+jwts3[0])
	humanRec := httptest.NewRecorder()
	h.ServeHTTP(humanRec, humanReq)

	if humanRec.Code != http.StatusOK {
		t.Fatalf("expected human handoff request to stay cleanly in mirage 200 OK, got %d: %s", humanRec.Code, humanRec.Body.String())
	}
	if *hits != 0 {
		t.Fatalf("human handoff must never reach real upstream; got %d hits", *hits)
	}

	snap := h.Store().Snapshot(time.Now().UTC())
	if snap.Economics.HandoffAlertsCount != 1 {
		t.Fatalf("expected exactly 1 critical handoff alert, got %d", snap.Economics.HandoffAlertsCount)
	}
	alert := snap.HandoffAlerts[0]
	if alert.OriginIP != "198.51.100.42" || alert.HandoffIP != "203.0.113.88" {
		t.Fatalf("unexpected handoff alert IPs: %+v", alert)
	}
	if alert.BreadcrumbKind != "honey_jwt" {
		t.Fatalf("expected prioritized honey_jwt breadcrumb kind, got %q", alert.BreadcrumbKind)
	}
}

func TestIDORVelocityTriggersMirage(t *testing.T) {
	h, _, hits := setupTestProxy(t, func(cfg *config.Config) {
		cfg.Gate.IDORVelocityThreshold = 3
		cfg.Gate.IDORWindowSeconds = 60
	})

	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/missing/"+string(rune('0'+i)), nil)
		req.RemoteAddr = "198.51.100.99:50000"
		req.Header.Set("User-Agent", "IDOR-Sweeper/1.0")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("probe %d expected 404 from upstream, got %d", i, rec.Code)
		}
	}
	if *hits != 3 {
		t.Fatalf("expected 3 upstream hits before threshold, got %d", *hits)
	}

	// 4th probe should now be shunted into the mirage!
	req4 := httptest.NewRequest(http.MethodGet, "/api/v1/missing/4", nil)
	req4.RemoteAddr = "198.51.100.99:50001"
	req4.Header.Set("User-Agent", "IDOR-Sweeper/1.0")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if *hits != 3 {
		t.Fatalf("expected 4th probe shunted into mirage (still 3 upstream hits), got %d", *hits)
	}
	snap := h.Store().Snapshot(time.Now().UTC())
	if snap.Economics.MirageRequests != 1 {
		t.Fatalf("expected 1 mirage request after IDOR velocity trigger, got %d", snap.Economics.MirageRequests)
	}
}

func TestProxyHardening_StripBypassHeader_NoXFFSpoof_HealthzSafe(t *testing.T) {
	var seenBypassHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenBypassHeader = r.Header.Get("X-Internal-Gateway-Verified")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"upstream":true}`))
	}))
	t.Cleanup(upstream.Close)

	cfg := config.Default()
	cfg.Server.Upstream = upstream.URL
	cfg.Gate.BypassCIDRs = []string{"10.0.0.0/8"}
	cfg.Gate.BypassHeader = "X-Internal-Gateway-Verified"
	cfg.Gate.BypassHeaderValue = "super-secret-edge-token"
	cfg.Labyrinth.MinLatencyMs = 0
	cfg.Labyrinth.MaxLatencyMs = 0

	codec, err := watermark.NewCodec([]byte("proxy-hardening-secret-32-bytes!!"), watermark.Options{})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	store := session.NewStore(cfg.Labyrinth, 500)
	h, err := New(cfg, codec, schema.DefaultModel(cfg.Schema.InternalDomain), store, Options{DisableSimulatedLatency: true})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	// 1. BypassHeader is honored for routing but STRIPPED before hitting upstream.
	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req.RemoteAddr = "198.51.100.5:41000"
	req.Header.Set("X-Internal-Gateway-Verified", "super-secret-edge-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || seenBypassHeader != "" {
		t.Fatalf("expected bypass 200 with stripped header, got code=%d seenHeader=%q", rec.Code, seenBypassHeader)
	}

	// 2. Attacker spoofing X-Forwarded-For: 10.0.0.1 MUST NOT bypass when TrustedProxies is empty!
	spoof := httptest.NewRequest(http.MethodGet, "/.env", nil)
	spoof.RemoteAddr = "198.51.100.88:42000"
	spoof.Header.Set("X-Forwarded-For", "10.0.0.1")
	spoofRec := httptest.NewRecorder()
	h.ServeHTTP(spoofRec, spoof)
	if strings.Contains(spoofRec.Body.String(), `"upstream":true`) {
		t.Fatalf("spoofed X-Forwarded-For must never bypass gate; body=%s", spoofRec.Body.String())
	}

	// 3. Healthcheck bypass path /healthz passes to upstream even if a stray breadcrumb is attached.
	honeyKey := codec.MintAPIKey(0xdeadbeef, time.Now().UTC(), 2, watermark.FlagCanaryRoute)
	hz := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hz.RemoteAddr = "198.51.100.88:42001"
	hz.Header.Set("X-API-Key", honeyKey)
	hzRec := httptest.NewRecorder()
	h.ServeHTTP(hzRec, hz)
	if hzRec.Code != http.StatusOK || !strings.Contains(hzRec.Body.String(), `"upstream":true`) {
		t.Fatalf("/healthz must always reach upstream; got code=%d body=%s", hzRec.Code, hzRec.Body.String())
	}
}
