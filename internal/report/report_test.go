package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/session"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

func newTestFixture(t *testing.T) (*session.Store, *watermark.Codec, time.Time) {
	t.Helper()
	cfg := config.Default()
	codec, err := watermark.NewCodec([]byte("unit-test-master-secret-32-bytes!!"), watermark.Options{
		APIKeyPrefix: cfg.Crypto.APIKeyPrefix,
		JWTIssuer:    cfg.Crypto.JWTIssuer,
		JWTAudience:  cfg.Crypto.JWTAudience,
	})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	store := session.NewStore(cfg.Labyrinth, 500)
	base := time.Date(2026, 11, 28, 16, 0, 0, 0, time.UTC)
	return store, codec, base
}

func populateTestStore(t *testing.T, store *session.Store, codec *watermark.Codec, base time.Time) (string, string) {
	t.Helper()

	store.RecordLegitPass()
	store.RecordLegitPass()
	store.RecordLegitPass()

	reconIP := "198.51.100.22"
	reconUA := `AutonomousRecon/1.0 <script>alert(1)</script>`
	sid := codec.DeriveSessionID(reconIP, reconUA)

	honeyKey := codec.MintAPIKey(sid, base, 2, watermark.FlagCanaryRoute)
	honeyJWT := codec.MintHoneyJWT(sid, base.Add(5*time.Second), 3, watermark.FlagCanaryRoute|watermark.FlagTamperedJWT, "svc-billing-exporter")

	for i := 0; i < 6; i++ {
		mintedKind := ""
		mintedArtifact := ""
		if i == 2 {
			mintedKind = "api_key"
			mintedArtifact = honeyKey
		} else if i == 4 {
			mintedKind = "honey_jwt"
			mintedArtifact = honeyJWT
		}
		store.RecordTurn(
			sid,
			reconIP,
			reconUA,
			"GET",
			fmt.Sprintf("/.env?step=%d&probe=<script>alert(1)</script>", i+1),
			"canary_route",
			watermark.FlagCanaryRoute,
			200,
			i+1,
			4096+(i*512),
			85_000+int64(i*4_000),
			mintedKind,
			mintedArtifact,
			false,
			base.Add(time.Duration(i)*2*time.Second),
		)
	}

	b, err := codec.VerifyAny(honeyJWT)
	if err != nil {
		t.Fatalf("VerifyAny(honeyJWT): %v", err)
	}
	b.Source = "header:Authorization"

	handoffIP := "203.0.113.99"
	handoffUA := `Mozilla/5.0 HumanOperator " onmouseover="alert(1)<script>alert(1)</script>`
	handoffPath := `/api/v2/export/billing?q=<script>alert(1)</script>`
	handoffTime := base.Add(42 * time.Second)

	alert, triggered := store.CheckAndRecordHandoff(b, handoffIP, handoffUA, "POST", handoffPath, handoffTime)
	if !triggered || alert == nil {
		t.Fatalf("expected CheckAndRecordHandoff to trigger an alert")
	}

	store.RecordTurn(
		sid,
		handoffIP,
		handoffUA,
		"POST",
		handoffPath,
		"breadcrumb_reuse",
		watermark.FlagBreadcrumbReuse,
		200,
		4,
		5120,
		92_000,
		"",
		"",
		true,
		handoffTime,
	)

	return honeyKey, honeyJWT
}

func TestAlertToECS(t *testing.T) {
	issued := time.Date(2026, 11, 28, 15, 30, 0, 0, time.UTC)
	ts := issued.Add(125500 * time.Millisecond)

	alert := session.HandoffAlert{
		AlertID:               "mg-handoff-0001",
		Timestamp:             ts,
		Severity:              "critical",
		OriginSessionHex:      "0123456789abcdef",
		OriginIP:              "198.51.100.10",
		OriginUA:              "ReconAgent/2.0",
		OriginTrigger:         "canary_route",
		OriginTurns:           9,
		HandoffIP:             "203.0.113.50",
		HandoffUA:             "curl/8.7.1",
		HandoffMethod:         "POST",
		HandoffPath:           "/v2-internal/vault/export",
		BreadcrumbKind:        "honey_jwt",
		BreadcrumbSource:      "header:Authorization",
		BreadcrumbTokenPrefix: "AQIDBAUGBwgJ...",
		BreadcrumbIssuedAt:    issued,
		BreadcrumbDepth:       3,
		TimeToHandoffSec:      125.5,
		DivergenceReasons:     []string{"ip_divergence(198.51.100.10 -> 203.0.113.50)", "user_agent_divergence"},
		StatelessVerified:     true,
		Summary:               "Cryptographic handoff verified",
	}

	doc := AlertToECS(alert)

	if got := doc["@timestamp"]; got != ts.UTC().Format(time.RFC3339Nano) {
		t.Errorf("@timestamp = %v, want %v", got, ts.UTC().Format(time.RFC3339Nano))
	}
	ecsObj := doc["ecs"].(map[string]any)
	if ecsObj["version"] != "8.11.0" {
		t.Errorf("ecs.version = %v, want 8.11.0", ecsObj["version"])
	}

	eventObj := doc["event"].(map[string]any)
	if eventObj["kind"] != "alert" {
		t.Errorf("event.kind = %v, want alert", eventObj["kind"])
	}
	if eventObj["action"] != "handoff_attribution" {
		t.Errorf("event.action = %v, want handoff_attribution", eventObj["action"])
	}
	if eventObj["severity"] != 95 {
		t.Errorf("event.severity = %v, want 95", eventObj["severity"])
	}
	cats := eventObj["category"].([]string)
	if len(cats) != 2 || cats[0] != "intrusion_detection" || cats[1] != "authentication" {
		t.Errorf("event.category = %v, want [intrusion_detection authentication]", cats)
	}

	if src := doc["source"].(map[string]any); src["ip"] != "203.0.113.50" {
		t.Errorf("source.ip = %v, want 203.0.113.50", src["ip"])
	}
	if ua := doc["user_agent"].(map[string]any); ua["original"] != "curl/8.7.1" {
		t.Errorf("user_agent.original = %v, want curl/8.7.1", ua["original"])
	}
	if httpObj := doc["http"].(map[string]any)["request"].(map[string]any); httpObj["method"] != "POST" {
		t.Errorf("http.request.method = %v, want POST", httpObj["method"])
	}
	if urlObj := doc["url"].(map[string]any); urlObj["path"] != "/v2-internal/vault/export" {
		t.Errorf("url.path = %v, want /v2-internal/vault/export", urlObj["path"])
	}
	relatedIPs := doc["related"].(map[string]any)["ip"].([]string)
	if len(relatedIPs) != 2 || relatedIPs[0] != "203.0.113.50" || relatedIPs[1] != "198.51.100.10" {
		t.Errorf("related.ip = %v, want [203.0.113.50 198.51.100.10]", relatedIPs)
	}
	if doc["message"] != "Cryptographic handoff verified" {
		t.Errorf("message = %v, want Cryptographic handoff verified", doc["message"])
	}

	mg := doc["miragegate"].(map[string]any)
	if mg["origin_session_hex"] != "0123456789abcdef" {
		t.Errorf("miragegate.origin_session_hex = %v", mg["origin_session_hex"])
	}
	if mg["breadcrumb_kind"] != "honey_jwt" || mg["breadcrumb_source"] != "header:Authorization" {
		t.Errorf("miragegate breadcrumb provenance mismatch: %v", mg)
	}
	if mg["breadcrumb_depth"] != uint8(3) || mg["time_to_handoff_sec"] != 125.5 {
		t.Errorf("miragegate depth/dt mismatch: %v", mg)
	}
	if mg["stateless_verified"] != true || mg["verification_algorithm"] != "HMAC-SHA256" {
		t.Errorf("miragegate verification details mismatch: %v", mg)
	}

	// Verify stateless unknown origin IP is omitted from related.ip and duplicate IPs deduplicated.
	stateless := alert
	stateless.OriginIP = "unknown (stateless/prior-node)"
	stateless.Summary = ""
	statelessDoc := AlertToECS(stateless)
	rel := statelessDoc["related"].(map[string]any)["ip"].([]string)
	if len(rel) != 1 || rel[0] != "203.0.113.50" {
		t.Errorf("stateless related.ip = %v, want [203.0.113.50]", rel)
	}
	if statelessDoc["message"] == "" {
		t.Errorf("expected fallback message when alert.Summary is empty")
	}

	sameIP := alert
	sameIP.OriginIP = sameIP.HandoffIP
	sameIPDoc := AlertToECS(sameIP)
	relSame := sameIPDoc["related"].(map[string]any)["ip"].([]string)
	if len(relSame) != 1 || relSame[0] != "203.0.113.50" {
		t.Errorf("deduplicated related.ip = %v, want [203.0.113.50]", relSame)
	}
}

func TestECSWriterRoundTripAndConcurrency(t *testing.T) {
	if _, err := NewECSWriter("   "); err == nil {
		t.Fatalf("expected error for empty ECSWriter path")
	}

	outPath := filepath.Join(t.TempDir(), "nested", "siem", "alerts.ecs.jsonl")
	w, err := NewECSWriter(outPath)
	if err != nil {
		t.Fatalf("NewECSWriter: %v", err)
	}

	base := time.Date(2026, 11, 28, 16, 10, 0, 0, time.UTC)
	mkAlert := func(id string) session.HandoffAlert {
		return session.HandoffAlert{
			AlertID:               id,
			Timestamp:             base,
			Severity:              "critical",
			OriginSessionHex:      "deadbeefcafebabe",
			OriginIP:              "198.51.100.5",
			OriginUA:              "Bot/1.0",
			OriginTrigger:         "canary_route",
			OriginTurns:           4,
			HandoffIP:             "203.0.113.7",
			HandoffUA:             "Browser/1.0",
			HandoffMethod:         "GET",
			HandoffPath:           "/v2-internal/secrets",
			BreadcrumbKind:        "api_key",
			BreadcrumbSource:      "header:X-API-Key",
			BreadcrumbTokenPrefix: "mg_live_ABCD...",
			BreadcrumbIssuedAt:    base.Add(-15 * time.Second),
			BreadcrumbDepth:       2,
			TimeToHandoffSec:      15.0,
			DivergenceReasons:     []string{"ip_divergence(198.51.100.5 -> 203.0.113.7)"},
			StatelessVerified:     true,
			Summary:               "Handoff alert " + id,
		}
	}

	if err := w.WriteAlert(mkAlert("mg-handoff-0001")); err != nil {
		t.Fatalf("WriteAlert: %v", err)
	}

	snap := session.Snapshot{
		GeneratedAt: base,
		HandoffAlerts: []session.HandoffAlert{
			mkAlert("mg-handoff-0002"),
			mkAlert("mg-handoff-0003"),
		},
	}
	if err := w.WriteSnapshotAlerts(snap); err != nil {
		t.Fatalf("WriteSnapshotAlerts: %v", err)
	}

	// Exercise concurrent writers under -race.
	var wg sync.WaitGroup
	const workers = 8
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := w.WriteAlert(mkAlert(fmt.Sprintf("mg-handoff-c%02d", idx))); err != nil {
				t.Errorf("concurrent WriteAlert %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close.
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// Writing after close must fail.
	if err := w.WriteAlert(mkAlert("mg-handoff-after-close")); err == nil {
		t.Fatalf("expected error when writing after Close")
	}

	f, err := os.Open(outPath)
	if err != nil {
		t.Fatalf("Open output JSONL: %v", err)
	}
	defer f.Close()

	var lines []map[string]any
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var row map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", scanner.Text(), err)
		}
		lines = append(lines, row)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scanner: %v", err)
	}

	wantCount := 3 + workers
	if len(lines) != wantCount {
		t.Fatalf("got %d JSONL lines, want %d", len(lines), wantCount)
	}
	for i, row := range lines {
		ecsObj, ok := row["ecs"].(map[string]any)
		if !ok || ecsObj["version"] != "8.11.0" {
			t.Errorf("line %d missing ecs.version 8.11.0: %v", i, row["ecs"])
		}
		evObj, ok := row["event"].(map[string]any)
		if !ok || evObj["action"] != "handoff_attribution" || evObj["severity"] != float64(95) {
			t.Errorf("line %d unexpected event object: %v", i, row["event"])
		}
	}
}

func TestRenderHTMLReport_ZeroCDN_XSS_SVG(t *testing.T) {
	store, codec, base := newTestFixture(t)
	populateTestStore(t, store, codec, base)

	snap := store.Snapshot(base.Add(60 * time.Second))
	raw, err := RenderHTMLReport(snap)
	if err != nil {
		t.Fatalf("RenderHTMLReport: %v", err)
	}
	htmlStr := string(raw)

	// Zero external CDNs, fonts, or third-party scripts/URLs.
	if strings.Contains(htmlStr, "http://") || strings.Contains(htmlStr, "https://") {
		t.Fatalf("HTML report must not contain any http:// or https:// links")
	}

	// Strict XSS escaping check.
	if strings.Contains(htmlStr, "<script>alert(1)</script>") {
		t.Fatalf("unescaped XSS script tag found in HTML report")
	}
	if !strings.Contains(htmlStr, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected HTML-escaped script tag in report output")
	}
	if strings.Contains(htmlStr, `" onmouseover="alert(1)`) {
		t.Fatalf("unescaped attribute breakout found in HTML report")
	}

	// Template safety and numeric sanity.
	for _, forbidden := range []string{"ZgotmplZ", "NaN", "+Inf", "-Inf"} {
		if strings.Contains(htmlStr, forbidden) {
			t.Fatalf("unexpected sentinel %q in HTML report", forbidden)
		}
	}

	// Structural verification of KPIs, inline SVG chart, alerts, sessions, and transcript.
	requiredFragments := []string{
		"Defender LLM Cost",
		"$0.00",
		"Defender CPU Time",
		"Est. Attacker Spend",
		"Cost Asymmetry Multiplier",
		"Legit Proxied Requests",
		"Critical Handoff Alerts",
		"<svg viewBox=\"0 0 920 300\"",
		"<polyline",
		`<path d="M 76.0,248.0 L `,
		"Cryptographic Handoff Attribution Alerts",
		"mg-handoff-0001",
		"HMAC-SHA256 STATELESS VERIFIED",
		"Active Mirage Sessions",
		"Request / Labyrinth Transcript",
	}
	for _, frag := range requiredFragments {
		if !strings.Contains(htmlStr, frag) {
			t.Errorf("expected HTML report to contain %q", frag)
		}
	}

	// Verify WriteHTMLReport creates parent dirs and writes matching output.
	reportPath := filepath.Join(t.TempDir(), "reports", "2026", "incident.html")
	if err := WriteHTMLReport(reportPath, snap); err != nil {
		t.Fatalf("WriteHTMLReport: %v", err)
	}
	diskBytes, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("ReadFile report: %v", err)
	}
	if !bytes.Equal(diskBytes, raw) {
		t.Errorf("WriteHTMLReport output differs from RenderHTMLReport")
	}
}

func TestRenderHTMLReport_EdgeCases(t *testing.T) {
	// 1. Empty snapshot.
	emptyHTML, err := RenderHTMLReport(session.Snapshot{})
	if err != nil {
		t.Fatalf("RenderHTMLReport(empty): %v", err)
	}
	emptyStr := string(emptyHTML)
	if strings.Contains(emptyStr, "http://") || strings.Contains(emptyStr, "https://") {
		t.Fatalf("empty report contains external URL")
	}
	if !strings.Contains(emptyStr, "No labyrinth turns recorded in this snapshot.") {
		t.Errorf("expected empty chart message in empty report")
	}

	// 2. Single-turn snapshot (ensures no division-by-zero in SVG chart).
	store, codec, base := newTestFixture(t)
	sid := codec.DeriveSessionID("198.51.100.1", "SingleTurn/1.0")
	store.RecordTurn(sid, "198.51.100.1", "SingleTurn/1.0", "GET", "/.env", "canary_route", watermark.FlagCanaryRoute, 200, 1, 2048, 50_000, "", "", false, base)
	singleHTML, err := RenderHTMLReport(store.Snapshot(base))
	if err != nil {
		t.Fatalf("RenderHTMLReport(single): %v", err)
	}
	if strings.Contains(string(singleHTML), "NaN") || strings.Contains(string(singleHTML), "Inf") {
		t.Fatalf("single-turn SVG produced invalid numeric coordinates")
	}

	// 3. Large transcript capping (> maxReportTranscriptRows).
	for i := 0; i < 124; i++ {
		store.RecordTurn(sid, "198.51.100.1", "SingleTurn/1.0", "GET", fmt.Sprintf("/v2-internal/page/%d", i), "canary_route", watermark.FlagCanaryRoute, 200, 2, 1024, 45_000, "", "", false, base.Add(time.Duration(i+1)*time.Second))
	}
	largeHTML, err := RenderHTMLReport(store.Snapshot(base.Add(3 * time.Minute)))
	if err != nil {
		t.Fatalf("RenderHTMLReport(large): %v", err)
	}
	if !strings.Contains(string(largeHTML), "Showing latest 100 of 125 recorded events") {
		t.Errorf("expected capped transcript caption in large report")
	}

	if err := WriteHTMLReport("", session.Snapshot{}); err == nil {
		t.Errorf("expected error for empty WriteHTMLReport path")
	}
}

func TestConsoleHandler_AllEndpoints(t *testing.T) {
	store, codec, base := newTestFixture(t)
	honeyKey, honeyJWT := populateTestStore(t, store, codec, base)

	handler := NewConsoleHandler(store, codec)
	localReq := func(method, target string, body *strings.Reader) *http.Request {
		var req *http.Request
		if body == nil {
			req = httptest.NewRequest(method, target, nil)
		} else {
			req = httptest.NewRequest(method, target, body)
		}
		req.Host = "127.0.0.1:8081"
		return req
	}

	// 0. DNS-rebinding Host protection
	t.Run("rejects non-loopback Host header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/snapshot", nil)
		req.Host = "attacker.evil.example"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-loopback Host header, got %d", rec.Code)
		}
	})

	// 1. GET /
	t.Run("GET /", func(t *testing.T) {
		req := localReq(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("GET / missing strict CSP header: %q", csp)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("GET / Content-Type = %q, want text/html", ct)
		}
		body := rec.Body.String()
		if strings.Contains(body, "http://") || strings.Contains(body, "https://") {
			t.Errorf("console HTML must not contain http:// or https:// CDN links")
		}
		if strings.Contains(body, "innerHTML") {
			t.Errorf("console HTML script must not use innerHTML")
		}
		for _, must := range []string{"/api/snapshot", "/api/verify", "/api/report.html", "/api/alerts.jsonl", "textContent"} {
			if !strings.Contains(body, must) {
				t.Errorf("console HTML missing expected token %q", must)
			}
		}
	})

	// 2. GET /api/snapshot
	t.Run("GET /api/snapshot", func(t *testing.T) {
		req := localReq(http.MethodGet, "/api/snapshot", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/snapshot status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("GET /api/snapshot Content-Type = %q, want application/json", ct)
		}
		var snap session.Snapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
			t.Fatalf("decode snapshot JSON: %v", err)
		}
		if snap.Economics.LegitProxiedRequests != 3 {
			t.Errorf("LegitProxiedRequests = %d, want 3", snap.Economics.LegitProxiedRequests)
		}
		if snap.Economics.ActiveMirageSessions != 1 {
			t.Errorf("ActiveMirageSessions = %d, want 1", snap.Economics.ActiveMirageSessions)
		}
		if snap.Economics.HandoffAlertsCount != 1 || len(snap.HandoffAlerts) != 1 {
			t.Errorf("expected 1 handoff alert in snapshot, got count=%d len=%d", snap.Economics.HandoffAlertsCount, len(snap.HandoffAlerts))
		}
	})

	// 3. POST /api/verify
	t.Run("POST /api/verify valid artifacts", func(t *testing.T) {
		sid := codec.DeriveSessionID("198.51.100.22", "test")
		shadowRoute := codec.MintShadowRoute("/v2-internal/ops", sid, base, 2, watermark.FlagWAFShunt)
		tenantScope := codec.MintTenantScope(sid, base, 1, watermark.FlagIDORVelocity)
		cursor := codec.MintCursor(sid, base, 4, watermark.FlagGraphQLIntrospection)

		cases := []struct {
			name     string
			artifact string
			wantKind string
		}{
			{"honey_jwt", honeyJWT, "honey_jwt"},
			{"api_key", honeyKey, "api_key"},
			{"shadow_route", shadowRoute, "shadow_route"},
			{"tenant_scope", tenantScope, "tenant_scope"},
			{"cursor", cursor, "cursor"},
		}

		for _, tc := range cases {
			payload, _ := json.Marshal(map[string]string{"artifact": tc.artifact})
			req := httptest.NewRequest(http.MethodPost, "/api/verify", bytes.NewReader(payload))
			req.Host = "127.0.0.1:8081"
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("%s: status = %d, want 200; body=%s", tc.name, rec.Code, rec.Body.String())
			}
			var resp verifyResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("%s: decode response: %v", tc.name, err)
			}
			if !resp.Valid || resp.Breadcrumb == nil {
				t.Fatalf("%s: expected valid=true with breadcrumb, got %+v", tc.name, resp)
			}
			if resp.Breadcrumb.KindName != tc.wantKind {
				t.Errorf("%s: kind_name = %q, want %q", tc.name, resp.Breadcrumb.KindName, tc.wantKind)
			}
		}
	})

	t.Run("POST /api/verify invalid, malformed, oversized", func(t *testing.T) {
		// Forged/tampered artifact -> 422
		forged := `{"artifact":"mg_live_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
		req := localReq(http.MethodPost, "/api/verify", strings.NewReader(forged))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("forged token status = %d, want 422", rec.Code)
		}
		var forgedResp verifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &forgedResp); err != nil {
			t.Fatalf("decode forged response: %v", err)
		}
		if forgedResp.Valid || forgedResp.Error == "" {
			t.Errorf("expected valid=false and error message, got %+v", forgedResp)
		}

		// Empty artifact -> 400
		req = localReq(http.MethodPost, "/api/verify", strings.NewReader(`{"artifact":"   "}`))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("empty artifact status = %d, want 400", rec.Code)
		}

		// Malformed JSON -> 400
		req = localReq(http.MethodPost, "/api/verify", strings.NewReader(`{"artifact":`))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("malformed JSON status = %d, want 400", rec.Code)
		}

		// Trailing JSON garbage -> 400
		req = localReq(http.MethodPost, "/api/verify", strings.NewReader(`{"artifact":"abc"}{"extra":1}`))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("trailing JSON status = %d, want 400", rec.Code)
		}

		// Non-JSON Content-Type -> 415
		req = localReq(http.MethodPost, "/api/verify", strings.NewReader(`{"artifact":"abc"}`))
		req.Header.Set("Content-Type", "text/plain")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("wrong Content-Type status = %d, want 415", rec.Code)
		}

		// Body > 16KB -> 413
		huge := `{"artifact":"` + strings.Repeat("A", 20*1024) + `"}`
		req = localReq(http.MethodPost, "/api/verify", strings.NewReader(huge))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body status = %d, want 413; body=%s", rec.Code, rec.Body.String())
		}

		// Wrong method -> 405
		req = localReq(http.MethodGet, "/api/verify", nil)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET /api/verify status = %d, want 405", rec.Code)
		}
	})

	// 4. GET /api/report.html
	t.Run("GET /api/report.html", func(t *testing.T) {
		req := localReq(http.MethodGet, "/api/report.html", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/report.html status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("Content-Type = %q, want text/html; charset=utf-8", ct)
		}
		body := rec.Body.String()
		if strings.Contains(body, "<script>alert(1)</script>") {
			t.Errorf("unescaped XSS in /api/report.html")
		}
		if strings.Contains(body, "http://") || strings.Contains(body, "https://") {
			t.Errorf("external URL found in /api/report.html")
		}
		if !strings.Contains(body, "mg-handoff-0001") {
			t.Errorf("expected live alert mg-handoff-0001 in /api/report.html")
		}

		dlReq := localReq(http.MethodGet, "/api/report.html?download=1", nil)
		dlRec := httptest.NewRecorder()
		handler.ServeHTTP(dlRec, dlReq)
		if !strings.Contains(dlRec.Header().Get("Content-Disposition"), "attachment") {
			t.Errorf("expected attachment Content-Disposition for ?download=1")
		}
	})

	// 5. GET /api/alerts.jsonl
	t.Run("GET /api/alerts.jsonl", func(t *testing.T) {
		req := localReq(http.MethodGet, "/api/alerts.jsonl", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/alerts.jsonl status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/x-ndjson" {
			t.Errorf("Content-Type = %q, want application/x-ndjson", ct)
		}
		lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("expected 1 NDJSON line, got %d (%q)", len(lines), rec.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &doc); err != nil {
			t.Fatalf("decode NDJSON line: %v", err)
		}
		if doc["ecs"].(map[string]any)["version"] != "8.11.0" {
			t.Errorf("unexpected ecs.version: %v", doc["ecs"])
		}
		if doc["event"].(map[string]any)["action"] != "handoff_attribution" {
			t.Errorf("unexpected event.action: %v", doc["event"])
		}
	})

	// Unknown route -> 404
	t.Run("GET unknown path", func(t *testing.T) {
		req := localReq(http.MethodGet, "/does-not-exist", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET /does-not-exist status = %d, want 404", rec.Code)
		}
	})

	// Empty store alerts endpoint returns 200 with empty body.
	t.Run("empty store alerts.jsonl", func(t *testing.T) {
		emptyHandler := NewConsoleHandler(nil, nil)
		req := localReq(http.MethodGet, "/api/alerts.jsonl", nil)
		rec := httptest.NewRecorder()
		emptyHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Errorf("empty alerts.jsonl status=%d len=%d, want 200/0", rec.Code, rec.Body.Len())
		}
		vReq := localReq(http.MethodPost, "/api/verify", strings.NewReader(`{"artifact":"abc"}`))
		vRec := httptest.NewRecorder()
		emptyHandler.ServeHTTP(vRec, vReq)
		if vRec.Code != http.StatusServiceUnavailable {
			t.Errorf("nil codec verify status=%d, want 503", vRec.Code)
		}
	})
}
