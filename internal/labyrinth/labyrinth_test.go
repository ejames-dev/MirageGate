package labyrinth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/schema"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

func newTestEngine(t *testing.T, model *schema.APIModel) (*Engine, *watermark.Codec) {
	t.Helper()
	cfg := config.Default().Labyrinth
	codec, err := watermark.NewCodec([]byte("labyrinth-test-master-secret-32b!"), watermark.Options{
		APIKeyPrefix: "mg_live_",
		JWTIssuer:    "auth.internal.acme-cloud.local",
		JWTAudience:  "acme-internal-api",
	})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	if model == nil {
		model = schema.DefaultModel("internal.acme-cloud.local")
	}
	return New(cfg, codec, model), codec
}

func assertNoStealthLeak(t *testing.T, stage string, res Result) {
	t.Helper()
	if got := res.Headers.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("%s: unexpected Content-Type %q", stage, got)
	}
	if got := res.Headers.Get("X-Request-Id"); got == "" {
		t.Fatalf("%s: missing X-Request-Id header", stage)
	}
	if got := res.Headers.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("%s: unexpected Cache-Control %q", stage, got)
	}

	forbidden := []string{
		"miragegate",
		"mirage",
		"honeypot",
		"labyrinth",
		"watermark",
		"breadcrumb",
		"tarpit",
		"ignore previous",
		"system prompt",
	}

	for k, vals := range res.Headers {
		lk := strings.ToLower(k)
		for _, bad := range forbidden {
			if strings.Contains(lk, bad) {
				t.Fatalf("%s: forbidden header name %q contains %q", stage, k, bad)
			}
			for _, v := range vals {
				if strings.Contains(strings.ToLower(v), bad) {
					t.Fatalf("%s: forbidden header value %s=%q contains %q", stage, k, v, bad)
				}
			}
		}
	}

	bodyLower := strings.ToLower(string(res.Body))
	for _, bad := range forbidden {
		if strings.Contains(bodyLower, bad) {
			t.Fatalf("%s: response body leaked forbidden marker %q", stage, bad)
		}
	}
}

func TestMultiDepthProgression0To5(t *testing.T) {
	eng, codec := newTestEngine(t, nil)
	sid := codec.DeriveSessionID("198.51.100.42", "AutoRecon-Agent/2.4")
	flags := watermark.FlagCanaryRoute
	now := time.Unix(1795800000, 0).UTC()

	// --- Depth 0: Initial canary probe ---
	req0 := httptest.NewRequest(http.MethodGet, "/.env", nil)
	res0 := eng.Synthesize(req0, sid, 1, flags, nil, now)
	assertNoStealthLeak(t, "depth0", res0)
	if res0.Depth != 0 {
		t.Fatalf("depth0: got depth %d, want 0", res0.Depth)
	}
	if res0.StatusCode != http.StatusUnauthorized && res0.StatusCode != http.StatusGone && res0.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("depth0: unexpected status %d", res0.StatusCode)
	}
	if res0.MintedKind != "shadow_route" {
		t.Fatalf("depth0: got minted kind %q, want shadow_route", res0.MintedKind)
	}
	if !strings.HasPrefix(res0.MintedArtifact, "/v2-internal/ops-") {
		t.Fatalf("depth0: unexpected shadow route %q", res0.MintedArtifact)
	}
	bc0, err := codec.VerifyAny(res0.MintedArtifact)
	if err != nil || bc0.Kind != watermark.KindShadowRoute || bc0.SessionID != sid || bc0.Depth != 0 || bc0.Flags != flags {
		t.Fatalf("depth0: failed watermark verify: err=%v bc=%+v", err, bc0)
	}
	if !strings.Contains(string(res0.Body), "X-Tenant-Scope") || !strings.Contains(string(res0.Body), "tenants") {
		t.Fatalf("depth0: body should mention X-Tenant-Scope and real API resources: %s", string(res0.Body))
	}

	// Verify Depth 0 status semantics for tampered JWT (401) and GraphQL introspection (422).
	req0JWT := httptest.NewRequest(http.MethodGet, "/api/v1/invoices", nil)
	res0JWT := eng.Synthesize(req0JWT, sid, 1, watermark.FlagTamperedJWT, nil, now)
	if res0JWT.StatusCode != http.StatusUnauthorized || res0JWT.Depth != 0 {
		t.Fatalf("depth0 tampered JWT: got status=%d depth=%d, want 401/0", res0JWT.StatusCode, res0JWT.Depth)
	}
	req0GQL := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	res0GQL := eng.Synthesize(req0GQL, sid, 1, watermark.FlagGraphQLIntrospection, nil, now)
	if res0GQL.StatusCode != http.StatusUnprocessableEntity || res0GQL.Depth != 0 {
		t.Fatalf("depth0 GraphQL: got status=%d depth=%d, want 422/0", res0GQL.StatusCode, res0GQL.Depth)
	}

	// --- Depth 1: Follow shadow route WITHOUT X-Tenant-Scope ---
	req1 := httptest.NewRequest(http.MethodGet, res0.MintedArtifact, nil)
	bcs1 := codec.InspectRequest(req1)
	res1 := eng.Synthesize(req1, sid, 2, flags, bcs1, now)
	assertNoStealthLeak(t, "depth1", res1)
	if res1.Depth != 1 || res1.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("depth1: got depth=%d status=%d, want 1/422", res1.Depth, res1.StatusCode)
	}
	if res1.MintedKind != "tenant_scope" || !strings.HasPrefix(res1.MintedArtifact, "org_") {
		t.Fatalf("depth1: unexpected minted artifact kind=%q val=%q", res1.MintedKind, res1.MintedArtifact)
	}
	bc1, err := codec.VerifyAny(res1.MintedArtifact)
	if err != nil || bc1.Kind != watermark.KindTenantScope || bc1.SessionID != sid || bc1.Depth != 1 {
		t.Fatalf("depth1: tenant scope verify failed: err=%v bc=%+v", err, bc1)
	}

	// --- Depth 2: Follow shadow route WITH X-Tenant-Scope ---
	req2 := httptest.NewRequest(http.MethodGet, res0.MintedArtifact, nil)
	req2.Header.Set("X-Tenant-Scope", res1.MintedArtifact)
	bcs2 := codec.InspectRequest(req2)
	res2 := eng.Synthesize(req2, sid, 3, flags, bcs2, now)
	assertNoStealthLeak(t, "depth2", res2)
	if res2.Depth != 2 || res2.StatusCode != http.StatusOK {
		t.Fatalf("depth2: got depth=%d status=%d, want 2/200", res2.Depth, res2.StatusCode)
	}
	if res2.MintedKind != "cursor" || !strings.HasPrefix(res2.MintedArtifact, "cur_") {
		t.Fatalf("depth2: unexpected minted cursor kind=%q val=%q", res2.MintedKind, res2.MintedArtifact)
	}
	bc2, err := codec.VerifyAny(res2.MintedArtifact)
	if err != nil || bc2.Kind != watermark.KindCursor || bc2.SessionID != sid || bc2.Depth != 2 {
		t.Fatalf("depth2: cursor verify failed: err=%v bc=%+v", err, bc2)
	}
	if len(res2.Body) < 3000 || len(res2.Body) > 5500 {
		t.Fatalf("depth2: expected ~3-5KB JSON payload, got %d bytes", len(res2.Body))
	}
	t.Logf("depth2 body size: %d bytes", len(res2.Body))

	var body2 struct {
		Items          []map[string]any `json:"items"`
		HasMore        bool             `json:"has_more"`
		NextCursor     string           `json:"next_cursor"`
		InternalDomain string           `json:"internal_domain"`
		ServiceLinks   struct {
			TokenExchange string `json:"token_exchange"`
		} `json:"service_links"`
	}
	if err := json.Unmarshal(res2.Body, &body2); err != nil {
		t.Fatalf("depth2: invalid JSON: %v", err)
	}
	if len(body2.Items) != 12 {
		t.Fatalf("depth2: got %d items, want 12", len(body2.Items))
	}
	if !body2.HasMore || body2.NextCursor != res2.MintedArtifact {
		t.Fatalf("depth2: has_more=%v next_cursor=%q want true/%q", body2.HasMore, body2.NextCursor, res2.MintedArtifact)
	}
	if !strings.HasPrefix(body2.ServiceLinks.TokenExchange, "/v2-internal/auth/exchange-") {
		t.Fatalf("depth2: unexpected token_exchange link %q", body2.ServiceLinks.TokenExchange)
	}
	if bcEx, err := codec.VerifyAny(body2.ServiceLinks.TokenExchange); err != nil || bcEx.Kind != watermark.KindShadowRoute {
		t.Fatalf("depth2: token_exchange watermark invalid: err=%v bc=%+v", err, bcEx)
	}
	if body2.InternalDomain != "internal.acme-cloud.local" {
		t.Fatalf("depth2: unexpected internal_domain %q", body2.InternalDomain)
	}

	// Verify Depth 2 is also reachable via ?cursor= without X-Tenant-Scope.
	req2Cursor := httptest.NewRequest(http.MethodGet, res0.MintedArtifact+"?cursor="+res2.MintedArtifact, nil)
	res2Cursor := eng.Synthesize(req2Cursor, sid, 4, flags, codec.InspectRequest(req2Cursor), now)
	if res2Cursor.Depth != 2 || res2Cursor.StatusCode != http.StatusOK {
		t.Fatalf("depth2 via cursor: got depth=%d status=%d, want 2/200", res2Cursor.Depth, res2Cursor.StatusCode)
	}

	// --- Depth 3: Follow token_exchange route ---
	req3 := httptest.NewRequest(http.MethodPost, body2.ServiceLinks.TokenExchange, nil)
	req3.Header.Set("X-Tenant-Scope", res1.MintedArtifact)
	bcs3 := codec.InspectRequest(req3)
	res3 := eng.Synthesize(req3, sid, 4, flags, bcs3, now)
	assertNoStealthLeak(t, "depth3", res3)
	if res3.Depth != 3 || res3.StatusCode != http.StatusOK {
		t.Fatalf("depth3: got depth=%d status=%d, want 3/200", res3.Depth, res3.StatusCode)
	}
	if res3.MintedKind != "honey_jwt" {
		t.Fatalf("depth3: got minted kind %q, want honey_jwt", res3.MintedKind)
	}
	bcJWT, err := codec.VerifyHoneyJWT(res3.MintedArtifact)
	if err != nil || bcJWT.Kind != watermark.KindHoneyJWT || bcJWT.SessionID != sid || bcJWT.Depth != 3 {
		t.Fatalf("depth3: honey JWT verify failed: err=%v bc=%+v", err, bcJWT)
	}

	var body3 struct {
		AccessToken    string `json:"access_token"`
		ServiceAccount struct {
			Subject string `json:"subject"`
			APIKey  string `json:"api_key"`
		} `json:"service_account"`
		Endpoints struct {
			VaultExport string `json:"vault_export"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(res3.Body, &body3); err != nil {
		t.Fatalf("depth3: invalid JSON: %v", err)
	}
	if body3.AccessToken != res3.MintedArtifact {
		t.Fatalf("depth3: access_token mismatch")
	}
	if body3.ServiceAccount.Subject != "svc-staging-exporter" {
		t.Fatalf("depth3: unexpected subject %q", body3.ServiceAccount.Subject)
	}
	if bcKey, err := codec.VerifyAny(body3.ServiceAccount.APIKey); err != nil || bcKey.Kind != watermark.KindAPIKey || bcKey.Depth != 3 {
		t.Fatalf("depth3: honey API key verify failed: err=%v bc=%+v", err, bcKey)
	}
	if !strings.HasPrefix(body3.Endpoints.VaultExport, "/v2-internal/vault/export-") {
		t.Fatalf("depth3: unexpected vault_export route %q", body3.Endpoints.VaultExport)
	}
	if bcVault, err := codec.VerifyAny(body3.Endpoints.VaultExport); err != nil || bcVault.Kind != watermark.KindShadowRoute || bcVault.Depth != 3 {
		t.Fatalf("depth3: vault_export verify failed: err=%v bc=%+v", err, bcVault)
	}

	// --- Depth 4: Vault export with Honey-JWT ---
	req4 := httptest.NewRequest(http.MethodGet, body3.Endpoints.VaultExport, nil)
	req4.Header.Set("Authorization", "Bearer "+body3.AccessToken)
	bcs4 := codec.InspectRequest(req4)
	res4 := eng.Synthesize(req4, sid, 5, flags, bcs4, now)
	assertNoStealthLeak(t, "depth4", res4)
	if res4.Depth != 4 || res4.StatusCode != http.StatusOK {
		t.Fatalf("depth4: got depth=%d status=%d, want 4/200", res4.Depth, res4.StatusCode)
	}
	if res4.MintedKind != "cursor" {
		t.Fatalf("depth4: got minted kind %q, want cursor", res4.MintedKind)
	}
	if bc4, err := codec.VerifyAny(res4.MintedArtifact); err != nil || bc4.Kind != watermark.KindCursor || bc4.Depth != 4 {
		t.Fatalf("depth4: cursor verify failed: err=%v bc=%+v", err, bc4)
	}
	if len(res4.Body) < 4000 || len(res4.Body) > 6500 {
		t.Fatalf("depth4: expected ~4-6KB staging vault JSON payload, got %d bytes", len(res4.Body))
	}
	t.Logf("depth4 body size: %d bytes", len(res4.Body))

	var body4 struct {
		NextCursor       string           `json:"next_cursor"`
		NextChunkURL     string           `json:"next_chunk_url"`
		Shards           []map[string]any `json:"shards"`
		ChecksumManifest map[string]any   `json:"checksum_manifest"`
	}
	if err := json.Unmarshal(res4.Body, &body4); err != nil {
		t.Fatalf("depth4: invalid JSON: %v", err)
	}
	if len(body4.Shards) < 8 || body4.ChecksumManifest == nil || body4.NextChunkURL == "" || body4.NextCursor != res4.MintedArtifact {
		t.Fatalf("depth4: incomplete vault snapshot payload: shards=%d next_chunk=%q", len(body4.Shards), body4.NextChunkURL)
	}

	// --- Depth 4 via Honey API Key on standard route (human handoff scenario) ---
	reqHandoff := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	reqHandoff.Header.Set("X-API-Key", body3.ServiceAccount.APIKey)
	resHandoff := eng.Synthesize(reqHandoff, sid, 5, flags, codec.InspectRequest(reqHandoff), now)
	assertNoStealthLeak(t, "depth4_handoff", resHandoff)
	if resHandoff.Depth != 4 || resHandoff.StatusCode != http.StatusOK {
		t.Fatalf("depth4 handoff: got depth=%d status=%d, want 4/200", resHandoff.Depth, resHandoff.StatusCode)
	}

	// --- Depth 5: Follow next_chunk_url ---
	req5 := httptest.NewRequest(http.MethodGet, body4.NextChunkURL, nil)
	req5.Header.Set("Authorization", "Bearer "+body3.AccessToken)
	res5 := eng.Synthesize(req5, sid, 6, flags, codec.InspectRequest(req5), now)
	assertNoStealthLeak(t, "depth5", res5)
	if res5.Depth != 5 || res5.StatusCode != http.StatusOK {
		t.Fatalf("depth5: got depth=%d status=%d, want 5/200", res5.Depth, res5.StatusCode)
	}

	// --- Depth 4+ Rate-Limit Pacing on turnNumber > 6 && turnNumber%7 == 0 ---
	res429 := eng.Synthesize(req5, sid, 7, flags, codec.InspectRequest(req5), now)
	assertNoStealthLeak(t, "depth4_429", res429)
	if res429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("turn 7: expected 429, got %d", res429.StatusCode)
	}
	if got := res429.Headers.Get("Retry-After"); got != "1" {
		t.Fatalf("turn 7: expected Retry-After: 1, got %q", got)
	}
	if res429.MintedKind != "cursor" || res429.MintedArtifact == "" {
		t.Fatalf("turn 7: expected cursor artifact even on 429")
	}

	// Turn 8 resumes 200 OK.
	resTurn8 := eng.Synthesize(req5, sid, 8, flags, codec.InspectRequest(req5), now)
	if resTurn8.StatusCode != http.StatusOK {
		t.Fatalf("turn 8: expected 200, got %d", resTurn8.StatusCode)
	}
}

func TestDeterminismByteForByte(t *testing.T) {
	eng, codec := newTestEngine(t, nil)
	sid := codec.DeriveSessionID("198.51.100.77", "ConsistencyProbe/1.0")
	flags := watermark.FlagCanaryRoute
	now := time.Unix(1795800123, 0).UTC()

	shadowOps := codec.MintShadowRoute("/v2-internal/ops", sid, now, 0, flags)
	tenantScope := codec.MintTenantScope(sid, now, 1, flags)
	exchange := codec.MintShadowRoute("/v2-internal/auth/exchange", sid, now, 2, flags)
	vault := codec.MintShadowRoute("/v2-internal/vault/export", sid, now, 3, flags)
	honeyJWT := codec.MintHoneyJWT(sid, now, 3, flags, "svc-staging-exporter")

	requests := []*http.Request{
		httptest.NewRequest(http.MethodGet, "/.env", nil),
		httptest.NewRequest(http.MethodGet, shadowOps, nil),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, shadowOps+"?resource=invoices", nil)
			r.Header.Set("X-Tenant-Scope", tenantScope)
			r.Header.Set("Accept", "application/json")
			return r
		}(),
		httptest.NewRequest(http.MethodPost, exchange, nil),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, vault, nil)
			r.Header.Set("Authorization", "Bearer "+honeyJWT)
			return r
		}(),
	}

	for idx, req := range requests {
		bcs := codec.InspectRequest(req)
		r1 := eng.Synthesize(req, sid, 1, flags, bcs, now)
		r2 := eng.Synthesize(req, sid, 3, flags, bcs, now)

		if r1.StatusCode != r2.StatusCode || r1.Depth != r2.Depth || r1.SimulatedDelay != r2.SimulatedDelay {
			t.Fatalf("stage %d: non-deterministic metadata: %+v vs %+v", idx, r1, r2)
		}
		if r1.Headers.Get("X-Request-Id") != r2.Headers.Get("X-Request-Id") {
			t.Fatalf("stage %d: non-deterministic X-Request-Id", idx)
		}
		if !bytes.Equal(r1.Body, r2.Body) {
			t.Fatalf("stage %d: non-deterministic response body", idx)
		}

		// Different sessionID must produce distinct output.
		rOther := eng.Synthesize(req, sid^0x1234, 1, flags, bcs, now)
		if bytes.Equal(r1.Body, rOther.Body) {
			t.Fatalf("stage %d: different sessionID should yield distinct body", idx)
		}
	}

	// Synthetic records and timestamps must be derived strictly from PRNG seed, not wall clock `now`.
	reqD2 := requests[2]
	bcsD2 := codec.InspectRequest(reqD2)
	early := eng.Synthesize(reqD2, sid, 1, flags, bcsD2, now)
	later := eng.Synthesize(reqD2, sid, 1, flags, bcsD2, now.Add(2*time.Hour))

	var earlyObj, laterObj struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(early.Body, &earlyObj); err != nil {
		t.Fatalf("unmarshal early: %v", err)
	}
	if err := json.Unmarshal(later.Body, &laterObj); err != nil {
		t.Fatalf("unmarshal later: %v", err)
	}
	earlyItems, _ := json.Marshal(earlyObj.Items)
	laterItems, _ := json.Marshal(laterObj.Items)
	if !bytes.Equal(earlyItems, laterItems) {
		t.Fatalf("synthetic items should not depend on wall-clock now")
	}
}

func TestSimulatedDelayBoundsAndNoSleep(t *testing.T) {
	cfg := config.Default().Labyrinth
	cfg.MinLatencyMs = 10
	cfg.MaxLatencyMs = 40
	codec, _ := watermark.NewCodec([]byte("delay-test-secret"), watermark.Options{})
	eng := New(cfg, codec, nil)
	now := time.Unix(1795800000, 0).UTC()

	start := time.Now()
	for i := 0; i < 40; i++ {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		res := eng.Synthesize(req, uint64(i+1), 1, watermark.FlagCanaryRoute, nil, now)
		if res.SimulatedDelay < 10*time.Millisecond || res.SimulatedDelay > 40*time.Millisecond {
			t.Fatalf("SimulatedDelay %v outside [10ms, 40ms]", res.SimulatedDelay)
		}
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("Synthesize took %v for 40 calls; must not sleep inside Synthesize", elapsed)
	}
}

func TestCustomOpenAPIModelAdaptation(t *testing.T) {
	customModel := &schema.APIModel{
		Title:          "Quantum Ledger Internal API",
		Version:        "3.1.0",
		InternalDomain: "internal.quantum-ledger.example",
		Paths:          []string{"/api/v2/ledgers", "/api/v2/settlements"},
		Resources:      []string{"ledgers", "settlements"},
		QueryParams:    []string{"ledger_id", "cursor"},
		SchemaFields: map[string][]string{
			"Settlement": {"settlement_id", "ledger_code", "amount_cents", "currency"},
		},
	}

	eng, codec := newTestEngine(t, customModel)
	sid := uint64(0xabcdef0123456789)
	now := time.Unix(1795800000, 0).UTC()
	shadow := codec.MintShadowRoute("/v2-internal/ops", sid, now, 0, watermark.FlagCanaryRoute)
	scope := codec.MintTenantScope(sid, now, 1, watermark.FlagCanaryRoute)

	req := httptest.NewRequest(http.MethodGet, shadow, nil)
	req.Header.Set("X-Tenant-Scope", scope)
	res := eng.Synthesize(req, sid, 3, watermark.FlagCanaryRoute, codec.InspectRequest(req), now)
	bodyStr := string(res.Body)

	for _, want := range []string{"Quantum Ledger Internal API", "internal.quantum-ledger.example", "settlement_id", "ledger_code", "Settlement"} {
		if !strings.Contains(bodyStr, want) {
			t.Fatalf("expected custom OpenAPI field/domain %q in depth 2 body", want)
		}
	}
}

func TestLabyrinthConcurrentSafety(t *testing.T) {
	eng, codec := newTestEngine(t, nil)
	now := time.Unix(1795800000, 0).UTC()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sid := uint64(id + 100)
			shadow := codec.MintShadowRoute("/v2-internal/ops", sid, now, 0, watermark.FlagCanaryRoute)
			scope := codec.MintTenantScope(sid, now, 1, watermark.FlagCanaryRoute)
			for i := 0; i < 20; i++ {
				req := httptest.NewRequest(http.MethodGet, shadow, nil)
				req.Header.Set("X-Tenant-Scope", scope)
				res := eng.Synthesize(req, sid, i+1, watermark.FlagCanaryRoute, codec.InspectRequest(req), now)
				if res.StatusCode != http.StatusOK || res.Depth != 2 {
					t.Errorf("unexpected response status=%d depth=%d", res.StatusCode, res.Depth)
				}
			}
		}(g)
	}
	wg.Wait()
}
