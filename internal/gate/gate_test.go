package gate

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

func b64url(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func makeJWT(headerJSON, payloadJSON, sig string) string {
	return b64url(headerJSON) + "." + b64url(payloadJSON) + "." + sig
}

func TestNewCIDRValidation(t *testing.T) {
	cfg := config.Default().Gate
	cfg.BypassCIDRs = []string{"10.0.0.0/8", "fd00::/8"}
	cfg.TrustedProxies = []string{"127.0.0.1/32", "10.0.0.0/8"}
	if _, err := New(cfg); err != nil {
		t.Fatalf("expected valid CIDRs to succeed, got %v", err)
	}

	cfg.BypassCIDRs = []string{"not-a-cidr"}
	if _, err := New(cfg); err == nil {
		t.Fatal("expected error for invalid bypass CIDR")
	}
}

func TestClientIPTrustedProxyEnforcement(t *testing.T) {
	// Untrusted default: X-Forwarded-For / X-Real-IP MUST be ignored (anti-spoofing).
	untrustedGate, err := New(config.Default().Gate)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	spoofReq := httptest.NewRequest(http.MethodGet, "/.env", nil)
	spoofReq.RemoteAddr = "198.51.100.77:54321"
	spoofReq.Header.Set("X-Forwarded-For", "10.0.0.1")
	spoofReq.Header.Set("X-Real-IP", "10.0.0.2")
	if got := untrustedGate.ClientIP(spoofReq); got != "198.51.100.77" {
		t.Fatalf("untrusted XFF must be ignored; got %q, want 198.51.100.77", got)
	}

	// Trusted proxy configured: walk X-Forwarded-For right-to-left skipping trusted hops.
	cfg := config.Default().Gate
	cfg.TrustedProxies = []string{"127.0.0.1/32", "10.0.0.0/8"}
	trustedGate, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	cases := []struct {
		name   string
		xff    string
		xri    string
		remote string
		want   string
	}{
		{
			name:   "xff_right_to_left_ignores_attacker_left_spoof",
			xff:    "10.0.0.99, 203.0.113.5, 10.0.0.1, 10.0.0.2",
			remote: "127.0.0.1:43210",
			want:   "203.0.113.5",
		},
		{
			name:   "xff_single_client_with_port",
			xff:    "203.0.113.5:51234",
			remote: "127.0.0.1:43210",
			want:   "203.0.113.5",
		},
		{
			name:   "x_real_ip_fallback",
			xri:    "198.51.100.9",
			remote: "127.0.0.1:43210",
			want:   "198.51.100.9",
		},
		{
			name:   "malformed_xff_falls_back_to_remote_addr",
			xff:    "not-an-ip-injection",
			remote: "127.0.0.1:43210",
			want:   "127.0.0.1",
		},
		{
			name:   "untrusted_peer_ignores_xff_even_when_proxies_configured",
			xff:    "10.0.0.5",
			remote: "192.0.2.44:54321",
			want:   "192.0.2.44",
		},
		{
			name:   "remote_addr_ipv6",
			remote: "[2001:db8::1]:8443",
			want:   "2001:db8::1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
			req.RemoteAddr = tc.remote
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.xri != "" {
				req.Header.Set("X-Real-IP", tc.xri)
			}
			if got := trustedGate.ClientIP(req); got != tc.want {
				t.Fatalf("ClientIP() = %q, want %q", got, tc.want)
			}
		})
	}

	if got := ExtractClientIP(nil); got != "" {
		t.Fatalf("ExtractClientIP(nil) = %q, want empty", got)
	}
}

func TestBypassPriorityOverAdversarialTriggers(t *testing.T) {
	cfg := config.Default().Gate
	cfg.BypassCIDRs = []string{"10.20.0.0/16", "fd12::/16"}
	cfg.BypassPaths = []string{"/healthz", "/readyz", "/static/"}
	cfg.BypassHeader = "X-Internal-Gateway-Verified"
	cfg.BypassHeaderValue = "edge-secret-token"
	cfg.WAFShuntValue = "1"

	g, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	t.Run("bypass_path_beats_waf_jwt_and_active_session", func(t *testing.T) {
		for _, p := range []string{"/healthz", "/healthz/live", "/static/app.js", "/static/"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.Header.Set(cfg.WAFShuntHeader, cfg.WAFShuntValue)
			req.Header.Set("Authorization", "Bearer "+makeJWT(`{"alg":"none"}`, `{"sub":"1"}`, ""))
			dec := g.Evaluate(req, "198.51.100.5", []byte(`{"query":"{ __schema { types { name } } }"}`), true)
			if dec.Action != ActionBypass {
				t.Fatalf("path %q: got action %q, want %q", p, dec.Action, ActionBypass)
			}
		}
	})

	t.Run("path_traversal_and_encoded_slash_never_bypass", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/static/../.env", nil)
		dec := g.Evaluate(req, "198.51.100.5", nil, false)
		if dec.Action != ActionMirage || dec.Trigger != "canary_route" {
			t.Fatalf("expected traversal to /.env to trigger canary_route, got %+v", dec)
		}

		// Encoded traversal attempting to match /healthz via RawPath mismatch must NOT bypass.
		reqEnc := httptest.NewRequest(http.MethodGet, "/api/v1/secret/..%2f..%2f..%2fhealthz", nil)
		if bypassed, _ := g.IsBypassPath(reqEnc); bypassed {
			t.Fatal("encoded traversal path must never match IsBypassPath")
		}
	})

	t.Run("non_segment_prefix_does_not_bypass", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz2", nil)
		req.Header.Set(cfg.WAFShuntHeader, cfg.WAFShuntValue)
		dec := g.Evaluate(req, "198.51.100.5", nil, false)
		if dec.Action != ActionMirage || dec.Trigger != "waf_shunt" {
			t.Fatalf("expected /healthz2 not to bypass, got %+v", dec)
		}
	})

	t.Run("bypass_cidr_ipv4_ipv6_and_mapped", func(t *testing.T) {
		for _, ip := range []string{"10.20.3.4", "fd12::42", "::ffff:10.20.9.9"} {
			req := httptest.NewRequest(http.MethodGet, "/.env", nil)
			req.Header.Set(cfg.WAFShuntHeader, cfg.WAFShuntValue)
			dec := g.Evaluate(req, ip, nil, true)
			if dec.Action != ActionBypass {
				t.Fatalf("ip %q: got action %q, want %q", ip, dec.Action, ActionBypass)
			}
		}
	})

	t.Run("bypass_header_exact_match_required", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.Header.Set(cfg.BypassHeader, cfg.BypassHeaderValue)
		dec := g.Evaluate(req, "198.51.100.5", nil, true)
		if dec.Action != ActionBypass {
			t.Fatalf("matching bypass header: got %+v, want bypass", dec)
		}

		badReq := httptest.NewRequest(http.MethodGet, "/.env", nil)
		badReq.Header.Set(cfg.BypassHeader, "wrong-value")
		badDec := g.Evaluate(badReq, "198.51.100.5", nil, false)
		if badDec.Action != ActionMirage || badDec.Trigger != "canary_route" {
			t.Fatalf("wrong bypass header value should not bypass, got %+v", badDec)
		}
	})
}

func TestWAFShuntAndCanaryRoutes(t *testing.T) {
	cfg := config.Default().Gate
	cfg.WAFShuntValue = "1"
	g, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	wafReq := httptest.NewRequest(http.MethodGet, "/.env", nil)
	wafReq.Header.Set(cfg.WAFShuntHeader, cfg.WAFShuntValue)
	dec := g.Evaluate(wafReq, "198.51.100.10", nil, false)
	if dec.Action != ActionMirage || dec.Trigger != "waf_shunt" || dec.Flags != watermark.FlagWAFShunt {
		t.Fatalf("unexpected waf_shunt decision: %+v", dec)
	}

	canaryPaths := []string{
		"/.env",
		"/.ENV",
		"/.env.production",
		"/.env;v=1",
		"/actuator/env;x=1",
		"/Admin/Debug",
		"/debug/pprof/heap",
		"/api/v1/../../.git/config",
		"/API/V1/ADMIN/CONFIG/export",
	}
	for _, p := range canaryPaths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		dec := g.Evaluate(req, "198.51.100.10", nil, false)
		if dec.Action != ActionMirage || dec.Trigger != "canary_route" || dec.Flags != watermark.FlagCanaryRoute {
			t.Fatalf("path %q: expected canary_route mirage, got %+v", p, dec)
		}
	}

	for _, p := range []string{"/api/v1/tenants", "/api/v1/invoices/1001", "/"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		dec := g.Evaluate(req, "198.51.100.10", nil, false)
		if dec.Action != ActionPass {
			t.Fatalf("clean path %q: got %+v, want pass", p, dec)
		}
	}
}

func TestTamperedVsValidJWT(t *testing.T) {
	cfg := config.Default().Gate
	g, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	validSig := b64url("realistic-signature-bytes-32-chars!!")

	tamperedCases := []struct {
		name string
		auth string
	}{
		{"alg_none_lower", "Bearer " + makeJWT(`{"alg":"none","typ":"JWT"}`, `{"sub":"admin"}`, validSig)},
		{"alg_none_upper", "Bearer " + makeJWT(`{"alg":"NONE","typ":"JWT"}`, `{"sub":"admin"}`, validSig)},
		{"alg_none_empty_sig", "Bearer " + makeJWT(`{"alg":"none","typ":"JWT"}`, `{"sub":"admin"}`, "")},
		{"empty_alg", "Bearer " + makeJWT(`{"alg":"","typ":"JWT"}`, `{"sub":"admin"}`, validSig)},
		{"missing_alg", "Bearer " + makeJWT(`{"typ":"JWT"}`, `{"sub":"admin"}`, validSig)},
		{"empty_signature_hs256", "Bearer " + makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"user"}`, "")},
		{"missing_signature_two_part", "Bearer " + b64url(`{"alg":"HS256","typ":"JWT"}`) + "." + b64url(`{"sub":"user"}`)},
		{"malformed_b64_payload", "Bearer " + b64url(`{"alg":"HS256"}`) + ".!!!not-base64!!!." + validSig},
		{"malformed_b64_header", "Bearer !!!not-base64!!!." + b64url(`{"sub":"user"}`) + "." + validSig},
		{"malformed_b64_signature", "Bearer " + makeJWT(`{"alg":"RS256"}`, `{"sub":"user"}`, "bad+sig/with=chars!")},
		{"non_json_payload", "Bearer " + b64url(`{"alg":"HS256"}`) + "." + b64url("not-json") + "." + validSig},
		{"extra_fourth_segment", "Bearer " + makeJWT(`{"alg":"HS256"}`, `{"sub":"user"}`, validSig) + ".extra"},
	}

	for _, tc := range tamperedCases {
		t.Run("tampered/"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
			req.Header.Set("Authorization", tc.auth)
			dec := g.Evaluate(req, "198.51.100.20", nil, false)
			if dec.Action != ActionMirage || dec.Trigger != "tampered_jwt" || dec.Flags != watermark.FlagTamperedJWT {
				t.Fatalf("case %s: expected tampered_jwt mirage, got %+v", tc.name, dec)
			}
		})
	}

	validCases := []struct {
		name string
		auth string
	}{
		{"valid_rs256", "Bearer " + makeJWT(`{"alg":"RS256","typ":"JWT","kid":"k1"}`, `{"sub":"user-42","exp":1999999999}`, validSig)},
		{"valid_es256", "Bearer " + makeJWT(`{"alg":"ES256","typ":"JWT"}`, `{"sub":"user-42","scope":"read"}`, validSig)},
		{"valid_hs256", "Bearer " + makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"svc-billing","iat":1795800000}`, validSig)},
		{"opaque_bearer_token", "Bearer sk_live_9a8b7c6d5e4f3a2b1c0d"},
		{"opaque_dotted_token", "Bearer app.v1.secretkey12345"},
		{"opaque_short_segment_token", "Bearer app.v.secret+with/chars="},
		{"basic_auth", "Basic dXNlcjpwYXNz"},
		{"empty_auth", ""},
	}

	for _, tc := range validCases {
		t.Run("clean/"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			dec := g.Evaluate(req, "198.51.100.20", nil, false)
			if dec.Action != ActionPass {
				t.Fatalf("case %s: expected pass, got %+v", tc.name, dec)
			}
		})
	}

	codec, err := watermark.NewCodec([]byte("jwt-interop-secret-32bytes-test!"), watermark.Options{})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	honeyJWT := codec.MintHoneyJWT(0x11223344, time.Unix(1795800000, 0).UTC(), 3, watermark.FlagCanaryRoute, "svc-staging-exporter")
	honeyReq := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	honeyReq.Header.Set("Authorization", "Bearer "+honeyJWT)
	if dec := g.Evaluate(honeyReq, "198.51.100.20", nil, false); dec.Action != ActionPass {
		t.Fatalf("valid Honey-JWT must not trigger tampered_jwt, got %+v", dec)
	}
}

func TestGraphQLIntrospectionScopedAndUnicodeAware(t *testing.T) {
	cfg := config.Default().Gate
	g, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Body probes including JSON unicode-escaped __schema
	for _, body := range []string{
		`{"query":"query IntrospectionQuery { __schema { queryType { name } } }"}`,
		`{"query":"{ __type(name: \"Invoice\") { fields { name } } }"}`,
		`{"query":"{ \u005f\u005fschema { types { name } } }"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		dec := g.Evaluate(req, "198.51.100.30", []byte(body), false)
		if dec.Action != ActionMirage || dec.Trigger != "graphql_introspection" || dec.Flags != watermark.FlagGraphQLIntrospection {
			t.Fatalf("body %q: expected graphql_introspection, got %+v", body, dec)
		}
	}

	// Non-GraphQL REST endpoint containing "__type" discriminator MUST NOT false-positive!
	restReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", nil)
	restDec := g.Evaluate(restReq, "198.51.100.30", []byte(`{"__type":"InvoiceCreated","id":"evt_1"}`), false)
	if restDec.Action != ActionPass {
		t.Fatalf("REST payload with __type must not trigger graphql_introspection, got %+v", restDec)
	}

	// Legitimate GraphQL query using __typename MUST NOT false-positive.
	legitBody := []byte(`{"query":"query GetUser { user(id: \"42\") { __typename id email } }"}`)
	legitReq := httptest.NewRequest(http.MethodPost, "/graphql?op=GetUser", nil)
	if dec := g.Evaluate(legitReq, "198.51.100.30", legitBody, false); dec.Action != ActionPass {
		t.Fatalf("__typename must not trigger introspection, got %+v", dec)
	}
}

func TestIDORVelocitySlidingWindowAndBounds(t *testing.T) {
	cfg := config.Default().Gate
	cfg.IDORVelocityThreshold = 4
	cfg.IDORWindowSeconds = 30

	g, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ip := "198.51.100.55"
	ua := "AutoRecon-Agent/2.4"
	base := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)

	g.ObserveUpstreamStatus(ip, ua, "/api/v1/tenants", http.StatusNotFound, base)
	g.ObserveUpstreamStatus(ip, ua, "/api/v1/invoices/1001", http.StatusOK, base)
	for i := 0; i < 6; i++ {
		g.ObserveUpstreamStatus(ip, ua, "/api/v1/invoices/1001", http.StatusNotFound, base.Add(time.Duration(i)*time.Second))
	}

	probe := httptest.NewRequest(http.MethodGet, "/api/v1/invoices/1099", nil)
	probe.Header.Set("User-Agent", ua)
	if dec := g.Evaluate(probe, ip, nil, false); dec.Action != ActionPass {
		t.Fatalf("expected pass with only 1 distinct ID path, got %+v", dec)
	}

	g.ObserveUpstreamStatus(ip, ua, "/api/v1/tenants/550e8400-e29b-41d4-a716-446655440000", http.StatusForbidden, base.Add(6*time.Second))
	g.ObserveUpstreamStatus(ip, ua, "/api/v1/orders/ord_8821", http.StatusUnauthorized, base.Add(7*time.Second))
	g.ObserveUpstreamStatus(ip, ua, "/api/v1/invoices/1002", http.StatusNotFound, base.Add(8*time.Second))
	dec := g.Evaluate(probe, ip, nil, false)
	if dec.Action != ActionMirage || dec.Trigger != "idor_velocity" || dec.Flags != watermark.FlagIDORVelocity {
		t.Fatalf("expected idor_velocity trigger at threshold, got %+v", dec)
	}

	g.ObserveUpstreamStatus(ip, ua, "/api/v1/invoices/9999", http.StatusNotFound, base.Add(45*time.Second))
	if expiredDec := g.Evaluate(probe, ip, nil, false); expiredDec.Action != ActionPass {
		t.Fatalf("expected expired IDOR paths to evict leaving count=1, got %+v", expiredDec)
	}
}

func TestGateConcurrentSafety(t *testing.T) {
	cfg := config.Default().Gate
	cfg.BypassCIDRs = []string{"10.0.0.0/8"}
	g, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	now := time.Now()
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", id+1)
			for i := 0; i < 40; i++ {
				g.ObserveUpstreamStatus(ip, "scanner/1", fmt.Sprintf("/api/v1/invoices/%d", i), http.StatusNotFound, now.Add(time.Duration(i)*time.Millisecond))
				req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", i), nil)
				req.Header.Set("User-Agent", "scanner/1")
				_ = g.Evaluate(req, ip, nil, false)
			}
		}(worker)
	}
	wg.Wait()
}
