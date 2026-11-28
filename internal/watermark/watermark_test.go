package watermark

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMintVerifyAllBreadcrumbKinds(t *testing.T) {
	codec, err := NewCodec([]byte("miragegate-test-master-secret-32bytes"), Options{
		APIKeyPrefix: "mg_live_",
		JWTIssuer:    "auth.internal.test",
		JWTAudience:  "api.test",
	})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}

	sid := codec.DeriveSessionID("198.51.100.42", "AutoRecon-Agent/2.4")
	now := time.Unix(1795800000, 0).UTC()
	flags := FlagCanaryRoute | FlagTamperedJWT

	cases := []struct {
		name     string
		artifact string
		wantKind Kind
		depth    uint8
	}{
		{"shadow_route", codec.MintShadowRoute("/v2-internal/vault/export", sid, now, 3, flags), KindShadowRoute, 3},
		{"shadow_route_suffixed_json", codec.MintShadowRoute("/v2-internal/ops", sid, now, 1, flags) + ".json", KindShadowRoute, 1},
		{"api_key", codec.MintAPIKey(sid, now, 2, flags), KindAPIKey, 2},
		{"honey_jwt", codec.MintHoneyJWT(sid, now, 3, flags, "svc-exporter"), KindHoneyJWT, 3},
		{"tenant_scope", codec.MintTenantScope(sid, now, 1, flags), KindTenantScope, 1},
		{"cursor", codec.MintCursor(sid, now, 2, flags), KindCursor, 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := codec.VerifyAny(tc.artifact)
			if err != nil {
				t.Fatalf("VerifyAny(%q) failed: %v", tc.artifact, err)
			}
			if b.Kind != tc.wantKind {
				t.Fatalf("kind mismatch: got %v, want %v", b.Kind, tc.wantKind)
			}
			if b.SessionID != sid {
				t.Fatalf("session mismatch: got %x, want %x", b.SessionID, sid)
			}
			if b.Depth != tc.depth {
				t.Fatalf("depth mismatch: got %d, want %d", b.Depth, tc.depth)
			}
			if !b.IssuedAt.Equal(now) {
				t.Fatalf("issuedAt mismatch: got %v, want %v", b.IssuedAt, now)
			}
			if b.Flags != flags {
				t.Fatalf("flags mismatch: got %v, want %v", b.Flags, flags)
			}
		})
	}
}

func TestWeakSecretRejected(t *testing.T) {
	if _, err := NewCodec([]byte("too-short"), Options{}); err != ErrWeakSecret {
		t.Fatalf("expected ErrWeakSecret for short secret, got %v", err)
	}
}

func TestTamperedArtifactsRejected(t *testing.T) {
	codec, err := NewCodec([]byte("secret-a-0123456789abcdef"), Options{})
	if err != nil {
		t.Fatalf("NewCodec A: %v", err)
	}
	other, err := NewCodec([]byte("secret-b-0123456789abcdef"), Options{})
	if err != nil {
		t.Fatalf("NewCodec B: %v", err)
	}

	sid := uint64(0xdeadbeefcafebabe)
	now := time.Now().UTC()

	apiKey := codec.MintAPIKey(sid, now, 2, FlagCanaryRoute)
	if _, err := other.VerifyAny(apiKey); err == nil {
		t.Fatal("expected verification failure under different secret")
	}

	mutated := apiKey[:len(apiKey)-1]
	if apiKey[len(apiKey)-1] == 'A' {
		mutated += "B"
	} else {
		mutated += "A"
	}
	if _, err := codec.VerifyAny(mutated); err == nil {
		t.Fatal("expected verification failure on tampered API key")
	}

	jwtTok := codec.MintHoneyJWT(sid, now, 3, FlagCanaryRoute, "svc")
	parts := strings.Split(jwtTok, ".")
	badJWT := parts[0] + "." + parts[1] + ".invalidsignature"
	if _, err := codec.VerifyHoneyJWT(badJWT); err == nil {
		t.Fatal("expected verification failure on tampered JWT")
	}

	// Oversized input must fail fast without CPU amplification.
	huge := strings.Repeat("AQE7D9uC_29I3WsLAvcDIRsGyTh5iVEy/", 200)
	if _, err := codec.VerifyAny(huge); err != ErrInvalidFormat {
		t.Fatalf("expected ErrInvalidFormat for oversized artifact, got %v", err)
	}
}

func TestInspectRequestFindsMultipleSourcesAndMultiValueHeaders(t *testing.T) {
	codec, err := NewCodec([]byte("inspect-secret-0123456789abcdef"), Options{})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	sid := uint64(0x1122334455667788)
	now := time.Now().UTC()

	route := codec.MintShadowRoute("/v2-internal/vault/export", sid, now, 3, FlagCanaryRoute)
	jwtTok := codec.MintHoneyJWT(sid, now, 3, FlagCanaryRoute, "svc-export")
	tenant := codec.MintTenantScope(sid, now, 1, FlagCanaryRoute)

	req := httptest.NewRequest(http.MethodGet, route+"?format=json", nil)
	// Put a decoy header first to ensure InspectRequest scans ALL header values.
	req.Header.Add("Authorization", "Bearer decoy-opaque-token")
	req.Header.Add("Authorization", "Bearer "+jwtTok)
	req.Header.Set("X-Tenant-Scope", tenant)

	found := codec.InspectRequest(req)
	if len(found) != 3 {
		t.Fatalf("expected 3 verified breadcrumbs, got %d: %+v", len(found), found)
	}
	for _, b := range found {
		if b.SessionID != sid {
			t.Fatalf("wrong session id %x", b.SessionID)
		}
	}
}
