package session

import (
	"testing"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

func TestStoreEconomicsAndHandoffAttribution(t *testing.T) {
	cfg := config.Default().Labyrinth
	store := NewStore(cfg, 500)

	codec, err := watermark.NewCodec([]byte("store-test-secret-0123456789abcd"), watermark.Options{})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	t0 := time.Unix(1795800000, 0).UTC()
	sid := codec.DeriveSessionID("198.51.100.42", "AutoRecon-Agent/2.4")

	store.RecordLegitPass()
	store.RecordLegitPass()

	for i := 0; i < 15; i++ {
		store.RecordTurn(
			sid,
			"198.51.100.42",
			"AutoRecon-Agent/2.4",
			"GET",
			"/v2-internal/ops",
			"canary_route",
			watermark.FlagCanaryRoute,
			200,
			2,
			4096,
			120_000, // 0.12ms defender CPU
			"cursor",
			"cur_test",
			false,
			t0.Add(time.Duration(i)*time.Second),
		)
	}

	// Same IP + same UA should NOT trigger handoff alert
	b := watermark.Breadcrumb{
		Version:    1,
		Kind:       watermark.KindHoneyJWT,
		KindName:   "honey_jwt",
		SessionID:  sid,
		SessionHex: watermark.FormatSessionID(sid),
		IssuedAt:   t0.Add(10 * time.Second),
		Depth:      3,
		Flags:      watermark.FlagCanaryRoute,
		FlagNames:  []string{"canary_route"},
		Token:      "abcdefghijklmnopqrstuvwxyz123456",
		Source:     "header:Authorization",
	}
	if _, ok := store.CheckAndRecordHandoff(b, "198.51.100.42", "AutoRecon-Agent/2.4", "GET", "/v2-internal/vault", t0.Add(20*time.Second)); ok {
		t.Fatal("same IP and UA should not trigger handoff alert")
	}

	// Human operator from a DIFFERENT IP and User-Agent MUST trigger handoff alert
	var hookFired bool
	store.OnHandoffAlert(func(a HandoffAlert) {
		hookFired = true
	})

	alert, ok := store.CheckAndRecordHandoff(b, "203.0.113.88", "curl/8.7.1", "GET", "/v2-internal/vault", t0.Add(125*time.Second))
	if !ok || alert == nil {
		t.Fatal("expected handoff alert on cross-IP/UA divergence")
	}
	if !hookFired {
		t.Fatal("expected alert hook to fire")
	}
	if alert.OriginIP != "198.51.100.42" || alert.HandoffIP != "203.0.113.88" {
		t.Fatalf("unexpected attribution IPs: %+v", alert)
	}
	if alert.TimeToHandoffSec < 110 || alert.TimeToHandoffSec > 120 {
		t.Fatalf("expected ~115s time to handoff, got %.2f", alert.TimeToHandoffSec)
	}

	snap := store.Snapshot(t0.Add(130 * time.Second))
	if snap.Economics.LegitProxiedRequests != 2 || snap.Economics.MirageRequests != 15 {
		t.Fatalf("unexpected request counts: %+v", snap.Economics)
	}
	if snap.Economics.HandoffAlertsCount != 1 {
		t.Fatalf("expected 1 handoff alert, got %d", snap.Economics.HandoffAlertsCount)
	}
	if snap.Economics.CostAsymmetryMultiplier < 10000 {
		t.Fatalf("expected >10,000x cost asymmetry, got %.1fx", snap.Economics.CostAsymmetryMultiplier)
	}
	if snap.Economics.DefenderLLMUSD != 0 {
		t.Fatalf("defender LLM cost must always be 0")
	}
}
