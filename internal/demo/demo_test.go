package demo

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEndToEndLiveDemo(t *testing.T) {
	tmp := t.TempDir()
	ecsPath := filepath.Join(tmp, "alerts.jsonl")
	htmlPath := filepath.Join(tmp, "report.html")

	var buf bytes.Buffer
	summary, err := Run(context.Background(), Options{
		AgentTurns:  18,
		OpenAPIPath: filepath.Join("..", "..", "examples", "openapi_saas.yaml"),
		ECSOutPath:  ecsPath,
		HTMLOutPath: htmlPath,
		Output:      &buf,
	})
	if err != nil {
		t.Fatalf("demo.Run failed: %v", err)
	}
	if summary.UpstreamHits != 3 {
		t.Fatalf("expected 3 real upstream hits (legit actor only), got %d", summary.UpstreamHits)
	}
	if summary.DiscoveredJWT == "" || summary.DiscoveredAPIKey == "" {
		t.Fatalf("expected agent to discover honey JWT and API key; got jwt=%q key=%q", summary.DiscoveredJWT, summary.DiscoveredAPIKey)
	}
	if summary.Snapshot.Economics.HandoffAlertsCount != 1 {
		t.Fatalf("expected 1 critical handoff alert, got %d", summary.Snapshot.Economics.HandoffAlertsCount)
	}
	if summary.Snapshot.Economics.CostAsymmetryMultiplier < 10000 {
		t.Fatalf("expected >10,000x cost asymmetry, got %.1fx", summary.Snapshot.Economics.CostAsymmetryMultiplier)
	}

	ecsBytes, err := os.ReadFile(ecsPath)
	if err != nil || !strings.Contains(string(ecsBytes), `"handoff_attribution"`) {
		t.Fatalf("expected valid ECS JSONL output: err=%v body=%s", err, string(ecsBytes))
	}
	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil || !strings.Contains(string(htmlBytes), "203.0.113.88") {
		t.Fatalf("expected valid HTML report containing handoff IP: err=%v", err)
	}
}

func TestReproducibleBenchmark(t *testing.T) {
	var buf bytes.Buffer
	rep, err := RunBenchmark(BenchOptions{
		SessionsPerClass: 4,
		AgentTurns:       16,
		Output:           &buf,
	})
	if err != nil {
		t.Fatalf("RunBenchmark failed: %v", err)
	}
	if rep.LegitFalsePositivePct != 0.0 {
		t.Fatalf("expected 0.0%% legitimate false positives, got %.2f%%", rep.LegitFalsePositivePct)
	}
	if rep.HandoffRecallPct != 100.0 {
		t.Fatalf("expected 100.0%% handoff attribution recall, got %.2f%%", rep.HandoffRecallPct)
	}
	if rep.OverallAsymmetryX < 10000 {
		t.Fatalf("expected >10,000x cost asymmetry, got %.1fx", rep.OverallAsymmetryX)
	}
}
