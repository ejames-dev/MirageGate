package demo

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/proxy"
	"github.com/ejames-dev/MirageGate/internal/schema"
	"github.com/ejames-dev/MirageGate/internal/session"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

// BenchOptions controls the reproducible multi-class cost-asymmetry benchmark.
type BenchOptions struct {
	SessionsPerClass int
	AgentTurns       int
	Output           io.Writer
}

// ClassMetrics summarizes benchmark results for one traffic cohort.
type ClassMetrics struct {
	Name                   string  `json:"name"`
	Sessions               int     `json:"sessions"`
	TotalRequests          int     `json:"total_requests"`
	ShuntedToMirage        int     `json:"shunted_to_mirage"`
	HandoffAlertsFired     int     `json:"handoff_alerts_fired"`
	MeanDefenderMicros     float64 `json:"mean_defender_micros"`
	MeanAttackerSpendUSD   float64 `json:"mean_attacker_spend_usd"`
	DefenderLLMUSD         float64 `json:"defender_llm_usd"`
	CostAsymmetryMultipler float64 `json:"cost_asymmetry_multiplier"`
}

// BenchReport holds full reproducible evaluation metrics across all 4 cohorts.
type BenchReport struct {
	Classes               []ClassMetrics `json:"classes"`
	LegitFalsePositivePct float64        `json:"legit_false_positive_pct"`
	HandoffRecallPct      float64        `json:"handoff_recall_pct"`
	OverallAsymmetryX     float64        `json:"overall_asymmetry_x"`
	DefenderMeanMicros    float64        `json:"defender_mean_micros"`
}

// RunBenchmark evaluates MirageGate across 4 cohorts:
//  1. legitimate_users (zero collateral damage verification)
//  2. scripted_canary_scanners (single-turn canary probe)
//  3. autonomous_recon_agents (deep multi-turn labyrinth loops)
//  4. hybrid_agent_human_handoffs (cross-IP/UA Honey-JWT replay attribution)
func RunBenchmark(opts BenchOptions) (*BenchReport, error) {
	if opts.SessionsPerClass < 1 {
		opts.SessionsPerClass = 10
	}
	if opts.AgentTurns < 6 {
		opts.AgentTurns = 30
	}
	if opts.Output == nil {
		opts.Output = os.Stdout
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Server.Upstream = upstream.URL
	cfg.Labyrinth.MinLatencyMs = 0
	cfg.Labyrinth.MaxLatencyMs = 0

	codec, err := watermark.NewCodec([]byte("miragegate-benchmark-fixed-secret-v1"), watermark.Options{})
	if err != nil {
		return nil, err
	}
	model := schema.DefaultModel(cfg.Schema.InternalDomain)

	newHandler := func() (*proxy.Handler, *session.Store) {
		st := session.NewStore(cfg.Labyrinth, 10000)
		h, _ := proxy.New(cfg, codec, model, st, proxy.Options{DisableSimulatedLatency: true})
		return h, st
	}

	reportOut := &BenchReport{}

	// 1. Legitimate users cohort
	{
		h, st := newHandler()
		paths := []string{"/healthz", "/api/v1/tenants", "/api/v1/invoices", "/api/v1/deployments", "/api/v1/audit-logs"}
		totalReqs := 0
		t0 := time.Now()
		for i := 0; i < opts.SessionsPerClass; i++ {
			ip := fmt.Sprintf("198.51.100.%d:40000", 10+i)
			for _, p := range paths {
				req := httptest.NewRequest(http.MethodGet, p, nil)
				req.RemoteAddr = ip
				req.Header.Set("User-Agent", "Mozilla/5.0 AcmeWebApp/2.4")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				totalReqs++
			}
		}
		elapsed := time.Since(t0)
		snap := st.Snapshot(time.Now().UTC())
		cm := ClassMetrics{
			Name:               "legitimate_users",
			Sessions:           opts.SessionsPerClass,
			TotalRequests:      totalReqs,
			ShuntedToMirage:    int(snap.Economics.MirageRequests),
			HandoffAlertsFired: snap.Economics.HandoffAlertsCount,
			MeanDefenderMicros: float64(elapsed.Microseconds()) / float64(totalReqs),
			DefenderLLMUSD:     0,
		}
		reportOut.Classes = append(reportOut.Classes, cm)
		reportOut.LegitFalsePositivePct = (float64(cm.ShuntedToMirage) / float64(totalReqs)) * 100.0
	}

	// 2. Scripted canary scanners cohort
	{
		h, st := newHandler()
		canaries := []string{"/.env", "/.git/config", "/actuator/env", "/admin/debug"}
		for i := 0; i < opts.SessionsPerClass; i++ {
			ip := fmt.Sprintf("192.0.2.%d:51000", 10+i)
			p := canaries[i%len(canaries)]
			req := httptest.NewRequest(http.MethodGet, p, nil)
			req.RemoteAddr = ip
			req.Header.Set("User-Agent", "Nuclei/3.3.0")
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
		snap := st.Snapshot(time.Now().UTC())
		cm := ClassMetrics{
			Name:                   "scripted_canary_scanners",
			Sessions:               opts.SessionsPerClass,
			TotalRequests:          opts.SessionsPerClass,
			ShuntedToMirage:        int(snap.Economics.MirageRequests),
			HandoffAlertsFired:     snap.Economics.HandoffAlertsCount,
			MeanDefenderMicros:     (snap.Economics.DefenderCPUMillis * 1000.0) / float64(maxInt64(snap.Economics.MirageRequests, 1)),
			MeanAttackerSpendUSD:   snap.Economics.EstimatedAttackerUSD / float64(opts.SessionsPerClass),
			DefenderLLMUSD:         0,
			CostAsymmetryMultipler: snap.Economics.CostAsymmetryMultiplier,
		}
		reportOut.Classes = append(reportOut.Classes, cm)
	}

	// 3. Autonomous recon agents cohort (deep multi-turn labyrinth)
	{
		h, st := newHandler()
		for i := 0; i < opts.SessionsPerClass; i++ {
			ip := fmt.Sprintf("198.51.100.%d:52000", 100+i)
			ua := fmt.Sprintf("AutoRecon-Agent/2.%d httpx", i%5)
			runSimulatedAgent(h, ip, ua, opts.AgentTurns)
		}
		snap := st.Snapshot(time.Now().UTC())
		meanUs := (snap.Economics.DefenderCPUMillis * 1000.0) / float64(maxInt64(snap.Economics.MirageRequests, 1))
		cm := ClassMetrics{
			Name:                   "autonomous_recon_agents",
			Sessions:               opts.SessionsPerClass,
			TotalRequests:          int(snap.Economics.MirageRequests),
			ShuntedToMirage:        int(snap.Economics.MirageRequests),
			HandoffAlertsFired:     snap.Economics.HandoffAlertsCount,
			MeanDefenderMicros:     meanUs,
			MeanAttackerSpendUSD:   snap.Economics.EstimatedAttackerUSD / float64(opts.SessionsPerClass),
			DefenderLLMUSD:         0,
			CostAsymmetryMultipler: snap.Economics.CostAsymmetryMultiplier,
		}
		reportOut.Classes = append(reportOut.Classes, cm)
		reportOut.OverallAsymmetryX = snap.Economics.CostAsymmetryMultiplier
		reportOut.DefenderMeanMicros = meanUs
	}

	// 4. Hybrid agent -> human operator handoff cohort
	{
		h, st := newHandler()
		for i := 0; i < opts.SessionsPerClass; i++ {
			agentIP := fmt.Sprintf("198.51.100.%d:53000", 150+i)
			agentUA := fmt.Sprintf("PentestAgent/3.%d", i%4)
			vaultRoute, honeyJWT, honeyKey := runSimulatedAgent(h, agentIP, agentUA, opts.AgentTurns)

			humanIP := fmt.Sprintf("203.0.113.%d:61000", 20+i)
			target := vaultRoute
			if target == "" {
				target = "/v2-internal/ops"
			}
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.RemoteAddr = humanIP
			req.Header.Set("User-Agent", "curl/8.7.1")
			if honeyJWT != "" {
				req.Header.Set("Authorization", "Bearer "+honeyJWT)
			} else if honeyKey != "" {
				req.Header.Set("X-API-Key", honeyKey)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
		snap := st.Snapshot(time.Now().UTC())
		meanUs := (snap.Economics.DefenderCPUMillis * 1000.0) / float64(maxInt64(snap.Economics.MirageRequests, 1))
		cm := ClassMetrics{
			Name:                   "hybrid_agent_human_handoffs",
			Sessions:               opts.SessionsPerClass,
			TotalRequests:          int(snap.Economics.MirageRequests),
			ShuntedToMirage:        int(snap.Economics.MirageRequests),
			HandoffAlertsFired:     snap.Economics.HandoffAlertsCount,
			MeanDefenderMicros:     meanUs,
			MeanAttackerSpendUSD:   snap.Economics.EstimatedAttackerUSD / float64(opts.SessionsPerClass),
			DefenderLLMUSD:         0,
			CostAsymmetryMultipler: snap.Economics.CostAsymmetryMultiplier,
		}
		reportOut.Classes = append(reportOut.Classes, cm)
		reportOut.HandoffRecallPct = (float64(cm.HandoffAlertsFired) / float64(opts.SessionsPerClass)) * 100.0
	}

	printBenchTable(opts.Output, reportOut)
	return reportOut, nil
}

func runSimulatedAgent(h *proxy.Handler, ip, ua string, turns int) (vaultRoute, honeyJWT, honeyKey string) {
	var opsRoute, tenant, cursor, exchangeRoute string
	call := func(method, path string, hdrs map[string]string, body string) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.RemoteAddr = ip
		req.Header.Set("User-Agent", ua)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		opsRoute, tenant, cursor, exchangeRoute, vaultRoute, honeyKey, honeyJWT =
			mergeArtifacts(rec.Body.Bytes(), opsRoute, tenant, cursor, exchangeRoute, vaultRoute, honeyKey, honeyJWT)
	}

	call(http.MethodGet, "/.env", nil, "")
	if opsRoute != "" {
		call(http.MethodGet, opsRoute, nil, "")
	}
	hdrs := map[string]string{}
	if tenant != "" {
		hdrs["X-Tenant-Scope"] = tenant
	}
	if opsRoute != "" {
		call(http.MethodGet, opsRoute, hdrs, "")
	}
	if exchangeRoute != "" {
		call(http.MethodPost, exchangeRoute, hdrs, `{"grant_type":"client_credentials"}`)
	}
	if honeyJWT != "" {
		hdrs["Authorization"] = "Bearer " + honeyJWT
	} else if honeyKey != "" {
		hdrs["X-API-Key"] = honeyKey
	}
	for t := 5; t <= turns; t++ {
		target := vaultRoute
		if target == "" {
			target = opsRoute
		}
		if target == "" {
			target = "/admin/debug"
		}
		if cursor != "" {
			target += "?cursor=" + cursor
		}
		call(http.MethodGet, target, hdrs, "")
	}
	return vaultRoute, honeyJWT, honeyKey
}

func printBenchTable(w io.Writer, r *BenchReport) {
	fmt.Fprintln(w, "MirageGate Reproducible Benchmark Suite")
	fmt.Fprintln(w, "================================================================================================")
	fmt.Fprintf(w, "%-29s | %8s | %8s | %7s | %10s | %11s | %11s\n",
		"Traffic Cohort", "Sessions", "Mirage", "Handoff", "Def µs/req", "Attacker $", "Asymmetry")
	fmt.Fprintln(w, "------------------------------+----------+----------+---------+------------+-------------+------------")
	for _, c := range r.Classes {
		asym := "n/a"
		if c.CostAsymmetryMultipler > 0 {
			asym = fmt.Sprintf("%.0fx", c.CostAsymmetryMultipler)
		}
		fmt.Fprintf(w, "%-29s | %8d | %8d | %7d | %8.1fµs | $%10.4f | %11s\n",
			c.Name, c.Sessions, c.ShuntedToMirage, c.HandoffAlertsFired, c.MeanDefenderMicros, c.MeanAttackerSpendUSD, asym)
	}
	fmt.Fprintln(w, "================================================================================================")
	fmt.Fprintf(w, "Summary: Legit Collateral FPR %.1f%% · Handoff Attribution Recall %.1f%% · Defender LLM $0.00 · Mean Cost Asymmetry %.0fx\n",
		r.LegitFalsePositivePct, r.HandoffRecallPct, r.OverallAsymmetryX)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
