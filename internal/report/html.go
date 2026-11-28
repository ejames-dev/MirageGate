package report

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ejames-dev/MirageGate/internal/session"
)

//go:embed templates/report.html templates/console.html
var templateFS embed.FS

var (
	reportTmpl  = template.Must(template.ParseFS(templateFS, "templates/report.html"))
	consoleTmpl = template.Must(template.ParseFS(templateFS, "templates/console.html"))
)

const (
	maxReportTranscriptRows = 100
	maxReportAlerts         = 200
	maxReportSessions       = 200
)

type reportView struct {
	GeneratedAtUTC         string
	AttackerModelName      string
	MirageRequests         string
	TotalResponseBytes     string
	DefenderLLMUSD         string
	DefenderCPUMillis      string
	DefenderComputeUSD     string
	EstimatedAttackerUSD   string
	TotalAttackerInTokens  string
	TotalAttackerOutTokens string
	CostAsymmetryDisplay   string
	CostAsymmetrySub       string
	LegitProxiedRequests   string
	HandoffAlertsCount     int
	Chart                  chartView
	HandoffAlerts          []alertView
	Sessions               []sessionView
	TranscriptCaption      string
	Transcript             []transcriptView
}

type chartView struct {
	HasData         bool
	PeakTokensLabel string
	AvgCPULabel     string
	TotalTurns      int
	GridLines       []chartGridLine
	TokenAreaPath   string
	TokenPoints     string
	CPUPoints       string
	TokenDots       []chartDot
	CPUDots         []chartDot
	XLabels         []chartXLabel
}

type chartGridLine struct {
	Y          string
	LabelY     string
	LeftLabel  string
	RightLabel string
}

type chartDot struct {
	X string
	Y string
}

type chartXLabel struct {
	X     string
	Label string
}

type alertView struct {
	AlertID               string
	StatelessVerified     bool
	TimestampUTC          string
	OriginSessionHex      string
	OriginIP              string
	OriginUA              string
	OriginTrigger         string
	OriginTurns           int
	BreadcrumbKind        string
	BreadcrumbSource      string
	BreadcrumbTokenPrefix string
	BreadcrumbDepth       uint8
	TimeToHandoff         string
	BreadcrumbIssuedUTC   string
	HandoffIP             string
	HandoffUA             string
	HandoffMethod         string
	HandoffPath           string
	DivergenceReasons     []string
	Summary               string
}

type sessionView struct {
	IDHex                string
	OriginIP             string
	OriginUA             string
	Trigger              string
	TurnCount            int
	MaxDepth             int
	EstimatedAttackerUSD string
	DefenderCPUMillis    string
	HandoffDetected      bool
	HandoffCount         int
}

type transcriptView struct {
	IsHandoff         bool
	TimeShortUTC      string
	SessionShort      string
	TurnNumber        int
	ClientIP          string
	UserAgent         string
	Method            string
	Path              string
	Depth             int
	StatusCode        int
	TokensSummary     string
	DefenderCPUMicros string
	MintedKind        string
	Trigger           string
}

// RenderHTMLReport renders a self-contained, zero-CDN, auto-escaped executive
// dark-mode cybersecurity incident report from a proxy state snapshot.
func RenderHTMLReport(snap session.Snapshot) ([]byte, error) {
	view := buildReportView(snap)
	var buf bytes.Buffer
	if err := reportTmpl.Execute(&buf, view); err != nil {
		return nil, fmt.Errorf("report: render HTML report: %w", err)
	}
	return buf.Bytes(), nil
}

// WriteHTMLReport renders an executive HTML report and writes it to path,
// automatically creating any missing parent directories.
func WriteHTMLReport(path string, snap session.Snapshot) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("report: HTML report path must not be empty")
	}
	data, err := RenderHTMLReport(snap)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("report: create HTML report parent directory %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("report: write HTML report %q: %w", path, err)
	}
	return nil
}

func buildReportView(snap session.Snapshot) reportView {
	genAt := snap.GeneratedAt
	if genAt.IsZero() {
		genAt = time.Now().UTC()
	}
	modelName := strings.TrimSpace(snap.Economics.AttackerModelName)
	if modelName == "" {
		modelName = "Frontier Reasoning Reference Model"
	}

	asymDisplay, asymSub := formatAsymmetry(snap.Economics)

	rawAlerts := snap.HandoffAlerts
	if len(rawAlerts) > maxReportAlerts {
		rawAlerts = rawAlerts[len(rawAlerts)-maxReportAlerts:]
	}
	alerts := make([]alertView, 0, len(rawAlerts))
	for _, a := range rawAlerts {
		reasons := make([]string, len(a.DivergenceReasons))
		copy(reasons, a.DivergenceReasons)
		alerts = append(alerts, alertView{
			AlertID:               a.AlertID,
			StatelessVerified:     a.StatelessVerified,
			TimestampUTC:          formatTimestampUTC(a.Timestamp),
			OriginSessionHex:      a.OriginSessionHex,
			OriginIP:              a.OriginIP,
			OriginUA:              a.OriginUA,
			OriginTrigger:         a.OriginTrigger,
			OriginTurns:           a.OriginTurns,
			BreadcrumbKind:        a.BreadcrumbKind,
			BreadcrumbSource:      a.BreadcrumbSource,
			BreadcrumbTokenPrefix: a.BreadcrumbTokenPrefix,
			BreadcrumbDepth:       a.BreadcrumbDepth,
			TimeToHandoff:         fmt.Sprintf("%.2fs", a.TimeToHandoffSec),
			BreadcrumbIssuedUTC:   formatTimestampUTC(a.BreadcrumbIssuedAt),
			HandoffIP:             a.HandoffIP,
			HandoffUA:             a.HandoffUA,
			HandoffMethod:         a.HandoffMethod,
			HandoffPath:           a.HandoffPath,
			DivergenceReasons:     reasons,
			Summary:               a.Summary,
		})
	}

	rawSessions := snap.Sessions
	if len(rawSessions) > maxReportSessions {
		rawSessions = rawSessions[:maxReportSessions]
	}
	sessions := make([]sessionView, 0, len(rawSessions))
	for _, s := range rawSessions {
		sessions = append(sessions, sessionView{
			IDHex:                s.IDHex,
			OriginIP:             s.OriginIP,
			OriginUA:             s.OriginUA,
			Trigger:              s.Trigger,
			TurnCount:            s.TurnCount,
			MaxDepth:             s.MaxDepth,
			EstimatedAttackerUSD: formatUSD(s.EstimatedAttackerUSD),
			DefenderCPUMillis:    fmt.Sprintf("%.2f ms", float64(s.DefenderCPUNanos)/1e6),
			HandoffDetected:      s.HandoffDetected,
			HandoffCount:         s.HandoffCount,
		})
	}

	events := snap.RecentEvents
	totalEvents := len(events)
	caption := fmt.Sprintf("%d recorded event(s)", totalEvents)
	if totalEvents > maxReportTranscriptRows {
		events = events[totalEvents-maxReportTranscriptRows:]
		caption = fmt.Sprintf("Showing latest %d of %d recorded events", maxReportTranscriptRows, totalEvents)
	}
	transcript := make([]transcriptView, 0, len(events))
	for _, ev := range events {
		sessShort := ev.SessionHex
		if len(sessShort) > 12 {
			sessShort = sessShort[:12]
		}
		transcript = append(transcript, transcriptView{
			IsHandoff:         ev.IsHandoff,
			TimeShortUTC:      formatTimeShortUTC(ev.Timestamp),
			SessionShort:      sessShort,
			TurnNumber:        ev.TurnNumber,
			ClientIP:          ev.ClientIP,
			UserAgent:         ev.UserAgent,
			Method:            ev.Method,
			Path:              ev.Path,
			Depth:             ev.Depth,
			StatusCode:        ev.StatusCode,
			TokensSummary:     fmt.Sprintf("%s / %s", formatIntComma(int64(ev.EstTurnInTokens)), formatIntComma(int64(ev.EstTurnOutTokens))),
			DefenderCPUMicros: fmt.Sprintf("%.1f µs", float64(ev.DefenderCPUNanos)/1000.0),
			MintedKind:        ev.MintedKind,
			Trigger:           ev.Trigger,
		})
	}

	return reportView{
		GeneratedAtUTC:         formatTimestampUTC(genAt),
		AttackerModelName:      modelName,
		MirageRequests:         formatIntComma(snap.Economics.MirageRequests),
		TotalResponseBytes:     formatBytes(snap.Economics.TotalResponseBytes),
		DefenderLLMUSD:         formatUSD(snap.Economics.DefenderLLMUSD),
		DefenderCPUMillis:      fmt.Sprintf("%.2f ms", snap.Economics.DefenderCPUMillis),
		DefenderComputeUSD:     formatMicroUSD(snap.Economics.DefenderComputeUSD),
		EstimatedAttackerUSD:   formatUSD(snap.Economics.EstimatedAttackerUSD),
		TotalAttackerInTokens:  formatIntComma(snap.Economics.TotalAttackerInTokens),
		TotalAttackerOutTokens: formatIntComma(snap.Economics.TotalAttackerOutTokens),
		CostAsymmetryDisplay:   asymDisplay,
		CostAsymmetrySub:       asymSub,
		LegitProxiedRequests:   formatIntComma(snap.Economics.LegitProxiedRequests),
		HandoffAlertsCount:     snap.Economics.HandoffAlertsCount,
		Chart:                  buildEconomicsChart(snap.RecentEvents),
		HandoffAlerts:          alerts,
		Sessions:               sessions,
		TranscriptCaption:      caption,
		Transcript:             transcript,
	}
}

type chartPoint struct {
	turnIdx   int
	cumTokens float64
	cpuMicros float64
}

func buildEconomicsChart(events []session.TurnEvent) chartView {
	const (
		plotLeft   = 76.0
		plotRight  = 844.0
		plotTop    = 28.0
		plotBottom = 248.0
		plotW      = plotRight - plotLeft
		plotH      = plotBottom - plotTop
	)

	if len(events) == 0 {
		grid := makeGridLines(10000, 1000, plotTop, plotBottom)
		return chartView{
			HasData:         false,
			PeakTokensLabel: "0 tokens",
			AvgCPULabel:     "0.0 µs / turn",
			TotalTurns:      0,
			GridLines:       grid,
		}
	}

	raw := make([]chartPoint, len(events))
	var cumTokens int64
	var sumCPUMicros float64
	var maxCPUMicros float64
	for i, ev := range events {
		cumTokens += int64(ev.EstTurnInTokens + ev.EstTurnOutTokens)
		cpuMicros := float64(ev.DefenderCPUNanos) / 1000.0
		if cpuMicros < 0 {
			cpuMicros = 0
		}
		sumCPUMicros += cpuMicros
		if cpuMicros > maxCPUMicros {
			maxCPUMicros = cpuMicros
		}
		raw[i] = chartPoint{
			turnIdx:   i + 1,
			cumTokens: float64(cumTokens),
			cpuMicros: cpuMicros,
		}
	}

	avgCPU := sumCPUMicros / float64(len(events))
	sampled := downsampleChartPoints(raw, 64)

	tokenAxisMax := niceCeiling(float64(cumTokens), 1000)
	// Keep right-axis ceiling comfortably above observed µs so the flat O(1)
	// defender line visibly sits near the floor while displaying accurate µs ticks.
	cpuAxisMax := niceCeiling(math.Max(maxCPUMicros*4.5, 500), 100)

	grid := makeGridLines(tokenAxisMax, cpuAxisMax, plotTop, plotBottom)

	n := len(sampled)
	xAt := func(idx int) float64 {
		if n == 1 {
			return plotLeft + plotW/2.0
		}
		return plotLeft + (float64(idx)/float64(n-1))*plotW
	}
	yToken := func(v float64) float64 {
		ratio := clamp01(v / tokenAxisMax)
		return plotBottom - ratio*plotH
	}
	yCPU := func(v float64) float64 {
		ratio := clamp01(v / cpuAxisMax)
		return plotBottom - ratio*plotH
	}

	var tokenPts []string
	var cpuPts []string
	var areaBuilder strings.Builder
	var tokenDots []chartDot
	var cpuDots []chartDot

	dotStep := 1
	if n > 24 {
		dotStep = int(math.Ceil(float64(n) / 24.0))
	}

	for i, pt := range sampled {
		x := xAt(i)
		yt := yToken(pt.cumTokens)
		yc := yCPU(pt.cpuMicros)

		tokenPts = append(tokenPts, fmt.Sprintf("%.1f,%.1f", x, yt))
		cpuPts = append(cpuPts, fmt.Sprintf("%.1f,%.1f", x, yc))

		if i == 0 {
			fmt.Fprintf(&areaBuilder, "M %.1f,%.1f L %.1f,%.1f", x, plotBottom, x, yt)
		} else {
			fmt.Fprintf(&areaBuilder, " L %.1f,%.1f", x, yt)
		}
		if i == n-1 {
			fmt.Fprintf(&areaBuilder, " L %.1f,%.1f Z", x, plotBottom)
		}

		if i%dotStep == 0 || i == n-1 {
			tokenDots = append(tokenDots, chartDot{X: fmt.Sprintf("%.1f", x), Y: fmt.Sprintf("%.1f", yt)})
			cpuDots = append(cpuDots, chartDot{X: fmt.Sprintf("%.1f", x), Y: fmt.Sprintf("%.1f", yc)})
		}
	}

	tokenPointsStr := ""
	cpuPointsStr := ""
	areaPath := ""
	if n > 1 {
		tokenPointsStr = strings.Join(tokenPts, " ")
		cpuPointsStr = strings.Join(cpuPts, " ")
		areaPath = areaBuilder.String()
	}

	xLabels := buildXLabels(sampled, xAt)

	return chartView{
		HasData:         true,
		PeakTokensLabel: fmt.Sprintf("%s tokens", formatIntComma(cumTokens)),
		AvgCPULabel:     fmt.Sprintf("%.1f µs / turn", avgCPU),
		TotalTurns:      len(events),
		GridLines:       grid,
		TokenAreaPath:   areaPath,
		TokenPoints:     tokenPointsStr,
		CPUPoints:       cpuPointsStr,
		TokenDots:       tokenDots,
		CPUDots:         cpuDots,
		XLabels:         xLabels,
	}
}

func makeGridLines(tokenMax, cpuMax, plotTop, plotBottom float64) []chartGridLine {
	const steps = 4
	plotH := plotBottom - plotTop
	lines := make([]chartGridLine, 0, steps+1)
	for i := 0; i <= steps; i++ {
		frac := float64(i) / float64(steps)
		y := plotBottom - frac*plotH
		lines = append(lines, chartGridLine{
			Y:          fmt.Sprintf("%.1f", y),
			LabelY:     fmt.Sprintf("%.1f", y+4.0),
			LeftLabel:  formatCompactTokens(tokenMax * frac),
			RightLabel: formatCompactMicros(cpuMax * frac),
		})
	}
	return lines
}

func buildXLabels(sampled []chartPoint, xAt func(int) float64) []chartXLabel {
	n := len(sampled)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return []chartXLabel{{
			X:     fmt.Sprintf("%.1f", xAt(0)),
			Label: fmt.Sprintf("T%d", sampled[0].turnIdx),
		}}
	}
	const maxTicks = 6
	tickCount := maxTicks
	if n < tickCount {
		tickCount = n
	}
	labels := make([]chartXLabel, 0, tickCount)
	lastIdx := -1
	for i := 0; i < tickCount; i++ {
		idx := int(math.Round(float64(i) * float64(n-1) / float64(tickCount-1)))
		if idx == lastIdx {
			continue
		}
		lastIdx = idx
		labels = append(labels, chartXLabel{
			X:     fmt.Sprintf("%.1f", xAt(idx)),
			Label: fmt.Sprintf("T%d", sampled[idx].turnIdx),
		})
	}
	return labels
}

func downsampleChartPoints(pts []chartPoint, maxPts int) []chartPoint {
	if len(pts) <= maxPts || maxPts < 2 {
		return pts
	}
	out := make([]chartPoint, 0, maxPts)
	n := len(pts)
	for i := 0; i < maxPts; i++ {
		idx := int(math.Round(float64(i) * float64(n-1) / float64(maxPts-1)))
		out = append(out, pts[idx])
	}
	return out
}

func niceCeiling(val, minFloor float64) float64 {
	if val < minFloor || math.IsNaN(val) || math.IsInf(val, 0) {
		return minFloor
	}
	exp := math.Pow(10, math.Floor(math.Log10(val)))
	norm := val / exp
	var nice float64
	switch {
	case norm <= 1.2:
		nice = 1.2
	case norm <= 1.5:
		nice = 1.5
	case norm <= 2.0:
		nice = 2.0
	case norm <= 2.5:
		nice = 2.5
	case norm <= 3.0:
		nice = 3.0
	case norm <= 4.0:
		nice = 4.0
	case norm <= 5.0:
		nice = 5.0
	case norm <= 6.0:
		nice = 6.0
	case norm <= 8.0:
		nice = 8.0
	default:
		nice = 10.0
	}
	return nice * exp
}

func clamp01(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func formatAsymmetry(econ session.EconomicsSummary) (string, string) {
	m := econ.CostAsymmetryMultiplier
	if math.IsNaN(m) || math.IsInf(m, 0) || m >= float64(math.MaxInt64/2) {
		if econ.EstimatedAttackerUSD > 0 {
			return ">1,000,000,000x", ">10,000x defender economic advantage"
		}
		return "0x", "Awaiting adversarial labyrinth traffic"
	}
	if m >= 10000 {
		return fmt.Sprintf("%sx", formatIntComma(int64(math.Round(m)))),
			">10,000x defender economic advantage"
	}
	if m <= 0 && econ.EstimatedAttackerUSD > 0 {
		return ">10,000x", "Sub-microsecond defender compute vs attacker LLM spend"
	}
	if m <= 0 {
		return "0x", "Awaiting adversarial labyrinth traffic"
	}
	if m >= 1000 {
		return fmt.Sprintf("%sx", formatIntComma(int64(math.Round(m)))),
			"Attacker LLM spend vs defender CPU compute ratio"
	}
	return fmt.Sprintf("%.1fx", m), "Attacker LLM spend vs defender CPU compute ratio"
}

func formatCompactTokens(v float64) string {
	switch {
	case v >= 1_000_000:
		return fmt.Sprintf("%.1fM", v/1_000_000.0)
	case v >= 1_000:
		return fmt.Sprintf("%.1fk", v/1_000.0)
	default:
		return fmt.Sprintf("%.0f", v)
	}
}

func formatCompactMicros(v float64) string {
	if v >= 1000 {
		return fmt.Sprintf("%.1f ms", v/1000.0)
	}
	return fmt.Sprintf("%.0f µs", v)
}

func formatUSD(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) || v == 0 {
		return "$0.00"
	}
	abs := math.Abs(v)
	sign := ""
	if v < 0 {
		sign = "-"
	}
	if abs < 0.01 {
		return fmt.Sprintf("%s$%.4f", sign, abs)
	}
	whole := int64(math.Floor(abs))
	frac := int64(math.Round((abs - float64(whole)) * 100))
	if frac == 100 {
		whole++
		frac = 0
	}
	return fmt.Sprintf("%s$%s.%02d", sign, formatIntComma(whole), frac)
}

func formatMicroUSD(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return "$0.000000"
	}
	if v < 1e-6 {
		return "<$0.000001"
	}
	return fmt.Sprintf("$%.6f", v)
}

func formatIntComma(n int64) string {
	if n == math.MinInt64 {
		return "-9,223,372,036,854,775,808"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		if len(s) > rem {
			b.WriteByte(',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func formatBytes(b int64) string {
	switch {
	case b >= 1024*1024:
		return fmt.Sprintf("%.2f MB", float64(b)/(1024.0*1024.0))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024.0)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatTimestampUTC(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatTimeShortUTC(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("15:04:05.000")
}
