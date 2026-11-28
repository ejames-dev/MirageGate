// Package session tracks active mirage sessions, cumulative attacker token/cost
// economics, behavioral transcripts, and cryptographic human-handoff alerts.
package session

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

const (
	maxActiveSessions = 4096
	maxAlertsInMemory = 1000
	maxStoredUALen    = 256
	maxStoredPathLen  = 512
	maxStoredSrcLen   = 256
)

// TurnEvent captures a single HTTP turn observed inside a mirage session.
type TurnEvent struct {
	Timestamp        time.Time `json:"timestamp"`
	TurnNumber       int       `json:"turn_number"`
	SessionHex       string    `json:"session_hex"`
	ClientIP         string    `json:"client_ip"`
	UserAgent        string    `json:"user_agent"`
	Method           string    `json:"method"`
	Path             string    `json:"path"`
	StatusCode       int       `json:"status_code"`
	Depth            int       `json:"depth"`
	Trigger          string    `json:"trigger"`
	ResponseBytes    int       `json:"response_bytes"`
	DefenderCPUNanos int64     `json:"defender_cpu_nanos"`
	EstTurnInTokens  int       `json:"est_turn_in_tokens"`
	EstTurnOutTokens int       `json:"est_turn_out_tokens"`
	MintedKind       string    `json:"minted_kind,omitempty"`
	MintedArtifact   string    `json:"minted_artifact,omitempty"`
	IsHandoff        bool      `json:"is_handoff"`
}

// Session tracks the lifecycle and economics of an adversarial session.
type Session struct {
	ID                     uint64                 `json:"id"`
	IDHex                  string                 `json:"id_hex"`
	OriginIP               string                 `json:"origin_ip"`
	OriginUA               string                 `json:"origin_ua"`
	Trigger                string                 `json:"trigger"`
	TriggerFlags           watermark.TriggerFlags `json:"trigger_flags"`
	FirstSeen              time.Time              `json:"first_seen"`
	LastSeen               time.Time              `json:"last_seen"`
	MaxDepth               int                    `json:"max_depth"`
	TurnCount              int                    `json:"turn_count"`
	ContextTokens          int                    `json:"context_tokens"`
	CumulativeInputTokens  int64                  `json:"cumulative_input_tokens"`
	CumulativeOutputTokens int64                  `json:"cumulative_output_tokens"`
	TotalResponseBytes     int64                  `json:"total_response_bytes"`
	DefenderCPUNanos       int64                  `json:"defender_cpu_nanos"`
	EstimatedAttackerUSD   float64                `json:"estimated_attacker_usd"`
	DefenderComputeUSD     float64                `json:"defender_compute_usd"`
	BreadcrumbsIssued      int                    `json:"breadcrumbs_issued"`
	HandoffDetected        bool                   `json:"handoff_detected"`
	HandoffCount           int                    `json:"handoff_count"`
	Transcript             []TurnEvent            `json:"transcript,omitempty"`

	reservedTurns int
}

// HandoffAlert represents a cryptographically verified cross-session handoff
// linking an automated recon session to a distinct manual/operator session.
type HandoffAlert struct {
	AlertID               string    `json:"alert_id"`
	Timestamp             time.Time `json:"timestamp"`
	Severity              string    `json:"severity"`
	OriginSessionHex      string    `json:"origin_session_hex"`
	OriginIP              string    `json:"origin_ip"`
	OriginUA              string    `json:"origin_ua"`
	OriginTrigger         string    `json:"origin_trigger"`
	OriginTurns           int       `json:"origin_turns"`
	HandoffIP             string    `json:"handoff_ip"`
	HandoffUA             string    `json:"handoff_ua"`
	HandoffMethod         string    `json:"handoff_method"`
	HandoffPath           string    `json:"handoff_path"`
	BreadcrumbKind        string    `json:"breadcrumb_kind"`
	BreadcrumbSource      string    `json:"breadcrumb_source"`
	BreadcrumbTokenPrefix string    `json:"breadcrumb_token_prefix"`
	BreadcrumbIssuedAt    time.Time `json:"breadcrumb_issued_at"`
	BreadcrumbDepth       uint8     `json:"breadcrumb_depth"`
	TimeToHandoffSec      float64   `json:"time_to_handoff_sec"`
	DivergenceReasons     []string  `json:"divergence_reasons"`
	StatelessVerified     bool      `json:"stateless_verified"`
	Summary               string    `json:"summary"`
}

// EconomicsSummary aggregates proxy-wide cost asymmetry and operational counters.
type EconomicsSummary struct {
	LegitProxiedRequests    int64   `json:"legit_proxied_requests"`
	MirageRequests          int64   `json:"mirage_requests"`
	ActiveMirageSessions    int     `json:"active_mirage_sessions"`
	HandoffAlertsCount      int     `json:"handoff_alerts_count"`
	TotalResponseBytes      int64   `json:"total_response_bytes"`
	TotalAttackerInTokens   int64   `json:"total_attacker_in_tokens"`
	TotalAttackerOutTokens  int64   `json:"total_attacker_out_tokens"`
	EstimatedAttackerUSD    float64 `json:"estimated_attacker_usd"`
	DefenderCPUMillis       float64 `json:"defender_cpu_millis"`
	DefenderComputeUSD      float64 `json:"defender_compute_usd"`
	DefenderLLMUSD          float64 `json:"defender_llm_usd"`
	CostAsymmetryMultiplier float64 `json:"cost_asymmetry_multiplier"`
	AttackerModelName       string  `json:"attacker_model_name"`
}

// Snapshot is a JSON-serializable view of the full proxy state for consoles/reports.
type Snapshot struct {
	GeneratedAt   time.Time        `json:"generated_at"`
	Economics     EconomicsSummary `json:"economics"`
	Sessions      []Session        `json:"sessions"`
	HandoffAlerts []HandoffAlert   `json:"handoff_alerts"`
	RecentEvents  []TurnEvent      `json:"recent_events"`
}

// vCPU cost assumption: $0.05 / vCPU-hour => ~$1.39e-8 / ms (~$1.39e-14 / ns).
const defenderUSDPerCPUNano = 0.05 / (3600.0 * 1e9)

// Store manages all active mirage sessions, alerts, and cost telemetry safely
// across concurrent HTTP requests under strict memory bounds.
type Store struct {
	mu              sync.RWMutex
	cfg             config.LabyrinthConfig
	maxEvents       int
	sessions        map[uint64]*Session
	alerts          []HandoffAlert
	totalAlertsEver int
	recentEvents    []TurnEvent
	legitCount      int64
	alertSeq        int64
	alertHooks      []func(HandoffAlert)
}

// NewStore creates a new thread-safe telemetry store.
func NewStore(lCfg config.LabyrinthConfig, maxEvents int) *Store {
	if maxEvents < 50 {
		maxEvents = 2000
	}
	return &Store{
		cfg:       lCfg,
		maxEvents: maxEvents,
		sessions:  make(map[uint64]*Session),
	}
}

// OnHandoffAlert registers a callback invoked whenever a new HandoffAlert is recorded.
func (s *Store) OnHandoffAlert(fn func(HandoffAlert)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alertHooks = append(s.alertHooks, fn)
}

// RecordLegitPass increments the counter of clean requests proxied untouched to upstream.
func (s *Store) RecordLegitPass() {
	s.mu.Lock()
	s.legitCount++
	s.mu.Unlock()
}

func (s *Store) ttl() time.Duration {
	if s.cfg.SessionTTLMinutes <= 0 {
		return 120 * time.Minute
	}
	return time.Duration(s.cfg.SessionTTLMinutes) * time.Minute
}

func (s *Store) isExpiredLocked(sess *Session, now time.Time) bool {
	return now.Sub(sess.LastSeen) > s.ttl()
}

func (s *Store) evictSessionsIfNeededLocked(now time.Time) {
	if len(s.sessions) < maxActiveSessions {
		return
	}
	for id, sess := range s.sessions {
		if s.isExpiredLocked(sess, now) {
			delete(s.sessions, id)
		}
	}
	if len(s.sessions) < maxActiveSessions {
		return
	}
	// Evict oldest 10% by LastSeen to keep insertion amortized O(1).
	type pair struct {
		id       uint64
		lastSeen time.Time
	}
	all := make([]pair, 0, len(s.sessions))
	for id, sess := range s.sessions {
		all = append(all, pair{id: id, lastSeen: sess.LastSeen})
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].lastSeen.Before(all[j].lastSeen)
	})
	evictCount := len(all) / 10
	if evictCount < 1 {
		evictCount = 1
	}
	for i := 0; i < evictCount; i++ {
		delete(s.sessions, all[i].id)
	}
}

// HasActiveSession returns true if sessionID is currently tracked and not TTL-expired.
func (s *Store) HasActiveSession(sessionID uint64, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return false
	}
	return !s.isExpiredLocked(sess, now)
}

// ReserveTurn atomically retrieves or initializes a mirage session (resetting
// expired sessions and preserving stateless origin metadata when recovered from
// a handoff breadcrumb) and reserves the next monotonic turn number.
func (s *Store) ReserveTurn(
	sessionID uint64,
	ip, ua, trigger string,
	flags watermark.TriggerFlags,
	statelessHandoff bool,
	now time.Time,
) (int, watermark.TriggerFlags) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[sessionID]
	if ok && s.isExpiredLocked(sess, now) {
		delete(s.sessions, sessionID)
		ok = false
	}
	if !ok {
		s.evictSessionsIfNeededLocked(now)
		originIP := truncateRunes(ip, 64)
		originUA := truncateRunes(ua, maxStoredUALen)
		originTrigger := trigger
		if statelessHandoff {
			originIP = "unknown (stateless/prior-node)"
			originUA = "unknown"
			originTrigger = "stateless_recovered"
		}
		sess = &Session{
			ID:            sessionID,
			IDHex:         watermark.FormatSessionID(sessionID),
			OriginIP:      originIP,
			OriginUA:      originUA,
			Trigger:       originTrigger,
			TriggerFlags:  flags,
			FirstSeen:     now,
			LastSeen:      now,
			ContextTokens: s.cfg.AttackerSystemPromptTokens,
		}
		s.sessions[sessionID] = sess
	}

	sess.LastSeen = now
	sess.TriggerFlags |= flags
	sess.reservedTurns++
	return sess.reservedTurns, sess.TriggerFlags
}

// GetOrCreateSession returns an existing non-expired mirage session or initializes a new one.
func (s *Store) GetOrCreateSession(sessionID uint64, ip, ua, trigger string, flags watermark.TriggerFlags, now time.Time) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sessionID]; ok {
		if !s.isExpiredLocked(sess, now) {
			sess.LastSeen = now
			sess.TriggerFlags |= flags
			return cloneSessionShallow(sess)
		}
		delete(s.sessions, sessionID)
	}
	s.evictSessionsIfNeededLocked(now)
	sess := &Session{
		ID:            sessionID,
		IDHex:         watermark.FormatSessionID(sessionID),
		OriginIP:      truncateRunes(ip, 64),
		OriginUA:      truncateRunes(ua, maxStoredUALen),
		Trigger:       trigger,
		TriggerFlags:  flags,
		FirstSeen:     now,
		LastSeen:      now,
		ContextTokens: s.cfg.AttackerSystemPromptTokens,
	}
	s.sessions[sessionID] = sess
	return cloneSessionShallow(sess)
}

// RecordTurn updates session state, computes conservative cumulative attacker token
// spend vs exact defender CPU cost, and appends to the bounded transcript ring buffer.
func (s *Store) RecordTurn(
	sessionID uint64,
	ip, ua, method, path, trigger string,
	flags watermark.TriggerFlags,
	statusCode, depth, responseBytes int,
	cpuNanos int64,
	mintedKind, mintedArtifact string,
	isHandoff bool,
	now time.Time,
) TurnEvent {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeIP := truncateRunes(ip, 64)
	safeUA := truncateRunes(ua, maxStoredUALen)
	safePath := truncateRunes(path, maxStoredPathLen)
	safeArtifact := truncateRunes(mintedArtifact, 256)

	sess, ok := s.sessions[sessionID]
	if ok && s.isExpiredLocked(sess, now) {
		delete(s.sessions, sessionID)
		ok = false
	}
	if !ok {
		s.evictSessionsIfNeededLocked(now)
		originIP := safeIP
		originUA := safeUA
		originTrigger := trigger
		if isHandoff {
			originIP = "unknown (stateless/prior-node)"
			originUA = "unknown"
			originTrigger = "stateless_recovered"
		}
		sess = &Session{
			ID:            sessionID,
			IDHex:         watermark.FormatSessionID(sessionID),
			OriginIP:      originIP,
			OriginUA:      originUA,
			Trigger:       originTrigger,
			TriggerFlags:  flags,
			FirstSeen:     now,
			LastSeen:      now,
			ContextTokens: s.cfg.AttackerSystemPromptTokens,
		}
		s.sessions[sessionID] = sess
	}

	sess.LastSeen = now
	sess.TurnCount++
	if sess.TurnCount > sess.reservedTurns {
		sess.reservedTurns = sess.TurnCount
	}
	sess.TriggerFlags |= flags
	if depth > sess.MaxDepth {
		sess.MaxDepth = depth
	}
	if safeArtifact != "" {
		sess.BreadcrumbsIssued++
	}

	turnIn := sess.ContextTokens + 80 + len(safePath)/4
	if s.cfg.AttackerContextCapTokens > 0 && turnIn > s.cfg.AttackerContextCapTokens {
		turnIn = s.cfg.AttackerContextCapTokens
	}
	turnOut := s.cfg.AttackerReasoningTokensPerTurn
	respTokens := int(math.Ceil(float64(responseBytes) / 4.0))

	sess.ContextTokens += 80 + turnOut + respTokens
	if s.cfg.AttackerContextCapTokens > 0 && sess.ContextTokens > s.cfg.AttackerContextCapTokens {
		sess.ContextTokens = s.cfg.AttackerContextCapTokens
	}

	sess.CumulativeInputTokens += int64(turnIn)
	sess.CumulativeOutputTokens += int64(turnOut)
	sess.TotalResponseBytes += int64(responseBytes)
	sess.DefenderCPUNanos += cpuNanos

	inCost := (float64(sess.CumulativeInputTokens) / 1_000_000.0) * s.cfg.AttackerInputUSDPer1M
	outCost := (float64(sess.CumulativeOutputTokens) / 1_000_000.0) * s.cfg.AttackerOutputUSDPer1M
	sess.EstimatedAttackerUSD = inCost + outCost
	sess.DefenderComputeUSD = float64(sess.DefenderCPUNanos) * defenderUSDPerCPUNano

	ev := TurnEvent{
		Timestamp:        now,
		TurnNumber:       sess.TurnCount,
		SessionHex:       sess.IDHex,
		ClientIP:         safeIP,
		UserAgent:        safeUA,
		Method:           method,
		Path:             safePath,
		StatusCode:       statusCode,
		Depth:            depth,
		Trigger:          trigger,
		ResponseBytes:    responseBytes,
		DefenderCPUNanos: cpuNanos,
		EstTurnInTokens:  turnIn,
		EstTurnOutTokens: turnOut,
		MintedKind:       mintedKind,
		MintedArtifact:   safeArtifact,
		IsHandoff:        isHandoff,
	}

	if len(sess.Transcript) < 250 {
		sess.Transcript = append(sess.Transcript, ev)
	}
	s.recentEvents = appendBoundedEvents(s.recentEvents, ev, s.maxEvents)
	return ev
}

// CheckAndRecordHandoff evaluates a verified breadcrumb against the originating
// session. If the presenting IP or User-Agent diverges from the origin session
// (or if the session originated on another node / before restart), it records a
// provable HandoffAlert and returns (alert, true).
func (s *Store) CheckAndRecordHandoff(
	b watermark.Breadcrumb,
	presentingIP, presentingUA, method, path string,
	now time.Time,
) (*HandoffAlert, bool) {
	s.mu.Lock()
	sess, known := s.sessions[b.SessionID]
	if known && s.isExpiredLocked(sess, now) {
		delete(s.sessions, b.SessionID)
		known = false
		sess = nil
	}

	safePresentingIP := truncateRunes(presentingIP, 64)
	safePresentingUA := truncateRunes(presentingUA, maxStoredUALen)
	safePath := truncateRunes(path, maxStoredPathLen)
	safeSource := truncateRunes(b.Source, maxStoredSrcLen)

	var reasons []string
	originIP := "unknown (stateless/prior-node)"
	originUA := "unknown"
	originTrigger := "stateless_watermark"
	originTurns := 0
	if len(b.FlagNames) > 0 {
		originTrigger = b.FlagNames[0]
	}

	if !known {
		reasons = append(reasons, "stateless_cross_node_or_post_restart_reuse")
	} else {
		originIP = sess.OriginIP
		originUA = sess.OriginUA
		originTrigger = sess.Trigger
		originTurns = sess.TurnCount
		if safePresentingIP != "" && sess.OriginIP != "" && safePresentingIP != sess.OriginIP {
			reasons = append(reasons, fmt.Sprintf("ip_divergence(%s -> %s)", sess.OriginIP, safePresentingIP))
		}
		if safePresentingUA != "" && sess.OriginUA != "" && safePresentingUA != sess.OriginUA {
			reasons = append(reasons, fmt.Sprintf("user_agent_divergence(%s -> %s)", truncateRunes(sess.OriginUA, 40), truncateRunes(safePresentingUA, 40)))
		}
	}

	if len(reasons) == 0 {
		s.mu.Unlock()
		return nil, false
	}

	s.alertSeq++
	s.totalAlertsEver++
	if known {
		sess.HandoffDetected = true
		sess.HandoffCount++
	}

	dt := now.Sub(b.IssuedAt).Seconds()
	if dt < 0 {
		dt = 0
	}
	tokenPrefix := b.Token
	if len(tokenPrefix) > 12 {
		tokenPrefix = tokenPrefix[:12] + "..."
	}

	alert := HandoffAlert{
		AlertID:               fmt.Sprintf("mg-handoff-%04d", s.alertSeq),
		Timestamp:             now,
		Severity:              "critical",
		OriginSessionHex:      b.SessionHex,
		OriginIP:              originIP,
		OriginUA:              originUA,
		OriginTrigger:         originTrigger,
		OriginTurns:           originTurns,
		HandoffIP:             safePresentingIP,
		HandoffUA:             safePresentingUA,
		HandoffMethod:         method,
		HandoffPath:           safePath,
		BreadcrumbKind:        b.KindName,
		BreadcrumbSource:      safeSource,
		BreadcrumbTokenPrefix: tokenPrefix,
		BreadcrumbIssuedAt:    b.IssuedAt,
		BreadcrumbDepth:       b.Depth,
		TimeToHandoffSec:      math.Round(dt*100) / 100,
		DivergenceReasons:     reasons,
		StatelessVerified:     true,
		Summary: fmt.Sprintf(
			"Cryptographic handoff verified: %s (%s) presented watermarked %s minted for recon session %s (%s / %s, %d turns) after %.1fs",
			safePresentingIP, truncateRunes(safePresentingUA, 32), b.KindName, shortHex(b.SessionHex, 12), originIP, truncateRunes(originUA, 32), originTurns, dt,
		),
	}

	s.alerts = appendBoundedAlerts(s.alerts, alert, maxAlertsInMemory)
	hooks := append([]func(HandoffAlert){}, s.alertHooks...)
	s.mu.Unlock()

	for _, fn := range hooks {
		fn(alert)
	}
	return &alert, true
}

// Snapshot returns an immutable copy of current economics, sessions, alerts, and recent events.
func (s *Store) Snapshot(now time.Time) Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var econ EconomicsSummary
	econ.LegitProxiedRequests = s.legitCount
	econ.ActiveMirageSessions = len(s.sessions)
	econ.HandoffAlertsCount = s.totalAlertsEver
	econ.AttackerModelName = s.cfg.AttackerModelName

	sessions := make([]Session, 0, len(s.sessions))
	var totalCPUNanos int64
	for _, sess := range s.sessions {
		cp := *sess
		cp.Transcript = nil // Omitted from aggregate snapshots to keep console API bounded
		sessions = append(sessions, cp)

		econ.MirageRequests += int64(sess.TurnCount)
		econ.TotalResponseBytes += sess.TotalResponseBytes
		econ.TotalAttackerInTokens += sess.CumulativeInputTokens
		econ.TotalAttackerOutTokens += sess.CumulativeOutputTokens
		econ.EstimatedAttackerUSD += sess.EstimatedAttackerUSD
		totalCPUNanos += sess.DefenderCPUNanos
	}
	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].LastSeen.After(sessions[j].LastSeen)
	})

	econ.DefenderCPUMillis = float64(totalCPUNanos) / 1e6
	econ.DefenderComputeUSD = float64(totalCPUNanos) * defenderUSDPerCPUNano
	econ.DefenderLLMUSD = 0.0
	if econ.DefenderComputeUSD > 0 {
		econ.CostAsymmetryMultiplier = econ.EstimatedAttackerUSD / econ.DefenderComputeUSD
	}

	alerts := append([]HandoffAlert(nil), s.alerts...)
	recent := append([]TurnEvent(nil), s.recentEvents...)

	return Snapshot{
		GeneratedAt:   now.UTC(),
		Economics:     econ,
		Sessions:      sessions,
		HandoffAlerts: alerts,
		RecentEvents:  recent,
	}
}

func appendBoundedEvents(slice []TurnEvent, item TurnEvent, limit int) []TurnEvent {
	if len(slice) < limit {
		return append(slice, item)
	}
	next := make([]TurnEvent, limit)
	copy(next, slice[len(slice)-limit+1:])
	next[limit-1] = item
	return next
}

func appendBoundedAlerts(slice []HandoffAlert, item HandoffAlert, limit int) []HandoffAlert {
	if len(slice) < limit {
		return append(slice, item)
	}
	next := make([]HandoffAlert, limit)
	copy(next, slice[len(slice)-limit+1:])
	next[limit-1] = item
	return next
}

func cloneSessionShallow(in *Session) *Session {
	cp := *in
	cp.Transcript = nil
	return &cp
}

func shortHex(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	return string(runes[:max-1]) + "…"
}
