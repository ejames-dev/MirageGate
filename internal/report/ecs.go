// Package report implements Elastic Common Schema (ECS v8.11.0) SIEM alerting,
// standalone executive HTML incident reports, and a zero-CDN live operations console.
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ejames-dev/MirageGate/internal/session"
)

// ECSVersion is the Elastic Common Schema version emitted by MirageGate.
const ECSVersion = "8.11.0"

// AlertToECS maps a cryptographically verified HandoffAlert to an Elastic
// Common Schema (v8.11.0) structured document suitable for SIEM ingestion.
func AlertToECS(alert session.HandoffAlert) map[string]any {
	ts := ""
	if !alert.Timestamp.IsZero() {
		ts = alert.Timestamp.UTC().Format(time.RFC3339Nano)
	}
	issuedAt := ""
	if !alert.BreadcrumbIssuedAt.IsZero() {
		issuedAt = alert.BreadcrumbIssuedAt.UTC().Format(time.RFC3339Nano)
	}

	relatedIPs := collectRelatedIPs(alert.HandoffIP, alert.OriginIP)

	reasons := make([]string, len(alert.DivergenceReasons))
	copy(reasons, alert.DivergenceReasons)

	msg := alert.Summary
	if strings.TrimSpace(msg) == "" {
		msg = fmt.Sprintf(
			"Cryptographic handoff attribution verified for session %s (%s -> %s)",
			alert.OriginSessionHex, alert.OriginIP, alert.HandoffIP,
		)
	}

	return map[string]any{
		"@timestamp": ts,
		"ecs": map[string]any{
			"version": ECSVersion,
		},
		"event": map[string]any{
			"id":         alert.AlertID,
			"kind":       "alert",
			"category":   []string{"intrusion_detection", "authentication"},
			"type":       []string{"indicator", "access"},
			"action":     "handoff_attribution",
			"severity":   95,
			"risk_score": 95,
			"module":     "miragegate",
			"dataset":    "miragegate.handoff",
		},
		"source": map[string]any{
			"ip": alert.HandoffIP,
		},
		"user_agent": map[string]any{
			"original": alert.HandoffUA,
		},
		"http": map[string]any{
			"request": map[string]any{
				"method": alert.HandoffMethod,
			},
		},
		"url": map[string]any{
			"path": alert.HandoffPath,
		},
		"related": map[string]any{
			"ip": relatedIPs,
		},
		"message": msg,
		"miragegate": map[string]any{
			"alert_id":                alert.AlertID,
			"severity":                alert.Severity,
			"origin_session_hex":      alert.OriginSessionHex,
			"origin_ip":               alert.OriginIP,
			"origin_ua":               alert.OriginUA,
			"origin_trigger":          alert.OriginTrigger,
			"origin_turns":            alert.OriginTurns,
			"handoff_ip":              alert.HandoffIP,
			"handoff_ua":              alert.HandoffUA,
			"handoff_method":          alert.HandoffMethod,
			"handoff_path":            alert.HandoffPath,
			"breadcrumb_kind":         alert.BreadcrumbKind,
			"breadcrumb_source":       alert.BreadcrumbSource,
			"breadcrumb_token_prefix": alert.BreadcrumbTokenPrefix,
			"breadcrumb_issued_at":    issuedAt,
			"breadcrumb_depth":        alert.BreadcrumbDepth,
			"time_to_handoff_sec":     alert.TimeToHandoffSec,
			"divergence_reasons":      reasons,
			"stateless_verified":      alert.StatelessVerified,
			"verification_algorithm":  "HMAC-SHA256",
		},
	}
}

func collectRelatedIPs(ips ...string) []string {
	out := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || strings.HasPrefix(strings.ToLower(ip), "unknown") {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func marshalAlertsJSONL(alerts []session.HandoffAlert) ([]byte, error) {
	if len(alerts) == 0 {
		return nil, nil
	}
	var buf bytes.Buffer
	for _, alert := range alerts {
		line, err := json.Marshal(AlertToECS(alert))
		if err != nil {
			return nil, fmt.Errorf("report: marshal ECS alert %q: %w", alert.AlertID, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

// ECSWriter is a thread-safe newline-delimited JSON (JSONL) writer that appends
// ECS v8.11.0 handoff alerts to disk.
type ECSWriter struct {
	mu     sync.Mutex
	file   *os.File
	closed bool
}

// NewECSWriter opens or creates the JSONL file at path, automatically creating
// any missing parent directories.
func NewECSWriter(path string) (*ECSWriter, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("report: ECS output path must not be empty")
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("report: create ECS parent directory %q: %w", dir, err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("report: open ECS file %q: %w", path, err)
	}
	return &ECSWriter{file: f}, nil
}

// WriteAlert serializes a single HandoffAlert into ECS v8.11.0 JSON and appends
// it as a single newline-terminated line.
func (w *ECSWriter) WriteAlert(alert session.HandoffAlert) error {
	if w == nil {
		return errors.New("report: ECSWriter is nil")
	}
	line, err := json.Marshal(AlertToECS(alert))
	if err != nil {
		return fmt.Errorf("report: marshal ECS alert %q: %w", alert.AlertID, err)
	}
	line = append(line, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return errors.New("report: ECSWriter is closed")
	}
	if _, err := w.file.Write(line); err != nil {
		return fmt.Errorf("report: write ECS alert %q: %w", alert.AlertID, err)
	}
	return nil
}

// WriteSnapshotAlerts serializes and appends all HandoffAlerts from a snapshot
// atomically under the writer mutex.
func (w *ECSWriter) WriteSnapshotAlerts(snap session.Snapshot) error {
	if w == nil {
		return errors.New("report: ECSWriter is nil")
	}
	data, err := marshalAlertsJSONL(snap.HandoffAlerts)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		w.mu.Lock()
		closed := w.closed || w.file == nil
		w.mu.Unlock()
		if closed {
			return errors.New("report: ECSWriter is closed")
		}
		return nil
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return errors.New("report: ECSWriter is closed")
	}
	if _, err := w.file.Write(data); err != nil {
		return fmt.Errorf("report: write ECS snapshot alerts: %w", err)
	}
	return nil
}

// Close flushes and closes the underlying file handle. Calling Close multiple
// times is safe and idempotent.
func (w *ECSWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return nil
	}
	w.closed = true
	return w.file.Close()
}
