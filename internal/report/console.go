package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ejames-dev/MirageGate/internal/session"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

const maxVerifyBodyBytes int64 = 16 << 10 // 16 KiB

const (
	cspConsole = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	cspReport  = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
	cspAPI     = "default-src 'none'; frame-ancestors 'none'"
)

type consoleView struct {
	Title string
}

type verifyRequest struct {
	Artifact string `json:"artifact"`
}

type verifyResponse struct {
	Valid      bool                  `json:"valid"`
	Breadcrumb *watermark.Breadcrumb `json:"breadcrumb,omitempty"`
	Error      string                `json:"error,omitempty"`
}

// NewConsoleHandler builds the HTTP handler for the zero-CDN live operations
// console and its JSON/HTML/NDJSON telemetry endpoints:
//
//   - GET  /                 — live dark-mode console polling /api/snapshot every 2s
//   - GET  /api/snapshot     — JSON snapshot from session.Store
//   - POST /api/verify       — stateless HMAC-SHA256 breadcrumb verification
//     (16KB max body; returns 200 {"valid":true,"breadcrumb":...} on success,
//     422 {"valid":false,"error":...} on cryptographic/format mismatch,
//     400 on malformed JSON/empty input, 415 on wrong Content-Type, and 413 if >16KB)
//   - GET  /api/report.html  — standalone executive HTML incident report
//   - GET  /api/alerts.jsonl — live ECS v8.11.0 JSONL alerts (application/x-ndjson)
func NewConsoleHandler(store *session.Store, codec *watermark.Codec) http.Handler {
	mux := http.NewServeMux()

	snapshotNow := func() session.Snapshot {
		now := time.Now().UTC()
		if store == nil {
			return session.Snapshot{GeneratedAt: now}
		}
		return store.Snapshot(now)
	}

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w, cspConsole)
		var buf bytes.Buffer
		if err := consoleTmpl.Execute(&buf, consoleView{
			Title: "MirageGate Live Operations Console",
		}); err != nil {
			http.Error(w, "failed to render console", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	})

	mux.HandleFunc("GET /api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		snap := snapshotNow()
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/verify", func(w http.ResponseWriter, r *http.Request) {
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if ct != "" && !strings.HasPrefix(ct, "application/json") {
			writeJSON(w, http.StatusUnsupportedMediaType, verifyResponse{
				Valid: false,
				Error: "Content-Type must be application/json",
			})
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxVerifyBodyBytes)
		defer r.Body.Close()

		var req verifyRequest
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&req); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, verifyResponse{
					Valid: false,
					Error: "request body exceeds 16KB limit",
				})
				return
			}
			writeJSON(w, http.StatusBadRequest, verifyResponse{
				Valid: false,
				Error: "invalid JSON request body",
			})
			return
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, verifyResponse{
					Valid: false,
					Error: "request body exceeds 16KB limit",
				})
				return
			}
			writeJSON(w, http.StatusBadRequest, verifyResponse{
				Valid: false,
				Error: "invalid JSON request body",
			})
			return
		}

		if strings.TrimSpace(req.Artifact) == "" {
			writeJSON(w, http.StatusBadRequest, verifyResponse{
				Valid: false,
				Error: "artifact field is required",
			})
			return
		}

		if codec == nil {
			writeJSON(w, http.StatusServiceUnavailable, verifyResponse{
				Valid: false,
				Error: "watermark codec is not configured",
			})
			return
		}

		b, err := codec.VerifyAny(req.Artifact)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, verifyResponse{
				Valid: false,
				Error: err.Error(),
			})
			return
		}

		writeJSON(w, http.StatusOK, verifyResponse{
			Valid:      true,
			Breadcrumb: &b,
		})
	})

	mux.HandleFunc("GET /api/report.html", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w, cspReport)
		htmlBytes, err := RenderHTMLReport(snapshotNow())
		if err != nil {
			http.Error(w, "failed to render incident report", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="miragegate-incident-report.html"`)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(htmlBytes)
	})

	mux.HandleFunc("GET /api/alerts.jsonl", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w, cspAPI)
		snap := snapshotNow()
		payload, err := marshalAlertsJSONL(snap.HandoffAlerts)
		if err != nil {
			http.Error(w, "failed to marshal ECS alerts", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="miragegate-alerts.ecs.jsonl"`)
		}
		w.WriteHeader(http.StatusOK)
		if len(payload) > 0 {
			_, _ = w.Write(payload)
		}
	})

	// DNS-rebinding protection: reject non-loopback Host headers when served on loopback.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedConsoleHost(r.Host) {
			setSecurityHeaders(w, cspAPI)
			http.Error(w, "forbidden host header", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func isAllowedConsoleHost(hostHeader string) bool {
	if hostHeader == "" {
		return true
	}
	host := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func setSecurityHeaders(w http.ResponseWriter, csp string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if csp != "" {
		w.Header().Set("Content-Security-Policy", csp)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	setSecurityHeaders(w, cspAPI)
	data, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal JSON encoding error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
