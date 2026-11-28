// Package proxy implements MirageGate's L7 HTTP reverse proxy orchestrating
// Pre-Gate Cryptographic Breadcrumb Inspection, the Safe Activation Gate,
// native upstream forwarding, and the Deterministic Procedural Labyrinth.
package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/gate"
	"github.com/ejames-dev/MirageGate/internal/labyrinth"
	"github.com/ejames-dev/MirageGate/internal/schema"
	"github.com/ejames-dev/MirageGate/internal/session"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

const maxBodyPreviewBytes = 16384

// Options configures optional runtime behaviors for Handler.
type Options struct {
	DisableSimulatedLatency bool
	NowFunc                 func() time.Time
}

// Handler is MirageGate's core http.Handler implementing the 4-stage pipeline.
type Handler struct {
	cfg       config.Config
	codec     *watermark.Codec
	gate      *gate.Gate
	labyrinth *labyrinth.Engine
	store     *session.Store
	upstream  *httputil.ReverseProxy
	opts      Options
}

// New builds a fully wired MirageGate L7 reverse proxy handler.
func New(
	cfg config.Config,
	codec *watermark.Codec,
	model *schema.APIModel,
	store *session.Store,
	opts Options,
) (*Handler, error) {
	if codec == nil {
		return nil, errors.New("proxy: watermark codec is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.Server.Upstream)
	if err != nil {
		return nil, fmt.Errorf("proxy: parse upstream: %w", err)
	}
	g, err := gate.New(cfg.Gate)
	if err != nil {
		return nil, fmt.Errorf("proxy: init safe activation gate: %w", err)
	}
	if model == nil {
		model = schema.DefaultModel(cfg.Schema.InternalDomain)
	}
	if store == nil {
		store = session.NewStore(cfg.Labyrinth, cfg.Telemetry.MaxEventsInMemory)
	}
	if opts.NowFunc == nil {
		opts.NowFunc = func() time.Time { return time.Now().UTC() }
	}

	bypassHdr := cfg.Gate.BypassHeader
	wafHdr := cfg.Gate.WAFShuntHeader

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 30 * time.Second

	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = u.Host
			// Strip internal gate/WAF control headers so shared gateway secrets never leak upstream.
			if bypassHdr != "" {
				pr.Out.Header.Del(bypassHdr)
			}
			if wafHdr != "" {
				pr.Out.Header.Del(wafHdr)
			}
			// Preserve trusted proxy forwarding chain or cleanly set X-Forwarded-* from peer.
			if g.IsTrustedProxy(pr.In.RemoteAddr) {
				pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
			}
			pr.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream_unavailable","message":"backend service temporarily unreachable"}`))
		},
	}

	return &Handler{
		cfg:       cfg,
		codec:     codec,
		gate:      g,
		labyrinth: labyrinth.New(cfg.Labyrinth, codec, model),
		store:     store,
		upstream:  rp,
		opts:      opts,
	}, nil
}

// Store returns the underlying telemetry and session store.
func (h *Handler) Store() *session.Store { return h.store }

// Codec returns the cryptographic watermark codec.
func (h *Handler) Codec() *watermark.Codec { return h.codec }

// ServeHTTP executes Stage 0 (Hard Bypass Path Guard) -> Stage 1 (Breadcrumb Inspection)
// -> Stage 2 (Safe Activation Gate) -> Stage 3 (Native Upstream or Deterministic Labyrinth)
// -> Stage 4 (Telemetry).
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := h.opts.NowFunc()

	// Stage 0: Liveness / static bypass paths pass directly to upstream without breadcrumb trapping.
	if bypassed, _ := h.gate.IsBypassPath(r); bypassed {
		h.store.RecordLegitPass()
		h.upstream.ServeHTTP(w, r)
		return
	}

	clientIP := h.gate.ClientIP(r)
	ua := r.UserAgent()

	// Stage 1: Pre-Gate Cryptographic Breadcrumb Inspector (~2µs)
	inspectStart := time.Now()
	breadcrumbs := h.codec.InspectRequest(r)
	if len(breadcrumbs) > 0 {
		grouped := groupBreadcrumbsBySession(breadcrumbs)
		primary := grouped[0]
		isHandoff := false
		statelessRecovery := !h.store.HasActiveSession(primary.SessionID, now)

		for _, candidate := range grouped {
			if _, fired := h.store.CheckAndRecordHandoff(candidate, clientIP, ua, r.Method, r.URL.Path, now); fired {
				if candidate.SessionID == primary.SessionID {
					isHandoff = true
				}
			}
		}

		flags := primary.Flags | watermark.FlagBreadcrumbReuse
		trigger := "breadcrumb_reuse"
		if isHandoff {
			trigger = "handoff_attribution"
		}
		h.serveMirage(w, r, primary.SessionID, clientIP, ua, trigger, flags, breadcrumbs, isHandoff, isHandoff && statelessRecovery, inspectStart, now)
		return
	}

	// Stage 2: Safe Activation Gate (bypass rules first; peek POST body ONLY for GraphQL paths)
	if bypassed, _ := h.gate.IsBypassed(r, clientIP); bypassed {
		h.store.RecordLegitPass()
		h.upstream.ServeHTTP(w, r)
		return
	}

	var bodyPreview []byte
	if h.cfg.Gate.DetectGraphQLIntrospection && h.gate.IsGraphQLPath(r) {
		bodyPreview = peekBody(r, maxBodyPreviewBytes)
	}

	sessionID := h.codec.DeriveSessionID(clientIP, ua)
	activeSession := h.store.HasActiveSession(sessionID, now)
	decision := h.gate.Evaluate(r, clientIP, bodyPreview, activeSession)

	if decision.Action == gate.ActionMirage {
		h.serveMirage(w, r, sessionID, clientIP, ua, decision.Trigger, decision.Flags, nil, false, false, inspectStart, now)
		return
	}

	// Clean request: proxy transparently to the real upstream.
	h.store.RecordLegitPass()
	if decision.Action == gate.ActionBypass {
		h.upstream.ServeHTTP(w, r)
		return
	}

	cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
	h.upstream.ServeHTTP(cw, r)
	h.gate.ObserveUpstreamStatus(clientIP, ua, r.URL.Path, cw.status, now)
}

func (h *Handler) serveMirage(
	w http.ResponseWriter,
	r *http.Request,
	sessionID uint64,
	clientIP, ua, trigger string,
	flags watermark.TriggerFlags,
	breadcrumbs []watermark.Breadcrumb,
	isHandoff bool,
	statelessRecovery bool,
	cpuStart time.Time,
	now time.Time,
) {
	nextTurn, combinedFlags := h.store.ReserveTurn(sessionID, clientIP, ua, trigger, flags, statelessRecovery, now)

	res := h.labyrinth.Synthesize(r, sessionID, nextTurn, combinedFlags, breadcrumbs, now)
	cpuNanos := time.Since(cpuStart).Nanoseconds()
	if cpuNanos < 1000 {
		cpuNanos = 1000
	}

	h.store.RecordTurn(
		sessionID,
		clientIP,
		ua,
		r.Method,
		r.URL.RequestURI(),
		trigger,
		flags,
		res.StatusCode,
		res.Depth,
		len(res.Body),
		cpuNanos,
		res.MintedKind,
		res.MintedArtifact,
		isHandoff,
		now,
	)

	if !h.opts.DisableSimulatedLatency && res.SimulatedDelay > 0 {
		timer := time.NewTimer(res.SimulatedDelay)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
	}

	for k, vals := range res.Headers {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(res.Body)
}

func breadcrumbRank(k watermark.Kind) int {
	switch k {
	case watermark.KindHoneyJWT:
		return 5
	case watermark.KindAPIKey:
		return 4
	case watermark.KindShadowRoute:
		return 3
	case watermark.KindTenantScope:
		return 2
	case watermark.KindCursor:
		return 1
	default:
		return 0
	}
}

// groupBreadcrumbsBySession selects the highest-priority breadcrumb per distinct
// SessionID and joins only sources belonging to the same SessionID (preventing
// cross-session provenance conflation). The first returned item has the highest overall rank.
func groupBreadcrumbsBySession(items []watermark.Breadcrumb) []watermark.Breadcrumb {
	type group struct {
		best    watermark.Breadcrumb
		sources []string
	}
	bySession := make(map[uint64]*group)
	var order []uint64
	for _, b := range items {
		g, ok := bySession[b.SessionID]
		if !ok {
			g = &group{best: b}
			bySession[b.SessionID] = g
			order = append(order, b.SessionID)
		} else if breadcrumbRank(b.Kind) > breadcrumbRank(g.best.Kind) {
			g.best = b
		}
		if b.Source != "" {
			g.sources = append(g.sources, b.Source)
		}
	}

	out := make([]watermark.Breadcrumb, 0, len(order))
	bestIdx := 0
	for i, sid := range order {
		g := bySession[sid]
		b := g.best
		if len(g.sources) > 1 {
			b.Source = strings.Join(g.sources, " + ")
		}
		out = append(out, b)
		if breadcrumbRank(b.Kind) > breadcrumbRank(out[bestIdx].Kind) {
			bestIdx = i
		}
	}
	if bestIdx > 0 {
		out[0], out[bestIdx] = out[bestIdx], out[0]
	}
	return out
}

func peekBody(r *http.Request, limit int64) []byte {
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil
	}
	origBody := r.Body
	buf, _ := io.ReadAll(io.LimitReader(origBody, limit))
	// Always restore whatever bytes were read, even if ReadAll returned a partial error.
	r.Body = &restoredReadCloser{
		Reader: io.MultiReader(bytes.NewReader(buf), origBody),
		Closer: origBody,
	}
	return buf
}

type restoredReadCloser struct {
	io.Reader
	io.Closer
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if !w.wroteHeader && (code < 100 || code >= 200) {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap exposes the underlying ResponseWriter so http.ResponseController,
// Flusher (SSE), and Hijacker (WebSockets) work transparently through the proxy.
func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
