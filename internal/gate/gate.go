// Package gate implements the MirageGate Safe Activation Gate, enforcing
// zero-collateral bypass rules before evaluating provably adversarial triggers.
package gate

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

// Gate evaluation action values.
const (
	ActionBypass = "bypass"
	ActionPass   = "pass"
	ActionMirage = "mirage"
)

const (
	maxIDORBuckets = 4096
	maxIDORUALen   = 256
	maxIDORPathLen = 512
)

// Decision is the routing outcome produced by Gate.Evaluate.
type Decision struct {
	Action  string                 `json:"action"`
	Trigger string                 `json:"trigger,omitempty"`
	Flags   watermark.TriggerFlags `json:"flags,omitempty"`
	Reason  string                 `json:"reason,omitempty"`
}

type pathRule struct {
	raw        string
	cleaned    string
	dirPrefix  bool
	exactRoot  bool
	lowerClean string
}

type idorKey struct {
	ip string
	ua string
}

type idorBucket struct {
	paths    map[string]time.Time
	lastNow  time.Time
	lastWall time.Time
}

// Gate evaluates inbound HTTP requests against bypass rules and provably
// adversarial triggers. All methods on Gate are safe for concurrent use.
type Gate struct {
	cfg            config.GateConfig
	trustedProxies []netip.Prefix
	bypassCIDRs    []netip.Prefix
	bypassPaths    []pathRule
	canaryRoutes   []pathRule
	graphqlPaths   []pathRule
	idorWindow     time.Duration
	idorThreshold  int

	mu    sync.Mutex
	idor  map[idorKey]*idorBucket
	nowFn func() time.Time
}

// New constructs a validated, thread-safe Gate from cfg.
func New(cfg config.GateConfig) (*Gate, error) {
	trustedProxies := make([]netip.Prefix, 0, len(cfg.TrustedProxies))
	for _, rawCIDR := range cfg.TrustedProxies {
		c := strings.TrimSpace(rawCIDR)
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("gate: invalid trusted_proxies CIDR %q: %w", rawCIDR, err)
		}
		trustedProxies = append(trustedProxies, pfx)
	}

	prefixes := make([]netip.Prefix, 0, len(cfg.BypassCIDRs))
	for _, rawCIDR := range cfg.BypassCIDRs {
		c := strings.TrimSpace(rawCIDR)
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("gate: invalid bypass CIDR %q: %w", rawCIDR, err)
		}
		prefixes = append(prefixes, pfx)
	}

	bypassPaths := make([]pathRule, 0, len(cfg.BypassPaths))
	for _, rawPath := range cfg.BypassPaths {
		if rule, ok := compilePathRule(rawPath); ok {
			bypassPaths = append(bypassPaths, rule)
		}
	}

	canaryRoutes := make([]pathRule, 0, len(cfg.CanaryRoutes))
	for _, rawRoute := range cfg.CanaryRoutes {
		if rule, ok := compilePathRule(rawRoute); ok {
			canaryRoutes = append(canaryRoutes, rule)
		}
	}

	gqlList := cfg.GraphQLPaths
	if len(gqlList) == 0 {
		gqlList = []string{"/graphql", "/gql", "/api/graphql"}
	}
	graphqlPaths := make([]pathRule, 0, len(gqlList))
	for _, rawPath := range gqlList {
		if rule, ok := compilePathRule(rawPath); ok {
			graphqlPaths = append(graphqlPaths, rule)
		}
	}

	windowSec := cfg.IDORWindowSeconds
	if windowSec <= 0 {
		windowSec = 30
	}

	cfgCopy := cfg
	cfgCopy.TrustedProxies = append([]string(nil), cfg.TrustedProxies...)
	cfgCopy.BypassCIDRs = append([]string(nil), cfg.BypassCIDRs...)
	cfgCopy.BypassPaths = append([]string(nil), cfg.BypassPaths...)
	cfgCopy.CanaryRoutes = append([]string(nil), cfg.CanaryRoutes...)
	cfgCopy.GraphQLPaths = append([]string(nil), gqlList...)

	return &Gate{
		cfg:            cfgCopy,
		trustedProxies: trustedProxies,
		bypassCIDRs:    prefixes,
		bypassPaths:    bypassPaths,
		canaryRoutes:   canaryRoutes,
		graphqlPaths:   graphqlPaths,
		idorWindow:     time.Duration(windowSec) * time.Second,
		idorThreshold:  cfg.IDORVelocityThreshold,
		idor:           make(map[idorKey]*idorBucket),
		nowFn:          time.Now,
	}, nil
}

// ExtractClientIP safely extracts and validates the peer IP from r.RemoteAddr
// without trusting unverified X-Forwarded-For / X-Real-IP headers.
// To honor forwarding headers behind a reverse proxy, use (*Gate).ClientIP with
// trusted_proxies configured.
func ExtractClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if ip, ok := parseValidIP(r.RemoteAddr); ok {
		return ip
	}
	return ""
}

// IsTrustedProxy reports whether remoteAddr belongs to a configured trusted proxy CIDR.
func (g *Gate) IsTrustedProxy(remoteAddr string) bool {
	if len(g.trustedProxies) == 0 {
		return false
	}
	ipStr, ok := parseValidIP(remoteAddr)
	if !ok {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	unmapped := addr.Unmap()
	for _, pfx := range g.trustedProxies {
		if pfx.Contains(addr) || pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

// ClientIP returns the verified client IP address. Forwarding headers
// (X-Forwarded-For walked right-to-left, then X-Real-IP) are honored ONLY when
// r.RemoteAddr matches a configured trusted_proxies CIDR and the header entry
// parses strictly as a valid IP address.
func (g *Gate) ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	peerIP, peerOK := parseValidIP(r.RemoteAddr)
	if !g.IsTrustedProxy(r.RemoteAddr) {
		if peerOK {
			return peerIP
		}
		return ""
	}

	// Walk X-Forwarded-For right-to-left, skipping intermediate trusted proxies.
	if vals := r.Header.Values("X-Forwarded-For"); len(vals) > 0 {
		var hops []string
		for _, v := range vals {
			for _, part := range strings.Split(v, ",") {
				if p := strings.TrimSpace(part); p != "" {
					hops = append(hops, p)
				}
			}
		}
		for i := len(hops) - 1; i >= 0; i-- {
			ipStr, ok := parseValidIP(hops[i])
			if !ok {
				break // Malformed hop: stop trusting further left entries
			}
			if !g.isTrustedAddr(ipStr) {
				return ipStr
			}
		}
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ipStr, ok := parseValidIP(xri); ok {
			return ipStr
		}
	}

	if peerOK {
		return peerIP
	}
	return ""
}

func (g *Gate) isTrustedAddr(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	unmapped := addr.Unmap()
	for _, pfx := range g.trustedProxies {
		if pfx.Contains(addr) || pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

func parseValidIP(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), true
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return addr.Unmap().String(), true
		}
	}
	return "", false
}

// IsBypassPath reports whether r.URL matches a configured bypass path while
// rejecting traversal tricks (encoded slashes/dots or backslashes).
func (g *Gate) IsBypassPath(r *http.Request) (bool, string) {
	if r == nil || r.URL == nil {
		return false, ""
	}
	if hasSuspiciousTraversal(r.URL.Path, r.URL.RawPath) {
		return false, ""
	}
	cleaned, cleanedWithSlash := canonicalPaths(r.URL.Path)
	for _, rule := range g.bypassPaths {
		if matchBypassPath(rule, cleaned, cleanedWithSlash) {
			return true, "bypass_path:" + rule.raw
		}
	}
	return false, ""
}

// IsGraphQLPath reports whether the request path matches any configured GraphQL endpoint.
func (g *Gate) IsGraphQLPath(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	cleaned, cleanedWithSlash := canonicalPaths(stripSemicolonParams(r.URL.Path))
	lowerClean := strings.ToLower(cleaned)
	lowerWithSlash := strings.ToLower(cleanedWithSlash)
	for _, rule := range g.graphqlPaths {
		if matchBypassPath(rule, lowerClean, lowerWithSlash) {
			return true
		}
	}
	return false
}

func hasSuspiciousTraversal(decodedPath, rawPath string) bool {
	if strings.Contains(decodedPath, "..") || strings.Contains(decodedPath, `\`) {
		return true
	}
	if rawPath != "" {
		lowerRaw := strings.ToLower(rawPath)
		if strings.Contains(lowerRaw, "%2f") ||
			strings.Contains(lowerRaw, "%5c") ||
			strings.Contains(lowerRaw, "%2e") ||
			strings.Contains(lowerRaw, "..") ||
			strings.Contains(lowerRaw, `\`) {
			return true
		}
	}
	return false
}

// IsBypassed reports whether the request matches any hard zero-collateral
// bypass rule (BypassPaths, BypassCIDRs, or BypassHeader/BypassHeaderValue).
func (g *Gate) IsBypassed(r *http.Request, clientIP string) (bool, string) {
	if bypassed, reason := g.IsBypassPath(r); bypassed {
		return true, reason
	}

	if ipStr := strings.TrimSpace(clientIP); ipStr != "" {
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			unmapped := addr.Unmap()
			for _, pfx := range g.bypassCIDRs {
				if pfx.Contains(addr) || pfx.Contains(unmapped) {
					return true, "bypass_cidr:" + pfx.String()
				}
			}
		}
	}

	if r != nil && g.cfg.BypassHeader != "" && g.cfg.BypassHeaderValue != "" {
		if len(g.trustedProxies) == 0 || g.IsTrustedProxy(r.RemoteAddr) {
			got := r.Header.Get(g.cfg.BypassHeader)
			if subtle.ConstantTimeCompare([]byte(got), []byte(g.cfg.BypassHeaderValue)) == 1 {
				return true, "bypass_header:" + g.cfg.BypassHeader
			}
		}
	}

	return false, ""
}

// Evaluate applies hard bypass rules first, then evaluates provably adversarial
// triggers in deterministic priority order, returning "bypass", "mirage", or "pass".
func (g *Gate) Evaluate(r *http.Request, clientIP string, bodyPreview []byte, activeSession bool) Decision {
	if r == nil {
		return Decision{Action: ActionPass}
	}
	if clientIP == "" {
		clientIP = g.ClientIP(r)
	}

	// Tier 0: Zero-collateral hard bypass rules always run first.
	if bypassed, reason := g.IsBypassed(r, clientIP); bypassed {
		return Decision{
			Action:  ActionBypass,
			Trigger: ActionBypass,
			Reason:  reason,
		}
	}

	// Trigger 1: Explicit upstream WAF shunt signal (opt-in; enforces trusted_proxies when configured).
	if g.cfg.WAFShuntHeader != "" && g.cfg.WAFShuntValue != "" {
		if len(g.trustedProxies) == 0 || g.IsTrustedProxy(r.RemoteAddr) {
			got := strings.TrimSpace(r.Header.Get(g.cfg.WAFShuntHeader))
			if got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(g.cfg.WAFShuntValue)) == 1 {
				return Decision{
					Action:  ActionMirage,
					Trigger: "waf_shunt",
					Flags:   watermark.FlagWAFShunt,
					Reason:  fmt.Sprintf("matched upstream WAF shunt header %s", g.cfg.WAFShuntHeader),
				}
			}
		}
	}

	// Trigger 2: High-confidence undocumented canary routes (case-insensitive, semicolon-stripped, cleaned path).
	if r.URL != nil {
		normalized := stripSemicolonParams(strings.ReplaceAll(r.URL.Path, `\`, "/"))
		cleaned, cleanedWithSlash := canonicalPaths(normalized)
		lowerClean := strings.ToLower(cleaned)
		lowerWithSlash := strings.ToLower(cleanedWithSlash)
		for _, rule := range g.canaryRoutes {
			if matchCanaryPath(rule, lowerClean, lowerWithSlash) {
				return Decision{
					Action:  ActionMirage,
					Trigger: "canary_route",
					Flags:   watermark.FlagCanaryRoute,
					Reason:  fmt.Sprintf("matched canary route %s", rule.raw),
				}
			}
		}
	}

	// Trigger 3: Structurally tampered Bearer JWTs across all Authorization header values.
	if g.cfg.DetectTamperedJWT {
		for _, authVal := range r.Header.Values("Authorization") {
			if tampered, reason := detectTamperedJWT(authVal); tampered {
				return Decision{
					Action:  ActionMirage,
					Trigger: "tampered_jwt",
					Flags:   watermark.FlagTamperedJWT,
					Reason:  reason,
				}
			}
		}
	}

	// Trigger 4: GraphQL introspection probes scoped strictly to configured GraphQL routes.
	if g.cfg.DetectGraphQLIntrospection && g.IsGraphQLPath(r) {
		if detected, reason := detectGraphQLIntrospection(r, bodyPreview); detected {
			return Decision{
				Action:  ActionMirage,
				Trigger: "graphql_introspection",
				Flags:   watermark.FlagGraphQLIntrospection,
				Reason:  reason,
			}
		}
	}

	// Trigger 5: Continuation of an existing active mirage session.
	if activeSession {
		return Decision{
			Action:  ActionMirage,
			Trigger: "active_session",
			Reason:  "continuing active mirage session",
		}
	}

	// Trigger 6: Rapid IDOR 401/403/404 velocity across distinct object-ID paths.
	if g.idorThreshold > 0 {
		if count := g.currentIDORCount(clientIP, r.UserAgent()); count >= g.idorThreshold {
			return Decision{
				Action:  ActionMirage,
				Trigger: "idor_velocity",
				Flags:   watermark.FlagIDORVelocity,
				Reason:  fmt.Sprintf("observed %d distinct object-ID 401/403/404 responses within %s", count, g.idorWindow),
			}
		}
	}

	return Decision{Action: ActionPass}
}

// ObserveUpstreamStatus records upstream 401/403/404 responses on paths containing
// numeric, UUID, or object-ID segments for sliding-window IDOR velocity detection
// under strict memory bounds.
func (g *Gate) ObserveUpstreamStatus(clientIP, ua, rawPath string, statusCode int, now time.Time) {
	if g.idorThreshold <= 0 {
		return
	}
	if statusCode != http.StatusUnauthorized &&
		statusCode != http.StatusForbidden &&
		statusCode != http.StatusNotFound {
		return
	}

	if qIdx := strings.IndexByte(rawPath, '?'); qIdx >= 0 {
		rawPath = rawPath[:qIdx]
	}
	cleaned, _ := canonicalPaths(rawPath)
	if !isIDLikePath(cleaned) {
		return
	}
	if len(cleaned) > maxIDORPathLen {
		cleaned = cleaned[:maxIDORPathLen]
	}

	wall := g.nowFn()
	if now.IsZero() {
		now = wall
	}

	key := idorKey{
		ip: strings.TrimSpace(clientIP),
		ua: clampLen(ua, maxIDORUALen),
	}
	cutoff := now.Add(-g.idorWindow)

	g.mu.Lock()
	defer g.mu.Unlock()

	bucket, ok := g.idor[key]
	if !ok {
		if len(g.idor) >= maxIDORBuckets {
			g.pruneStaleBucketsLocked(wall)
		}
		if len(g.idor) >= maxIDORBuckets {
			g.evictOldestBucketsLocked(maxIDORBuckets / 10)
		}
		bucket = &idorBucket{
			paths: make(map[string]time.Time),
		}
		g.idor[key] = bucket
	}

	for p, ts := range bucket.paths {
		if ts.Before(cutoff) {
			delete(bucket.paths, p)
		}
	}

	maxTracked := g.idorThreshold * 4
	if maxTracked < 64 {
		maxTracked = 64
	}
	if _, exists := bucket.paths[cleaned]; exists || len(bucket.paths) < maxTracked {
		bucket.paths[cleaned] = now
	}
	if now.After(bucket.lastNow) || bucket.lastNow.IsZero() {
		bucket.lastNow = now
		bucket.lastWall = wall
	}
}

func (g *Gate) currentIDORCount(clientIP, ua string) int {
	key := idorKey{
		ip: strings.TrimSpace(clientIP),
		ua: clampLen(ua, maxIDORUALen),
	}
	wall := g.nowFn()

	g.mu.Lock()
	defer g.mu.Unlock()

	bucket, ok := g.idor[key]
	if !ok {
		return 0
	}

	evalNow := bucket.lastNow.Add(wall.Sub(bucket.lastWall))
	maxDrift := time.Hour
	if g.idorWindow*2 > maxDrift {
		maxDrift = g.idorWindow * 2
	}
	if !wall.Before(bucket.lastNow) && wall.Sub(bucket.lastNow) <= maxDrift {
		evalNow = wall
	}

	cutoff := evalNow.Add(-g.idorWindow)
	for p, ts := range bucket.paths {
		if ts.Before(cutoff) {
			delete(bucket.paths, p)
		}
	}
	if len(bucket.paths) == 0 {
		delete(g.idor, key)
		return 0
	}
	return len(bucket.paths)
}

func (g *Gate) pruneStaleBucketsLocked(wall time.Time) {
	maxIdle := g.idorWindow * 2
	if maxIdle < time.Minute {
		maxIdle = time.Minute
	}
	for k, b := range g.idor {
		if wall.Sub(b.lastWall) > maxIdle {
			delete(g.idor, k)
		}
	}
}

func (g *Gate) evictOldestBucketsLocked(count int) {
	if count < 1 {
		count = 1
	}
	type entry struct {
		key      idorKey
		lastWall time.Time
	}
	all := make([]entry, 0, len(g.idor))
	for k, b := range g.idor {
		all = append(all, entry{key: k, lastWall: b.lastWall})
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].lastWall.Before(all[j].lastWall)
	})
	if count > len(all) {
		count = len(all)
	}
	for i := 0; i < count; i++ {
		delete(g.idor, all[i].key)
	}
}

func clampLen(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func stripSemicolonParams(rawPath string) string {
	if !strings.ContainsRune(rawPath, ';') {
		return rawPath
	}
	segs := strings.Split(rawPath, "/")
	for i, seg := range segs {
		if idx := strings.IndexByte(seg, ';'); idx >= 0 {
			segs[i] = seg[:idx]
		}
	}
	return strings.Join(segs, "/")
}

func compilePathRule(raw string) (pathRule, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return pathRule{}, false
	}
	cleaned, _ := canonicalPaths(s)
	dirPrefix := strings.HasSuffix(s, "/") && cleaned != "/"
	return pathRule{
		raw:        s,
		cleaned:    cleaned,
		dirPrefix:  dirPrefix,
		exactRoot:  cleaned == "/",
		lowerClean: strings.ToLower(cleaned),
	}, true
}

func canonicalPaths(rawPath string) (cleaned string, withTrailingSlash string) {
	if rawPath == "" {
		return "/", "/"
	}
	p := rawPath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	hadSlash := strings.HasSuffix(p, "/")
	cleaned = path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if hadSlash && cleaned != "/" {
		return cleaned, cleaned + "/"
	}
	return cleaned, cleaned
}

func matchBypassPath(rule pathRule, cleaned, cleanedWithSlash string) bool {
	if rule.exactRoot {
		return cleaned == "/"
	}
	if rule.dirPrefix {
		return strings.HasPrefix(cleanedWithSlash, rule.cleaned+"/")
	}
	return cleaned == rule.cleaned || strings.HasPrefix(cleaned, rule.cleaned+"/")
}

func matchCanaryPath(rule pathRule, lowerClean, lowerWithSlash string) bool {
	if rule.exactRoot {
		return lowerClean == "/"
	}
	if rule.dirPrefix {
		return strings.HasPrefix(lowerWithSlash, rule.lowerClean+"/")
	}
	return lowerClean == rule.lowerClean ||
		strings.HasPrefix(lowerClean, rule.lowerClean+"/") ||
		strings.HasPrefix(lowerClean, rule.lowerClean+".")
}

// detectTamperedJWT inspects an Authorization: Bearer token and flags ONLY
// structurally tampered JWTs (alg:"none", empty/missing alg, malformed base64url
// or JSON header/payload on JWT-shaped tokens, or missing/empty/malformed signature).
// Well-formed signed JWTs and opaque non-JWT bearer tokens return (false, "").
func detectTamperedJWT(authHeader string) (bool, string) {
	auth := strings.TrimSpace(authHeader)
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "bearer ") {
		return false, ""
	}
	tok := strings.TrimSpace(auth[7:])
	if tok == "" {
		return false, ""
	}

	parts := strings.Split(tok, ".")
	switch len(parts) {
	case 1:
		return false, ""

	case 2:
		if hdr, ok := decodeJWTHeaderObject(parts[0]); ok && looksLikeJWTHeader(hdr) {
			return true, "bearer JWT missing signature segment"
		}
		return false, ""

	case 3:
		if parts[0] == "" || parts[1] == "" {
			return true, "bearer JWT has empty header or payload segment"
		}
		hdrBytes, hdrB64Err := base64.RawURLEncoding.DecodeString(parts[0])
		payBytes, payB64Err := base64.RawURLEncoding.DecodeString(parts[1])

		var hdrMap map[string]any
		hdrJSONOK := hdrB64Err == nil && json.Unmarshal(hdrBytes, &hdrMap) == nil && hdrMap != nil
		var payMap map[string]any
		payJSONOK := payB64Err == nil && json.Unmarshal(payBytes, &payMap) == nil && payMap != nil

		if hdrB64Err != nil || payB64Err != nil {
			// Only flag base64 errors when the token actually looks like a JWT attempt
			// (eyJ prefix, decoded JSON in the other part, or empty trailing signature),
			// preventing false positives on opaque dotted tokens like "app.v.secret".
			if hdrJSONOK || payJSONOK ||
				strings.HasPrefix(parts[0], "eyJ") ||
				strings.HasPrefix(parts[1], "eyJ") ||
				parts[2] == "" {
				return true, "bearer JWT contains malformed base64url header or payload"
			}
			return false, ""
		}

		if hdrJSONOK {
			algRaw, hasAlg := hdrMap["alg"]
			algStr, isStr := algRaw.(string)
			algTrim := strings.TrimSpace(algStr)
			if !hasAlg || !isStr || algTrim == "" {
				return true, "bearer JWT has missing or empty alg header"
			}
			if strings.EqualFold(algTrim, "none") {
				return true, "bearer JWT attempts alg=none downgrade"
			}
			if parts[2] == "" {
				return true, "bearer JWT has empty signature segment"
			}
			if _, err := base64.RawURLEncoding.DecodeString(parts[2]); err != nil {
				return true, "bearer JWT has malformed base64url signature"
			}
			if !payJSONOK {
				return true, "bearer JWT has malformed JSON payload"
			}
			return false, ""
		}

		if payJSONOK {
			return true, "bearer JWT has malformed JSON header"
		}
		if parts[2] == "" {
			return true, "bearer token has empty trailing signature segment"
		}
		if strings.HasPrefix(parts[0], "eyJ") {
			return true, "bearer JWT header is truncated or corrupted JSON"
		}
		return false, ""

	case 4:
		if strings.HasPrefix(parts[0], "eyJ") || strings.HasPrefix(parts[1], "eyJ") {
			return true, "bearer JWT has unexpected extra segment"
		}
		if hdr, ok := decodeJWTHeaderObject(parts[0]); ok && looksLikeJWTHeader(hdr) {
			return true, "bearer JWT has unexpected extra segment"
		}
		return false, ""

	default:
		return false, ""
	}
}

func decodeJWTHeaderObject(seg string) (map[string]any, bool) {
	if seg == "" {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func looksLikeJWTHeader(m map[string]any) bool {
	if _, ok := m["alg"]; ok {
		return true
	}
	if typ, ok := m["typ"].(string); ok && strings.EqualFold(typ, "JWT") {
		return true
	}
	return false
}

// detectGraphQLIntrospection checks query parameters and JSON/raw GraphQL body
// previews for __schema or __type using identifier boundaries (so __typename
// never false-positives) while decoding JSON unicode escapes like \u005f.
func detectGraphQLIntrospection(r *http.Request, bodyPreview []byte) (bool, string) {
	if r != nil && r.URL != nil {
		if kw := findIntrospectionKeyword(r.URL.RawQuery); kw != "" {
			return true, "GraphQL introspection keyword " + kw + " in query string"
		}
		for k, vals := range r.URL.Query() {
			if kw := findIntrospectionKeyword(k); kw != "" {
				return true, "GraphQL introspection keyword " + kw + " in query parameter"
			}
			for _, v := range vals {
				if kw := findIntrospectionKeyword(v); kw != "" {
					return true, "GraphQL introspection keyword " + kw + " in query parameter"
				}
			}
		}
	}
	if len(bodyPreview) > 0 {
		// Decode JSON query string first so unicode escapes (\u005f\u005fschema) are caught.
		var gqlPayload struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(bodyPreview, &gqlPayload) == nil && gqlPayload.Query != "" {
			if kw := findIntrospectionKeyword(gqlPayload.Query); kw != "" {
				return true, "GraphQL introspection keyword " + kw + " in decoded JSON query"
			}
		}
		if kw := findIntrospectionKeyword(string(bodyPreview)); kw != "" {
			return true, "GraphQL introspection keyword " + kw + " in request body"
		}
	}
	return false, ""
}

func findIntrospectionKeyword(s string) string {
	for _, kw := range []string{"__schema", "__type"} {
		if containsWord(s, kw) {
			return kw
		}
	}
	return ""
}

func containsWord(s, kw string) bool {
	offset := 0
	for {
		idx := strings.Index(s[offset:], kw)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		leftOK := pos == 0 || !isIdentByte(s[pos-1])
		rightPos := pos + len(kw)
		rightOK := rightPos == len(s) || !isIdentByte(s[rightPos])
		if leftOK && rightOK {
			return true
		}
		offset = pos + len(kw)
	}
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_'
}

func isIDLikePath(cleanedPath string) bool {
	for _, seg := range strings.Split(strings.Trim(cleanedPath, "/"), "/") {
		if seg == "" || isVersionSegment(seg) {
			continue
		}
		if isIDLikeSegment(seg) {
			return true
		}
	}
	return false
}

func isVersionSegment(seg string) bool {
	if len(seg) < 2 || len(seg) > 4 || (seg[0] != 'v' && seg[0] != 'V') {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

func isIDLikeSegment(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if isUUID(seg) {
		return true
	}
	if len(seg) >= 16 && isAllHex(seg) {
		return true
	}
	if idx := strings.IndexAny(seg, "_-"); idx > 0 && idx < len(seg)-1 {
		prefix := seg[:idx]
		suffix := seg[idx+1:]
		if !isVersionSegment(prefix) && hasDigit(suffix) && isAllAlnumDashUnderscore(suffix) {
			return true
		}
	}
	if len(seg) >= 8 {
		digits := 0
		letters := 0
		alnumOnly := true
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			switch {
			case c >= '0' && c <= '9':
				digits++
			case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
				letters++
			default:
				alnumOnly = false
			}
		}
		if alnumOnly && letters > 0 && digits >= 2 {
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAllHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func isAllAlnumDashUnderscore(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
