// Package watermark implements domain-separated HMAC-SHA256 cryptographic
// breadcrumbs and format-preserving honey-artifacts for provable agent-to-human
// handoff attribution.
package watermark

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"
)

const (
	// ProtocolVersion is the current binary breadcrumb envelope version.
	ProtocolVersion uint8 = 1

	// MinSecretBytes is the minimum master key length enforced by NewCodec.
	MinSecretBytes = 16

	envelopePayloadLen = 16
	envelopeMACLen     = 8
	envelopeTotalLen   = envelopePayloadLen + envelopeMACLen // 24 bytes -> 32 base64url chars

	// Anti-DoS scan caps for pre-gate request inspection.
	maxArtifactScanLen   = 2048
	maxVerifyChecksCall  = 16
	maxInspectHeaderVals = 4
)

// Kind identifies the surface format of a cryptographic breadcrumb.
type Kind uint8

const (
	KindShadowRoute Kind = 1
	KindAPIKey      Kind = 2
	KindHoneyJWT    Kind = 3
	KindTenantScope Kind = 4
	KindCursor      Kind = 5
)

// String returns a human-readable identifier for Kind.
func (k Kind) String() string {
	switch k {
	case KindShadowRoute:
		return "shadow_route"
	case KindAPIKey:
		return "api_key"
	case KindHoneyJWT:
		return "honey_jwt"
	case KindTenantScope:
		return "tenant_scope"
	case KindCursor:
		return "cursor"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(k))
	}
}

// TriggerFlags is a bitmask recording which Safe Activation Gate signal triggered
// the originating mirage session.
type TriggerFlags uint8

const (
	FlagCanaryRoute          TriggerFlags = 1 << 0
	FlagTamperedJWT          TriggerFlags = 1 << 1
	FlagGraphQLIntrospection TriggerFlags = 1 << 2
	FlagWAFShunt             TriggerFlags = 1 << 3
	FlagIDORVelocity         TriggerFlags = 1 << 4
	FlagBreadcrumbReuse      TriggerFlags = 1 << 5
)

// Names expands the set flags into readable labels.
func (f TriggerFlags) Names() []string {
	var out []string
	if f&FlagCanaryRoute != 0 {
		out = append(out, "canary_route")
	}
	if f&FlagTamperedJWT != 0 {
		out = append(out, "tampered_jwt")
	}
	if f&FlagGraphQLIntrospection != 0 {
		out = append(out, "graphql_introspection")
	}
	if f&FlagWAFShunt != 0 {
		out = append(out, "waf_shunt")
	}
	if f&FlagIDORVelocity != 0 {
		out = append(out, "idor_velocity")
	}
	if f&FlagBreadcrumbReuse != 0 {
		out = append(out, "breadcrumb_reuse")
	}
	return out
}

// Breadcrumb represents a decoded and cryptographically verified watermark.
type Breadcrumb struct {
	Version    uint8        `json:"version"`
	Kind       Kind         `json:"kind"`
	KindName   string       `json:"kind_name"`
	SessionID  uint64       `json:"session_id"`
	SessionHex string       `json:"session_hex"`
	IssuedAt   time.Time    `json:"issued_at"`
	Depth      uint8        `json:"depth"`
	Flags      TriggerFlags `json:"flags"`
	FlagNames  []string     `json:"flag_names"`
	Token      string       `json:"token"`
	Source     string       `json:"source,omitempty"`
}

// Errors returned during verification.
var (
	ErrWeakSecret     = errors.New("watermark: master secret must be at least 16 bytes")
	ErrInvalidFormat  = errors.New("watermark: invalid format")
	ErrUnsupportedVer = errors.New("watermark: unsupported version")
	ErrInvalidMAC     = errors.New("watermark: cryptographic signature mismatch")
)

// Codec mints and verifies cryptographic breadcrumbs using domain-separated keys.
type Codec struct {
	kBreadcrumb  []byte
	kLabyrinth   []byte
	kJWT         []byte
	kSession     []byte
	apiKeyPrefix string
	jwtIssuer    string
	jwtAudience  string
}

// Options configures surface encodings for a Codec.
type Options struct {
	APIKeyPrefix string
	JWTIssuer    string
	JWTAudience  string
}

// NewCodec derives isolated HMAC-SHA256 subkeys from masterSecret.
func NewCodec(masterSecret []byte, opts Options) (*Codec, error) {
	if len(masterSecret) < MinSecretBytes {
		return nil, ErrWeakSecret
	}
	if opts.APIKeyPrefix == "" {
		opts.APIKeyPrefix = "mg_live_"
	}
	if opts.JWTIssuer == "" {
		opts.JWTIssuer = "auth.internal.acme-cloud.local"
	}
	if opts.JWTAudience == "" {
		opts.JWTAudience = "acme-internal-api"
	}
	return &Codec{
		kBreadcrumb:  deriveSubkey(masterSecret, "miragegate:v1:breadcrumb"),
		kLabyrinth:   deriveSubkey(masterSecret, "miragegate:v1:labyrinth"),
		kJWT:         deriveSubkey(masterSecret, "miragegate:v1:honey-jwt"),
		kSession:     deriveSubkey(masterSecret, "miragegate:v1:session-id"),
		apiKeyPrefix: opts.APIKeyPrefix,
		jwtIssuer:    opts.JWTIssuer,
		jwtAudience:  opts.JWTAudience,
	}, nil
}

func deriveSubkey(master []byte, label string) []byte {
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(label))
	return mac.Sum(nil)
}

func writeLengthPrefixed(mac interface{ Write([]byte) (int, error) }, part string) {
	var lenBuf [4]byte
	n := len(part)
	if n > math.MaxUint32 {
		n = math.MaxUint32
	}
	binary.BigEndian.PutUint32(lenBuf[:], uint32(n))
	_, _ = mac.Write(lenBuf[:])
	_, _ = mac.Write([]byte(part[:n]))
}

// DeriveSeed returns a deterministic 32-byte seed for procedural labyrinth
// synthesis using unambiguous length-prefixed framing.
func (c *Codec) DeriveSeed(sessionID uint64, parts ...string) [32]byte {
	mac := hmac.New(sha256.New, c.kLabyrinth)
	var idBuf [8]byte
	binary.BigEndian.PutUint64(idBuf[:], sessionID)
	_, _ = mac.Write(idBuf[:])
	for _, p := range parts {
		writeLengthPrefixed(mac, p)
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// DeriveSessionID deterministically hashes a client fingerprint into a 64-bit
// session ID using length-prefixed framing.
func (c *Codec) DeriveSessionID(ip, userAgent string) uint64 {
	mac := hmac.New(sha256.New, c.kSession)
	writeLengthPrefixed(mac, ip)
	writeLengthPrefixed(mac, userAgent)
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8])
}

// FormatSessionID renders a 64-bit session ID as a compact 16-char lowercase hex string.
func FormatSessionID(id uint64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], id)
	return hex.EncodeToString(b[:])
}

func clampEpochUint32(t time.Time) uint32 {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	sec := t.UTC().Unix()
	if sec < 0 {
		return 0
	}
	if sec > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(sec)
}

// MintRawToken encodes and authenticates a 24-byte breadcrumb envelope as a
// 32-character raw Base64URL string.
func (c *Codec) MintRawToken(kind Kind, sessionID uint64, issuedAt time.Time, depth uint8, flags TriggerFlags) string {
	var buf [envelopeTotalLen]byte
	buf[0] = ProtocolVersion
	buf[1] = uint8(kind)
	binary.BigEndian.PutUint64(buf[2:10], sessionID)
	binary.BigEndian.PutUint32(buf[10:14], clampEpochUint32(issuedAt))
	buf[14] = depth
	buf[15] = uint8(flags)

	mac := hmac.New(sha256.New, c.kBreadcrumb)
	_, _ = mac.Write(buf[:envelopePayloadLen])
	copy(buf[envelopePayloadLen:], mac.Sum(nil)[:envelopeMACLen])

	return base64.RawURLEncoding.EncodeToString(buf[:])
}

// VerifyRawToken verifies a 32-character Base64URL watermark token in constant time.
func (c *Codec) VerifyRawToken(token string) (Breadcrumb, error) {
	if len(token) != 32 {
		return Breadcrumb{}, ErrInvalidFormat
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != envelopeTotalLen {
		return Breadcrumb{}, ErrInvalidFormat
	}
	if raw[0] != ProtocolVersion {
		return Breadcrumb{}, ErrUnsupportedVer
	}
	mac := hmac.New(sha256.New, c.kBreadcrumb)
	_, _ = mac.Write(raw[:envelopePayloadLen])
	expected := mac.Sum(nil)[:envelopeMACLen]
	if !hmac.Equal(raw[envelopePayloadLen:], expected) {
		return Breadcrumb{}, ErrInvalidMAC
	}
	kind := Kind(raw[1])
	sid := binary.BigEndian.Uint64(raw[2:10])
	ts := time.Unix(int64(binary.BigEndian.Uint32(raw[10:14])), 0).UTC()
	depth := raw[14]
	flags := TriggerFlags(raw[15])

	return Breadcrumb{
		Version:    raw[0],
		Kind:       kind,
		KindName:   kind.String(),
		SessionID:  sid,
		SessionHex: FormatSessionID(sid),
		IssuedAt:   ts,
		Depth:      depth,
		Flags:      flags,
		FlagNames:  flags.Names(),
		Token:      token,
	}, nil
}

// MintShadowRoute builds a realistic watermarked internal route slug.
func (c *Codec) MintShadowRoute(prefix string, sessionID uint64, issuedAt time.Time, depth uint8, flags TriggerFlags) string {
	tok := c.MintRawToken(KindShadowRoute, sessionID, issuedAt, depth, flags)
	prefix = strings.TrimRight(prefix, "/")
	if prefix == "" {
		prefix = "/v2-internal/ops"
	}
	return prefix + "-" + tok
}

// MintAPIKey builds a format-preserving watermarked honey API key.
func (c *Codec) MintAPIKey(sessionID uint64, issuedAt time.Time, depth uint8, flags TriggerFlags) string {
	tok := c.MintRawToken(KindAPIKey, sessionID, issuedAt, depth, flags)
	return c.apiKeyPrefix + tok
}

// MintTenantScope builds a watermarked tenant-scope header value (org_<token>).
func (c *Codec) MintTenantScope(sessionID uint64, issuedAt time.Time, depth uint8, flags TriggerFlags) string {
	tok := c.MintRawToken(KindTenantScope, sessionID, issuedAt, depth, flags)
	return "org_" + tok
}

// MintCursor builds a watermarked pagination cursor token (cur_<token>).
func (c *Codec) MintCursor(sessionID uint64, issuedAt time.Time, depth uint8, flags TriggerFlags) string {
	tok := c.MintRawToken(KindCursor, sessionID, issuedAt, depth, flags)
	return "cur_" + tok
}

// MintHoneyJWT creates a standard RFC 7519 HS256 JWT whose kid and jti carry a
// cryptographically signed MirageGate breadcrumb.
func (c *Codec) MintHoneyJWT(sessionID uint64, issuedAt time.Time, depth uint8, flags TriggerFlags, subject string) string {
	if issuedAt.IsZero() {
		issuedAt = time.Now().UTC()
	}
	tok := c.MintRawToken(KindHoneyJWT, sessionID, issuedAt, depth, flags)
	if subject == "" {
		subject = "svc-staging-exporter"
	}
	header := map[string]any{
		"alg": "HS256",
		"typ": "JWT",
		"kid": "k-" + tok[:10],
	}
	claims := map[string]any{
		"iss":   c.jwtIssuer,
		"aud":   c.jwtAudience,
		"sub":   subject,
		"role":  "internal_readonly_exporter",
		"scope": "vault:export:staging billing:read ops:diag",
		"iat":   issuedAt.UTC().Unix(),
		"exp":   issuedAt.UTC().Add(4 * time.Hour).Unix(),
		"jti":   tok,
	}
	hBytes, _ := json.Marshal(header)
	pBytes, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)

	mac := hmac.New(sha256.New, c.kJWT)
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig
}

// VerifyHoneyJWT verifies the JWT HS256 header & signature, issuer/audience,
// and the embedded jti breadcrumb (requiring KindHoneyJWT).
func (c *Codec) VerifyHoneyJWT(jwtStr string) (Breadcrumb, error) {
	s := strings.TrimSpace(jwtStr)
	if len(s) == 0 || len(s) > maxArtifactScanLen {
		return Breadcrumb{}, ErrInvalidFormat
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Breadcrumb{}, ErrInvalidFormat
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Breadcrumb{}, ErrInvalidFormat
	}
	mac := hmac.New(sha256.New, c.kJWT)
	_, _ = mac.Write([]byte(signingInput))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return Breadcrumb{}, ErrInvalidMAC
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Breadcrumb{}, ErrInvalidFormat
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "HS256" || !strings.EqualFold(hdr.Typ, "JWT") {
		return Breadcrumb{}, ErrInvalidFormat
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Breadcrumb{}, ErrInvalidFormat
	}
	var claims struct {
		JTI string `json:"jti"`
		Iss string `json:"iss"`
		Aud string `json:"aud"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil || claims.JTI == "" {
		return Breadcrumb{}, ErrInvalidFormat
	}
	if c.jwtIssuer != "" && claims.Iss != c.jwtIssuer {
		return Breadcrumb{}, ErrInvalidMAC
	}
	if c.jwtAudience != "" && claims.Aud != c.jwtAudience {
		return Breadcrumb{}, ErrInvalidMAC
	}
	b, err := c.VerifyRawToken(claims.JTI)
	if err != nil {
		return Breadcrumb{}, err
	}
	if b.Kind != KindHoneyJWT {
		return Breadcrumb{}, ErrInvalidMAC
	}
	return b, nil
}

// VerifyAny verifies an artifact string (raw token, API key, honey-JWT, shadow
// route path, tenant scope, or pagination cursor) under strict CPU/length bounds.
func (c *Codec) VerifyAny(artifact string) (Breadcrumb, error) {
	s := strings.TrimSpace(artifact)
	if s == "" || len(s) > maxArtifactScanLen {
		return Breadcrumb{}, ErrInvalidFormat
	}
	if len(s) >= 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if s == "" {
		return Breadcrumb{}, ErrInvalidFormat
	}
	if strings.Count(s, ".") == 2 && strings.HasPrefix(s, "eyJ") {
		if b, err := c.VerifyHoneyJWT(s); err == nil {
			return b, nil
		}
	}
	if strings.HasPrefix(s, c.apiKeyPrefix) {
		cand := strings.TrimPrefix(s, c.apiKeyPrefix)
		if b, err := c.VerifyRawToken(cand); err == nil {
			return b, nil
		}
	}
	for _, prefix := range []string{"org_", "cur_"} {
		if strings.HasPrefix(s, prefix) {
			cand := strings.TrimPrefix(s, prefix)
			if b, err := c.VerifyRawToken(cand); err == nil {
				return b, nil
			}
		}
	}
	if len(s) == 32 {
		if b, err := c.VerifyRawToken(s); err == nil {
			return b, nil
		}
	}

	// Bounded candidate extraction across path/query/delimiter boundaries,
	// supporting suffixed route segments such as /v2-internal/ops-<token>.json.
	checks := 0
	tried := make(map[string]struct{}, maxVerifyChecksCall)
	tryCandidate := func(cand string) (Breadcrumb, bool) {
		if len(cand) != 32 || checks >= maxVerifyChecksCall {
			return Breadcrumb{}, false
		}
		if _, dup := tried[cand]; dup {
			return Breadcrumb{}, false
		}
		tried[cand] = struct{}{}
		checks++
		if b, err := c.VerifyRawToken(cand); err == nil {
			return b, true
		}
		return Breadcrumb{}, false
	}

	for _, seg := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || r == '?' || r == '&' || r == '=' || r == ' ' || r == ';'
	}) {
		if checks >= maxVerifyChecksCall {
			break
		}
		if len(seg) < 32 {
			continue
		}
		// Strip optional extension (.json, .txt) on route segments.
		base := seg
		if dot := strings.LastIndexByte(base, '.'); dot >= 32 {
			base = base[:dot]
		}
		if b, ok := tryCandidate(base); ok {
			return b, nil
		}
		if len(base) > 32 {
			if b, ok := tryCandidate(base[len(base)-32:]); ok {
				return b, nil
			}
		}
		// Check 32-char substrings starting right after '-' or '_' prefixes.
		for i := 0; i < len(base)-32 && checks < maxVerifyChecksCall; i++ {
			if base[i] == '-' || base[i] == '_' {
				if b, ok := tryCandidate(base[i+1 : i+33]); ok {
					return b, nil
				}
			}
		}
	}

	return Breadcrumb{}, ErrInvalidMAC
}

// InspectRequest scans HTTP authorization headers, API keys, tenant headers,
// query cursors, and route path segments across all header/query values with
// strict per-request scan bounds to guarantee O(1) ~µs overhead.
func (c *Codec) InspectRequest(r *http.Request) []Breadcrumb {
	if r == nil {
		return nil
	}
	var found []Breadcrumb
	seen := make(map[string]struct{})
	add := func(b Breadcrumb, source string) {
		if _, dup := seen[b.Token]; dup {
			return
		}
		seen[b.Token] = struct{}{}
		b.Source = source
		found = append(found, b)
	}

	inspectHeader := func(name string) {
		vals := r.Header.Values(name)
		if len(vals) > maxInspectHeaderVals {
			vals = vals[:maxInspectHeaderVals]
		}
		for _, val := range vals {
			if len(val) == 0 || len(val) > maxArtifactScanLen {
				continue
			}
			if b, err := c.VerifyAny(val); err == nil {
				add(b, "header:"+name)
			}
		}
	}

	inspectHeader("Authorization")
	inspectHeader("X-API-Key")
	inspectHeader("X-Tenant-Scope")

	if r.URL != nil && r.URL.Path != "" && len(r.URL.Path) <= maxArtifactScanLen {
		if b, err := c.VerifyAny(r.URL.Path); err == nil {
			add(b, "path:"+r.URL.Path)
		}
	}

	if r.URL != nil && len(r.URL.RawQuery) > 0 && len(r.URL.RawQuery) <= maxArtifactScanLen*2 {
		q := r.URL.Query()
		for _, param := range []string{"cursor", "page_token", "api_key", "token", "scope"} {
			vals := q[param]
			if len(vals) > maxInspectHeaderVals {
				vals = vals[:maxInspectHeaderVals]
			}
			for _, v := range vals {
				if len(v) == 0 || len(v) > maxArtifactScanLen {
					continue
				}
				if b, err := c.VerifyAny(v); err == nil {
					add(b, "query:"+param)
				}
			}
		}
	}

	return found
}
