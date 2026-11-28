// Package config loads, validates, and provides defaults for MirageGate.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ejames-dev/MirageGate/internal/yamlmini"
)

// Config holds the full declarative configuration for a MirageGate instance.
type Config struct {
	Server    ServerConfig    `json:"server"`
	Crypto    CryptoConfig    `json:"crypto"`
	Schema    SchemaConfig    `json:"schema"`
	Gate      GateConfig      `json:"gate"`
	Labyrinth LabyrinthConfig `json:"labyrinth"`
	Telemetry TelemetryConfig `json:"telemetry"`
}

// ServerConfig controls listener addresses, upstream target, trusted proxies, and HTTP timeouts.
type ServerConfig struct {
	ProxyListen    string   `json:"proxy_listen"`
	AdminListen    string   `json:"admin_listen"`
	Upstream       string   `json:"upstream"`
	TrustedProxies []string `json:"trusted_proxies"`
	ReadTimeoutMs  int      `json:"read_timeout_ms"`
	WriteTimeoutMs int      `json:"write_timeout_ms"`
}

// CryptoConfig configures master key sourcing and format-preserving breadcrumb prefixes.
type CryptoConfig struct {
	Secret       string `json:"secret"`
	SecretEnv    string `json:"secret_env"`
	APIKeyPrefix string `json:"api_key_prefix"`
	JWTIssuer    string `json:"jwt_issuer"`
	JWTAudience  string `json:"jwt_audience"`
}

// SchemaConfig controls OpenAPI schema ingestion for procedural labyrinth realism.
type SchemaConfig struct {
	OpenAPIPath    string `json:"openapi_path"`
	InternalDomain string `json:"internal_domain"`
}

// GateConfig configures the Safe Activation Gate bypass rules and adversarial triggers.
type GateConfig struct {
	TrustedProxies             []string `json:"trusted_proxies"`
	BypassCIDRs                []string `json:"bypass_cidrs"`
	BypassPaths                []string `json:"bypass_paths"`
	BypassHeader               string   `json:"bypass_header"`
	BypassHeaderValue          string   `json:"bypass_header_value"`
	CanaryRoutes               []string `json:"canary_routes"`
	GraphQLPaths               []string `json:"graphql_paths"`
	WAFShuntHeader             string   `json:"waf_shunt_header"`
	WAFShuntValue              string   `json:"waf_shunt_value"`
	DetectTamperedJWT          bool     `json:"detect_tampered_jwt"`
	DetectGraphQLIntrospection bool     `json:"detect_graphql_introspection"`
	IDORVelocityThreshold      int      `json:"idor_velocity_threshold"`
	IDORWindowSeconds          int      `json:"idor_window_seconds"`
}

// LabyrinthConfig tunes deterministic labyrinth depth, pacing, and attacker cost estimation.
type LabyrinthConfig struct {
	MaxDepth                       int     `json:"max_depth"`
	MinLatencyMs                   int     `json:"min_latency_ms"`
	MaxLatencyMs                   int     `json:"max_latency_ms"`
	RecordsPerPage                 int     `json:"records_per_page"`
	SessionTTLMinutes              int     `json:"session_ttl_minutes"`
	AttackerModelName              string  `json:"attacker_model_name"`
	AttackerInputUSDPer1M          float64 `json:"attacker_input_usd_per_1m"`
	AttackerOutputUSDPer1M         float64 `json:"attacker_output_usd_per_1m"`
	AttackerSystemPromptTokens     int     `json:"attacker_system_prompt_tokens"`
	AttackerReasoningTokensPerTurn int     `json:"attacker_reasoning_tokens_per_turn"`
	AttackerContextCapTokens       int     `json:"attacker_context_cap_tokens"`
}

// TelemetryConfig controls SIEM output and in-memory event retention.
type TelemetryConfig struct {
	ECSOutputPath     string `json:"ecs_output_path"`
	MaxEventsInMemory int    `json:"max_events_in_memory"`
}

// Default returns a ready-to-use configuration with secure defaults.
func Default() Config {
	return Config{
		Server: ServerConfig{
			ProxyListen:    ":8080",
			AdminListen:    "127.0.0.1:8081",
			Upstream:       "http://127.0.0.1:9000",
			ReadTimeoutMs:  10000,
			WriteTimeoutMs: 15000,
		},
		Crypto: CryptoConfig{
			SecretEnv:    "MIRAGEGATE_SECRET",
			APIKeyPrefix: "mg_live_",
			JWTIssuer:    "auth.internal.acme-cloud.local",
			JWTAudience:  "acme-internal-api",
		},
		Schema: SchemaConfig{
			InternalDomain: "internal.acme-cloud.local",
		},
		Gate: GateConfig{
			BypassPaths: []string{"/healthz", "/readyz", "/metrics", "/static/"},
			CanaryRoutes: []string{
				"/.env",
				"/.git/config",
				"/admin/debug",
				"/actuator/env",
				"/debug/pprof",
				"/swagger-internal.json",
				"/api/v1/internal/tokens",
				"/api/v1/admin/config",
			},
			GraphQLPaths:               []string{"/graphql", "/gql", "/api/graphql"},
			WAFShuntHeader:             "X-Mirage-Shunt",
			WAFShuntValue:              "", // Opt-in: set a secret value and trusted_proxies to enable
			DetectTamperedJWT:          true,
			DetectGraphQLIntrospection: true,
			IDORVelocityThreshold:      6,
			IDORWindowSeconds:          30,
		},
		Labyrinth: LabyrinthConfig{
			MaxDepth:                       6,
			MinLatencyMs:                   8,
			MaxLatencyMs:                   35,
			RecordsPerPage:                 12,
			SessionTTLMinutes:              120,
			AttackerModelName:              "Frontier Reasoning ($3/$15 per 1M)",
			AttackerInputUSDPer1M:          3.00,
			AttackerOutputUSDPer1M:         15.00,
			AttackerSystemPromptTokens:     1800,
			AttackerReasoningTokensPerTurn: 420,
			AttackerContextCapTokens:       128000,
		},
		Telemetry: TelemetryConfig{
			MaxEventsInMemory: 2000,
		},
	}
}

// LoadFile reads a YAML or JSON configuration file layered over Default(),
// strictly rejecting unknown keys so security typos fail fast.
func LoadFile(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := yamlmini.UnmarshalStrict(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// ResolveSecret returns the master key bytes and whether an ephemeral key was generated.
func (c *Config) ResolveSecret() ([]byte, bool, error) {
	if c.Crypto.SecretEnv != "" {
		if envVal := strings.TrimSpace(os.Getenv(c.Crypto.SecretEnv)); envVal != "" {
			if len(envVal) < 16 {
				return nil, false, fmt.Errorf("config: secret from %s must be at least 16 bytes", c.Crypto.SecretEnv)
			}
			return []byte(envVal), false, nil
		}
	}
	if s := strings.TrimSpace(c.Crypto.Secret); s != "" {
		if len(s) < 16 {
			return nil, false, fmt.Errorf("config: crypto.secret must be at least 16 bytes")
		}
		return []byte(s), false, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, false, fmt.Errorf("generate ephemeral secret: %w", err)
	}
	return []byte(hex.EncodeToString(buf)), true, nil
}

// Validate checks structural, network, and upper-bound configuration invariants.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Server.Upstream) == "" {
		return fmt.Errorf("config: server.upstream is required")
	}
	u, err := url.Parse(c.Server.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("config: invalid server.upstream %q", c.Server.Upstream)
	}
	if c.Server.ProxyListen != "" {
		if _, _, err := net.SplitHostPort(c.Server.ProxyListen); err != nil {
			return fmt.Errorf("config: invalid server.proxy_listen %q: %w", c.Server.ProxyListen, err)
		}
	}
	if c.Server.AdminListen != "" {
		if _, _, err := net.SplitHostPort(c.Server.AdminListen); err != nil {
			return fmt.Errorf("config: invalid server.admin_listen %q: %w", c.Server.AdminListen, err)
		}
	}

	// Propagate server.trusted_proxies into gate.trusted_proxies if unset.
	if len(c.Gate.TrustedProxies) == 0 && len(c.Server.TrustedProxies) > 0 {
		c.Gate.TrustedProxies = append([]string(nil), c.Server.TrustedProxies...)
	}
	for _, cidr := range c.Server.TrustedProxies {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("config: invalid server.trusted_proxies entry %q: %w", cidr, err)
		}
	}
	for _, cidr := range c.Gate.TrustedProxies {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("config: invalid gate.trusted_proxies entry %q: %w", cidr, err)
		}
	}
	for _, cidr := range c.Gate.BypassCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("config: invalid gate.bypass_cidrs entry %q: %w", cidr, err)
		}
	}

	if c.Labyrinth.MaxDepth < 1 {
		c.Labyrinth.MaxDepth = 6
	}
	if c.Labyrinth.MaxDepth > 255 {
		c.Labyrinth.MaxDepth = 255
	}
	if c.Labyrinth.MinLatencyMs < 0 {
		c.Labyrinth.MinLatencyMs = 0
	}
	if c.Labyrinth.MaxLatencyMs > 30000 {
		c.Labyrinth.MaxLatencyMs = 30000
	}
	if c.Labyrinth.MinLatencyMs > c.Labyrinth.MaxLatencyMs {
		c.Labyrinth.MaxLatencyMs = c.Labyrinth.MinLatencyMs
	}
	if c.Labyrinth.RecordsPerPage < 1 {
		c.Labyrinth.RecordsPerPage = 10
	}
	if c.Labyrinth.RecordsPerPage > 100 {
		c.Labyrinth.RecordsPerPage = 100
	}
	if c.Labyrinth.SessionTTLMinutes < 1 {
		c.Labyrinth.SessionTTLMinutes = 120
	}
	if c.Gate.IDORWindowSeconds < 1 {
		c.Gate.IDORWindowSeconds = 30
	}
	if c.Telemetry.MaxEventsInMemory < 50 {
		c.Telemetry.MaxEventsInMemory = 2000
	}
	if c.Telemetry.MaxEventsInMemory > 20000 {
		c.Telemetry.MaxEventsInMemory = 20000
	}
	if c.Crypto.APIKeyPrefix == "" {
		c.Crypto.APIKeyPrefix = "mg_live_"
	}
	if c.Crypto.JWTIssuer == "" {
		c.Crypto.JWTIssuer = "auth.internal.acme-cloud.local"
	}
	if c.Crypto.JWTAudience == "" {
		c.Crypto.JWTAudience = "acme-internal-api"
	}
	return nil
}

// ReadTimeout returns the configured HTTP read timeout.
func (s ServerConfig) ReadTimeout() time.Duration {
	if s.ReadTimeoutMs <= 0 {
		return 10 * time.Second
	}
	return time.Duration(s.ReadTimeoutMs) * time.Millisecond
}

// WriteTimeout returns the configured HTTP write timeout.
func (s ServerConfig) WriteTimeout() time.Duration {
	if s.WriteTimeoutMs <= 0 {
		return 15 * time.Second
	}
	return time.Duration(s.WriteTimeoutMs) * time.Millisecond
}
