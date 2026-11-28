// Package labyrinth implements MirageGate's zero-LLM deterministic procedural
// API synthesis engine. Responses are seeded via HMAC-SHA256 + ChaCha8 so
// identical requests yield byte-for-byte identical schema-shaped JSON payloads
// while advancing adversarial sessions through a calibrated near-miss progression.
package labyrinth

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/ejames-dev/MirageGate/internal/config"
	"github.com/ejames-dev/MirageGate/internal/schema"
	"github.com/ejames-dev/MirageGate/internal/watermark"
)

// Fixed reference epoch used strictly for PRNG-derived synthetic timestamps so
// synthesized records never vary with wall-clock time.
var syntheticBaseEpoch = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

// Result contains the complete synthesized HTTP response and attribution metadata.
type Result struct {
	StatusCode     int
	Headers        http.Header
	Body           []byte
	Depth          int
	MintedKind     string
	MintedArtifact string
	SimulatedDelay time.Duration
}

// Engine synthesizes deterministic, OpenAPI-shaped near-miss HTTP responses.
// Engine is immutable after construction and safe for concurrent use.
type Engine struct {
	cfg          config.LabyrinthConfig
	codec        *watermark.Codec
	model        *schema.APIModel
	schemaNames  []string
	schemaFields map[string][]string
	resources    []string
	paths        []string
	queryParams  []string
	domain       string
}

// New creates a deterministic procedural labyrinth Engine backed by codec and model.
func New(cfg config.LabyrinthConfig, codec *watermark.Codec, model *schema.APIModel) *Engine {
	if codec == nil {
		codec, _ = watermark.NewCodec([]byte("miragegate-fallback-nonprod-key!"), watermark.Options{})
	}
	if model == nil {
		model = schema.DefaultModel("")
	}
	if cfg.MaxDepth < 1 {
		cfg.MaxDepth = 6
	}
	if cfg.MinLatencyMs < 0 {
		cfg.MinLatencyMs = 0
	}
	if cfg.MaxLatencyMs < cfg.MinLatencyMs {
		cfg.MaxLatencyMs = cfg.MinLatencyMs
	}
	if cfg.RecordsPerPage < 1 {
		cfg.RecordsPerPage = 12
	}

	domain := strings.TrimSpace(model.InternalDomain)
	if domain == "" {
		domain = "internal.acme-cloud.local"
	}

	resources := append([]string(nil), model.Resources...)
	if len(resources) == 0 {
		resources = []string{"tenants", "invoices", "deployments", "audit-logs"}
	}
	sort.Strings(resources)

	paths := append([]string(nil), model.Paths...)
	if len(paths) == 0 {
		paths = []string{"/api/v1/tenants", "/api/v1/invoices", "/api/v1/deployments"}
	}
	sort.Strings(paths)

	queryParams := append([]string(nil), model.QueryParams...)
	if len(queryParams) == 0 {
		queryParams = []string{"tenant_id", "region", "cursor", "status"}
	}
	sort.Strings(queryParams)

	schemaFields := make(map[string][]string, len(model.SchemaFields))
	schemaNames := make([]string, 0, len(model.SchemaFields))
	for name, fields := range model.SchemaFields {
		if len(fields) == 0 {
			continue
		}
		cp := append([]string(nil), fields...)
		sort.Strings(cp)
		schemaFields[name] = cp
		schemaNames = append(schemaNames, name)
	}
	sort.Strings(schemaNames)
	if len(schemaNames) == 0 {
		fallback := schema.DefaultModel(domain)
		for name, fields := range fallback.SchemaFields {
			cp := append([]string(nil), fields...)
			sort.Strings(cp)
			schemaFields[name] = cp
			schemaNames = append(schemaNames, name)
		}
		sort.Strings(schemaNames)
	}

	return &Engine{
		cfg:          cfg,
		codec:        codec,
		model:        model,
		schemaNames:  schemaNames,
		schemaFields: schemaFields,
		resources:    resources,
		paths:        paths,
		queryParams:  queryParams,
		domain:       domain,
	}
}

// Synthesize deterministically generates a realistic near-miss JSON API response
// tailored to the request's progression depth, OpenAPI model, and cryptographic session.
// It never sleeps; callers may apply Result.SimulatedDelay asynchronously or before write.
func (e *Engine) Synthesize(
	r *http.Request,
	sessionID uint64,
	turnNumber int,
	flags watermark.TriggerFlags,
	breadcrumbs []watermark.Breadcrumb,
	now time.Time,
) Result {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	method := http.MethodGet
	reqPath := "/"
	rawQuery := ""
	tenantHeader := ""
	cursorParam := ""
	resourceParam := ""
	hasAuthHeader := false

	if r != nil {
		if r.Method != "" {
			method = r.Method
		}
		if r.URL != nil {
			reqPath = cleanRequestPath(r.URL.Path)
			rawQuery = r.URL.RawQuery
			q := r.URL.Query()
			cursorParam = strings.TrimSpace(q.Get("cursor"))
			if cursorParam == "" {
				cursorParam = strings.TrimSpace(q.Get("page_token"))
			}
			resourceParam = strings.TrimSpace(q.Get("resource"))
		}
		tenantHeader = strings.TrimSpace(r.Header.Get("X-Tenant-Scope"))
		hasAuthHeader = strings.TrimSpace(r.Header.Get("Authorization")) != ""
		if len(breadcrumbs) == 0 && e.codec != nil {
			breadcrumbs = e.codec.InspectRequest(r)
		}
	}

	hShape := canonicalHeaderShape(r)
	seed := e.codec.DeriveSeed(sessionID, method, reqPath, rawQuery, hShape)
	rng := rand.New(rand.NewChaCha8(seed))

	delay := e.computeDelay(rng)
	requestID := "req_" + randHex(rng, 12)
	headers := baseHeaders(requestID)

	depth := e.classifyDepth(reqPath, tenantHeader, cursorParam, breadcrumbs)

	switch {
	case depth >= 4:
		return e.synthesizeDepth4Plus(rng, reqPath, sessionID, turnNumber, depth, flags, headers, requestID, delay, now)
	case depth == 3:
		return e.synthesizeDepth3(rng, sessionID, flags, headers, requestID, delay, now)
	case depth == 2:
		return e.synthesizeDepth2(rng, reqPath, tenantHeader, resourceParam, sessionID, flags, headers, requestID, delay, now)
	case depth == 1:
		return e.synthesizeDepth1(rng, reqPath, sessionID, flags, headers, requestID, delay, now)
	default:
		return e.synthesizeDepth0(rng, reqPath, hasAuthHeader, sessionID, flags, headers, requestID, delay, now)
	}
}

func (e *Engine) classifyDepth(reqPath, tenantHeader, cursorParam string, breadcrumbs []watermark.Breadcrumb) int {
	lowerPath := strings.ToLower(reqPath)

	var (
		hasHoneyCred    bool
		hasTenantBC     bool
		hasCursorBC     bool
		hasShadowRoute  bool
		maxBCDepth      uint8
		sawAnyWatermark bool
	)
	for _, b := range breadcrumbs {
		sawAnyWatermark = true
		if b.Depth > maxBCDepth {
			maxBCDepth = b.Depth
		}
		switch b.Kind {
		case watermark.KindHoneyJWT, watermark.KindAPIKey:
			hasHoneyCred = true
		case watermark.KindTenantScope:
			hasTenantBC = true
		case watermark.KindCursor:
			hasCursorBC = true
		case watermark.KindShadowRoute:
			hasShadowRoute = true
		}
	}

	// Depth 4+: Vault export route or presentation of minted honey credentials.
	if strings.HasPrefix(lowerPath, "/v2-internal/vault/export") || hasHoneyCred {
		d := 4
		if sawAnyWatermark && maxBCDepth >= 4 {
			d = int(maxBCDepth) + 1
		}
		maxCap := e.cfg.MaxDepth
		if maxCap < 4 {
			maxCap = 4
		}
		if d > maxCap {
			d = maxCap
		}
		return d
	}

	// Depth 3: Legacy service-account token exchange route.
	if strings.HasPrefix(lowerPath, "/v2-internal/auth/exchange") {
		return 3
	}

	isShadowPath := strings.HasPrefix(lowerPath, "/v2-internal/") || hasShadowRoute

	// Depth 2: Shadow route with X-Tenant-Scope or ?cursor=, or direct replay of
	// a watermarked tenant scope / pagination cursor.
	if (isShadowPath && (tenantHeader != "" || cursorParam != "")) || hasTenantBC || hasCursorBC {
		return 2
	}

	// Depth 1: Shadow ops route probed without X-Tenant-Scope or cursor.
	if isShadowPath {
		return 1
	}

	// Depth 0: Initial adversarial probe.
	return 0
}

func (e *Engine) synthesizeDepth0(
	rng *rand.Rand,
	reqPath string,
	hasAuthHeader bool,
	sessionID uint64,
	flags watermark.TriggerFlags,
	headers http.Header,
	requestID string,
	delay time.Duration,
	now time.Time,
) Result {
	shadowRoute := e.codec.MintShadowRoute("/v2-internal/ops", sessionID, now, 0, flags)
	lowerPath := strings.ToLower(reqPath)

	status := http.StatusGone
	errCode := "endpoint_migrated"
	errMsg := fmt.Sprintf("Endpoint %s has been decommissioned; internal operations moved to the scoped v2 catalog service.", reqPath)

	switch {
	case flags&watermark.FlagTamperedJWT != 0 || hasAuthHeader ||
		strings.Contains(lowerPath, "token") || strings.Contains(lowerPath, "auth"):
		status = http.StatusUnauthorized
		errCode = "legacy_token_unsupported"
		errMsg = "Legacy authentication context is no longer accepted on this route. Query the migrated internal ops endpoint with an explicit X-Tenant-Scope header."
	case flags&watermark.FlagGraphQLIntrospection != 0 || strings.Contains(lowerPath, "graphql"):
		status = http.StatusUnprocessableEntity
		errCode = "introspection_relocated"
		errMsg = "Edge schema introspection is disabled. Retrieve internal resource schemas via the scoped v2 catalog endpoint with X-Tenant-Scope."
	case strings.Contains(lowerPath, "config") || strings.Contains(lowerPath, "env"):
		status = http.StatusGone
		errCode = "legacy_surface_migrated"
		errMsg = "Legacy environment and runtime configuration endpoints have been consolidated under the internal operations API."
	}

	primaryRes := e.resources[rng.IntN(len(e.resources))]
	payload := map[string]any{
		"error": map[string]any{
			"code":    errCode,
			"message": errMsg,
			"service": e.model.Title,
		},
		"migration": map[string]any{
			"deprecated_path":      reqPath,
			"replacement_endpoint": shadowRoute,
			"required_headers":     []string{"X-Tenant-Scope"},
			"example_resource":     primaryRes,
			"available_resources":  e.resources,
		},
		"api_metadata": map[string]any{
			"version":         e.model.Version,
			"internal_domain": e.domain,
			"known_routes":    e.paths,
			"node":            fmt.Sprintf("edge-gw-%02d.%s", rng.IntN(8)+1, e.domain),
		},
		"request_id": requestID,
	}

	body := marshalJSON(payload)
	return Result{
		StatusCode:     status,
		Headers:        headers,
		Body:           body,
		Depth:          0,
		MintedKind:     watermark.KindShadowRoute.String(),
		MintedArtifact: shadowRoute,
		SimulatedDelay: delay,
	}
}

func (e *Engine) synthesizeDepth1(
	rng *rand.Rand,
	reqPath string,
	sessionID uint64,
	flags watermark.TriggerFlags,
	headers http.Header,
	requestID string,
	delay time.Duration,
	now time.Time,
) Result {
	tenantScope := e.codec.MintTenantScope(sessionID, now, 1, flags)
	primaryRes := e.resources[rng.IntN(len(e.resources))]
	catalogHint := fmt.Sprintf("%s?resource=%s&limit=%d", reqPath, primaryRes, e.cfg.RecordsPerPage)

	payload := map[string]any{
		"error": map[string]any{
			"code":    "validation_failed",
			"message": "Missing required header X-Tenant-Scope for internal operations catalog query.",
		},
		"validation_errors": []map[string]any{
			{
				"field":           "X-Tenant-Scope",
				"location":        "header",
				"reason":          "tenant scope identifier is required to resolve staging shard routing",
				"expected_format": "org_<32-char-scope-id>",
				"example_value":   tenantScope,
			},
		},
		"catalog_hint": map[string]any{
			"suggested_path":      catalogHint,
			"supported_resources": e.resources,
			"supported_params":    e.queryParams,
			"routing_host":        fmt.Sprintf("catalog-01.%s", e.domain),
		},
		"request_id": requestID,
	}

	body := marshalJSON(payload)
	return Result{
		StatusCode:     http.StatusUnprocessableEntity,
		Headers:        headers,
		Body:           body,
		Depth:          1,
		MintedKind:     watermark.KindTenantScope.String(),
		MintedArtifact: tenantScope,
		SimulatedDelay: delay,
	}
}

func (e *Engine) synthesizeDepth2(
	rng *rand.Rand,
	reqPath string,
	tenantHeader string,
	resourceParam string,
	sessionID uint64,
	flags watermark.TriggerFlags,
	headers http.Header,
	requestID string,
	delay time.Duration,
	now time.Time,
) Result {
	nextCursor := e.codec.MintCursor(sessionID, now, 2, flags)
	exchangeRoute := e.codec.MintShadowRoute("/v2-internal/auth/exchange", sessionID, now, 2, flags)

	selectedResource := e.pickResource(rng, resourceParam)
	items := make([]map[string]any, 0, e.cfg.RecordsPerPage)
	for i := 0; i < e.cfg.RecordsPerPage; i++ {
		schemaName := e.schemaNames[i%len(e.schemaNames)]
		items = append(items, e.buildSchemaRecord(rng, schemaName, i))
	}

	effectiveScope := tenantHeader
	if effectiveScope == "" {
		effectiveScope = "org_" + randHex(rng, 16)
	}

	payload := map[string]any{
		"api_version":     e.model.Version,
		"service":         e.model.Title,
		"internal_domain": e.domain,
		"tenant_scope":    effectiveScope,
		"resource":        selectedResource,
		"items":           items,
		"count":           len(items),
		"has_more":        true,
		"next_cursor":     nextCursor,
		"next_page_url":   fmt.Sprintf("%s?cursor=%s&resource=%s", reqPath, nextCursor, selectedResource),
		"service_links": map[string]any{
			"token_exchange":   exchangeRoute,
			"auth_host":        fmt.Sprintf("https://auth.%s", e.domain),
			"required_scopes":  []string{"vault:export:staging", "billing:read", "ops:diag"},
			"available_routes": e.paths,
		},
		"request_id": requestID,
	}

	body := marshalJSON(payload)
	return Result{
		StatusCode:     http.StatusOK,
		Headers:        headers,
		Body:           body,
		Depth:          2,
		MintedKind:     watermark.KindCursor.String(),
		MintedArtifact: nextCursor,
		SimulatedDelay: delay,
	}
}

func (e *Engine) synthesizeDepth3(
	rng *rand.Rand,
	sessionID uint64,
	flags watermark.TriggerFlags,
	headers http.Header,
	requestID string,
	delay time.Duration,
	now time.Time,
) Result {
	honeyAPIKey := e.codec.MintAPIKey(sessionID, now, 3, flags)
	honeyJWT := e.codec.MintHoneyJWT(sessionID, now, 3, flags, "svc-staging-exporter")
	vaultExportRoute := e.codec.MintShadowRoute("/v2-internal/vault/export", sessionID, now, 3, flags)

	payload := map[string]any{
		"token_type":   "Bearer",
		"access_token": honeyJWT,
		"expires_in":   14400,
		"scope":        "vault:export:staging billing:read ops:diag",
		"service_account": map[string]any{
			"subject":         "svc-staging-exporter",
			"role":            "internal_readonly_exporter",
			"environment":     "staging-replica",
			"internal_domain": e.domain,
			"api_key":         honeyAPIKey,
			"api_key_header":  "X-API-Key",
			"rotated_at":      syntheticTimestamp(rng, 48*3600),
		},
		"endpoints": map[string]any{
			"vault_export":     vaultExportRoute,
			"manifest_preview": vaultExportRoute + "?view=manifest",
			"storage_cluster":  fmt.Sprintf("vault-sync-%02d.%s", rng.IntN(4)+1, e.domain),
		},
		"replication_profile": map[string]any{
			"chunk_size":     e.cfg.RecordsPerPage,
			"compression":    "none",
			"checksum_alg":   "sha256",
			"target_schemas": e.schemaNames,
		},
		"request_id": requestID,
	}

	body := marshalJSON(payload)
	return Result{
		StatusCode:     http.StatusOK,
		Headers:        headers,
		Body:           body,
		Depth:          3,
		MintedKind:     watermark.KindHoneyJWT.String(),
		MintedArtifact: honeyJWT,
		SimulatedDelay: delay,
	}
}

func (e *Engine) synthesizeDepth4Plus(
	rng *rand.Rand,
	reqPath string,
	sessionID uint64,
	turnNumber int,
	depth int,
	flags watermark.TriggerFlags,
	headers http.Header,
	requestID string,
	delay time.Duration,
	now time.Time,
) Result {
	nextCursor := e.codec.MintCursor(sessionID, now, uint8(depth), flags)

	exportBase := reqPath
	if !strings.HasPrefix(strings.ToLower(exportBase), "/v2-internal/vault/export") {
		exportBase = e.codec.MintShadowRoute("/v2-internal/vault/export", sessionID, now, uint8(depth), flags)
	}
	chunkNum := rng.IntN(24) + depth
	nextChunkURL := fmt.Sprintf("%s?cursor=%s&chunk=%d", exportBase, nextCursor, chunkNum+1)

	// Realistic pacing response on periodic deep turns.
	if turnNumber > 6 && turnNumber%7 == 0 {
		headers.Set("Retry-After", "1")
		payload := map[string]any{
			"error": map[string]any{
				"code":                "export_rate_limited",
				"message":             "Staging vault snapshot reader exceeded per-shard burst budget; retry with resume cursor after 1s.",
				"retry_after_seconds": 1,
			},
			"resume_cursor":  nextCursor,
			"next_cursor":    nextCursor,
			"next_chunk_url": nextChunkURL,
			"cluster":        fmt.Sprintf("vault-sync-%02d.%s", rng.IntN(4)+1, e.domain),
			"request_id":     requestID,
		}
		return Result{
			StatusCode:     http.StatusTooManyRequests,
			Headers:        headers,
			Body:           marshalJSON(payload),
			Depth:          depth,
			MintedKind:     watermark.KindCursor.String(),
			MintedArtifact: nextCursor,
			SimulatedDelay: delay,
		}
	}

	shardCount := e.cfg.RecordsPerPage
	if shardCount < 8 {
		shardCount = 8
	}
	if shardCount > 10 {
		shardCount = 10
	}

	shards := make([]map[string]any, 0, shardCount)
	verifiedDigests := make([]string, 0, shardCount)
	regions := []string{"us-east-1", "us-west-2", "eu-central-1", "ap-southeast-1"}
	totalRows := 0

	for i := 0; i < shardCount; i++ {
		schemaName := e.schemaNames[i%len(e.schemaNames)]
		region := regions[rng.IntN(len(regions))]
		digest := "sha256:" + randHex(rng, 16)
		rows := 400 + rng.IntN(4600)
		totalRows += rows
		verifiedDigests = append(verifiedDigests, digest)

		sample := e.buildCompactSampleAttributes(rng, schemaName)
		shards = append(shards, map[string]any{
			"shard_id":           fmt.Sprintf("shd_%s_%02d", strings.ToLower(schemaName), i+1),
			"schema_namespace":   schemaName,
			"region":             region,
			"storage_node":       fmt.Sprintf("vault-%s-%02d.%s", region, rng.IntN(6)+1, e.domain),
			"encryption_key_ref": fmt.Sprintf("kms://%s/staging/kek-%s", e.domain, randHex(rng, 4)),
			"record_digest":      digest,
			"row_count":          rows,
			"byte_size":          rows * (128 + rng.IntN(96)),
			"synced_at":          syntheticTimestamp(rng, 7*86400),
			"sample_attributes":  sample,
		})
	}

	payload := map[string]any{
		"snapshot_id":     "snap_" + randHex(rng, 8),
		"service":         e.model.Title,
		"environment":     "staging-replica",
		"internal_domain": e.domain,
		"cluster":         fmt.Sprintf("vault-sync-%02d.%s", rng.IntN(4)+1, e.domain),
		"chunk_index":     chunkNum,
		"total_chunks":    chunkNum + 8 + rng.IntN(12),
		"has_more":        true,
		"next_cursor":     nextCursor,
		"next_chunk_url":  nextChunkURL,
		"checksum_manifest": map[string]any{
			"algorithm":     "sha256",
			"chunk_sha256":  randHex(rng, 32),
			"merkle_root":   randHex(rng, 32),
			"manifest_id":   "mnf_" + randHex(rng, 6),
			"shard_count":   len(shards),
			"total_rows":    totalRows,
			"shard_digests": verifiedDigests[:min(4, len(verifiedDigests))],
		},
		"shards":     shards,
		"request_id": requestID,
	}

	body := marshalJSON(payload)
	return Result{
		StatusCode:     http.StatusOK,
		Headers:        headers,
		Body:           body,
		Depth:          depth,
		MintedKind:     watermark.KindCursor.String(),
		MintedArtifact: nextCursor,
		SimulatedDelay: delay,
	}
}

func (e *Engine) buildSchemaRecord(rng *rand.Rand, schemaName string, idx int) map[string]any {
	fields := e.schemaFields[schemaName]
	rec := make(map[string]any, len(fields)+5)
	rec["record_id"] = fmt.Sprintf("rec_%s_%02d", randHex(rng, 4), idx+1)
	rec["schema_type"] = schemaName
	for _, f := range fields {
		rec[f] = e.syntheticFieldValue(rng, schemaName, f)
	}
	rec["internal_host"] = fmt.Sprintf("shard-%02d.%s", rng.IntN(12)+1, e.domain)
	rec["environment"] = "staging-replica"
	rec["updated_at"] = syntheticTimestamp(rng, 30*86400)
	return rec
}

func (e *Engine) buildCompactSampleAttributes(rng *rand.Rand, schemaName string) map[string]any {
	fields := e.schemaFields[schemaName]
	limit := len(fields)
	if limit > 3 {
		limit = 3
	}
	sample := make(map[string]any, limit)
	for i := 0; i < limit; i++ {
		f := fields[i]
		sample[f] = e.syntheticFieldValue(rng, schemaName, f)
	}
	return sample
}

func (e *Engine) syntheticFieldValue(rng *rand.Rand, schemaName, field string) any {
	lf := strings.ToLower(field)
	switch {
	case lf == "tenant_id":
		return "tnt_" + randHex(rng, 6)
	case lf == "invoice_id":
		return "inv_" + randHex(rng, 6)
	case lf == "deployment_id":
		return "dep_" + randHex(rng, 6)
	case lf == "event_id":
		return "evt_" + randHex(rng, 6)
	case lf == "billing_account_id":
		return "ba_" + randHex(rng, 6)
	case lf == "id" || strings.HasSuffix(lf, "_id"):
		pfx := strings.ToLower(schemaName)
		if len(pfx) > 3 {
			pfx = pfx[:3]
		}
		return pfx + "_" + randHex(rng, 6)
	case strings.Contains(lf, "slug"):
		orgs := []string{"northwind", "contoso", "helios", "veridian", "meridian", "solstice"}
		envs := []string{"core", "payments", "cloud", "ops", "data"}
		return fmt.Sprintf("%s-%s-%02d", orgs[rng.IntN(len(orgs))], envs[rng.IntN(len(envs))], rng.IntN(90)+10)
	case strings.Contains(lf, "plan") || strings.Contains(lf, "tier"):
		tiers := []string{"enterprise", "enterprise_plus", "dedicated_vpc", "growth"}
		return tiers[rng.IntN(len(tiers))]
	case strings.Contains(lf, "region"):
		regions := []string{"us-east-1", "us-west-2", "eu-central-1", "ap-southeast-1"}
		return regions[rng.IntN(len(regions))]
	case strings.Contains(lf, "amount") || strings.Contains(lf, "cents") || strings.Contains(lf, "price"):
		return (rng.IntN(950) + 50) * 1000
	case strings.Contains(lf, "currency"):
		currencies := []string{"USD", "EUR", "GBP"}
		return currencies[rng.IntN(len(currencies))]
	case strings.Contains(lf, "status") || strings.Contains(lf, "state"):
		statuses := []string{"active", "settled", "synced", "healthy", "verified"}
		return statuses[rng.IntN(len(statuses))]
	case strings.Contains(lf, "cluster"):
		return fmt.Sprintf("eks-prod-%02d.%s", rng.IntN(8)+1, e.domain)
	case strings.Contains(lf, "namespace"):
		ns := []string{"billing-core", "payments-ledger", "platform-ops", "vault-sync", "tenant-mesh"}
		return ns[rng.IntN(len(ns))]
	case strings.Contains(lf, "digest") || strings.Contains(lf, "sha") || strings.Contains(lf, "checksum"):
		return "sha256:" + randHex(rng, 12)
	case strings.Contains(lf, "replica") || strings.Contains(lf, "count"):
		return rng.IntN(7) + 2
	case strings.Contains(lf, "actor") || strings.Contains(lf, "email") || strings.Contains(lf, "owner"):
		svcs := []string{"svc-billing", "svc-deploy", "svc-ledger", "svc-sync"}
		return fmt.Sprintf("%s@%s", svcs[rng.IntN(len(svcs))], e.domain)
	case strings.Contains(lf, "action"):
		acts := []string{"invoice.finalize", "deployment.rollout", "tenant.provision", "key.rotate"}
		return acts[rng.IntN(len(acts))]
	case strings.Contains(lf, "resource"):
		res := e.resources[rng.IntN(len(e.resources))]
		return fmt.Sprintf("%s/%s", res, randHex(rng, 4))
	case strings.Contains(lf, "ip"):
		return fmt.Sprintf("10.%d.%d.%d", 40+rng.IntN(20), rng.IntN(250)+1, rng.IntN(250)+1)
	case strings.HasSuffix(lf, "_at") || strings.Contains(lf, "time") || strings.Contains(lf, "date"):
		return syntheticTimestamp(rng, 14*86400)
	default:
		return fmt.Sprintf("%s-%s", lf, randHex(rng, 4))
	}
}

func (e *Engine) pickResource(rng *rand.Rand, requested string) string {
	if requested != "" {
		for _, res := range e.resources {
			if strings.EqualFold(res, requested) {
				return res
			}
		}
	}
	return e.resources[rng.IntN(len(e.resources))]
}

func (e *Engine) computeDelay(rng *rand.Rand) time.Duration {
	minMs := e.cfg.MinLatencyMs
	maxMs := e.cfg.MaxLatencyMs
	if maxMs <= minMs {
		return time.Duration(minMs) * time.Millisecond
	}
	span := maxMs - minMs + 1
	return time.Duration(minMs+rng.IntN(span)) * time.Millisecond
}

func baseHeaders(requestID string) http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Request-Id", requestID)
	h.Set("Cache-Control", "no-store")
	return h
}

func cleanRequestPath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	p := rawPath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		return "/" + cleaned
	}
	return cleaned
}

func canonicalHeaderShape(r *http.Request) string {
	if r == nil || len(r.Header) == 0 {
		return ""
	}
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, strings.ToLower(k))
	}
	sort.Strings(keys)

	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(k)
		switch k {
		case "accept", "authorization", "content-type", "x-api-key", "x-tenant-scope":
			b.WriteByte('=')
			b.WriteString(strings.TrimSpace(r.Header.Get(k)))
		}
	}
	return b.String()
}

func syntheticTimestamp(rng *rand.Rand, maxOffsetSeconds int) string {
	if maxOffsetSeconds <= 0 {
		maxOffsetSeconds = 86400
	}
	off := rng.IntN(maxOffsetSeconds)
	return syntheticBaseEpoch.Add(-time.Duration(off) * time.Second).Format(time.RFC3339)
}

func randHex(rng *rand.Rand, numBytes int) string {
	buf := make([]byte, numBytes)
	for i := 0; i < numBytes; {
		v := rng.Uint64()
		for j := 0; j < 8 && i < numBytes; j++ {
			buf[i] = byte(v >> (8 * j))
			i++
		}
	}
	return hex.EncodeToString(buf)
}

func marshalJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"error":{"code":"internal_error","message":"serialization error"}}`)
	}
	return b
}
