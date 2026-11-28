// Package schema ingests OpenAPI 3.x YAML/JSON specifications to extract real
// API domain nouns, paths, query parameters, and property names for procedural
// labyrinth generation.
package schema

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/ejames-dev/MirageGate/internal/yamlmini"
)

// APIModel summarizes the production API surface learned from an OpenAPI spec.
type APIModel struct {
	Title          string              `json:"title"`
	Version        string              `json:"version"`
	InternalDomain string              `json:"internal_domain"`
	Paths          []string            `json:"paths"`
	Resources      []string            `json:"resources"`
	QueryParams    []string            `json:"query_params"`
	SchemaFields   map[string][]string `json:"schema_fields"`
}

// DefaultModel returns a realistic SaaS platform model when no OpenAPI spec is loaded.
func DefaultModel(internalDomain string) *APIModel {
	if internalDomain == "" {
		internalDomain = "internal.acme-cloud.local"
	}
	return &APIModel{
		Title:          "Platform Internal API",
		Version:        "2.0.0",
		InternalDomain: internalDomain,
		Paths: []string{
			"/api/v1/tenants",
			"/api/v1/invoices",
			"/api/v1/deployments",
			"/api/v1/webhooks",
			"/api/v1/audit-logs",
			"/api/v1/api-keys",
		},
		Resources:   []string{"tenants", "invoices", "deployments", "webhooks", "audit-logs", "api-keys"},
		QueryParams: []string{"tenant_id", "region", "cursor", "status", "cluster", "namespace", "since"},
		SchemaFields: map[string][]string{
			"Tenant":     {"tenant_id", "slug", "plan_tier", "region", "billing_account_id"},
			"Invoice":    {"invoice_id", "tenant_id", "amount_cents", "currency", "status"},
			"Deployment": {"deployment_id", "cluster", "namespace", "image_digest", "replicas"},
			"AuditLog":   {"event_id", "actor", "action", "resource", "ip_address"},
		},
	}
}

const maxOpenAPIBytes = 10 << 20 // 10 MiB

// LoadOpenAPI parses an OpenAPI 3.x YAML or JSON file into an APIModel.
func LoadOpenAPI(path string, internalDomain string) (*APIModel, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat openapi spec %q: %w", path, err)
	}
	if info.Size() > maxOpenAPIBytes {
		return nil, fmt.Errorf("openapi spec %q exceeds maximum size of %d bytes", path, maxOpenAPIBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read openapi spec %q: %w", path, err)
	}
	return ParseOpenAPI(data, internalDomain)
}

// ParseOpenAPI parses OpenAPI 3.x YAML or JSON bytes into an APIModel.
func ParseOpenAPI(data []byte, internalDomain string) (*APIModel, error) {
	raw, err := yamlmini.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse openapi spec: %w", err)
	}
	doc, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("openapi spec root must be an object")
	}

	model := DefaultModel(internalDomain)
	if info, ok := doc["info"].(map[string]any); ok {
		if t, ok := info["title"].(string); ok && t != "" {
			model.Title = t
		}
		if v, ok := info["version"].(string); ok && v != "" {
			model.Version = v
		}
	}

	resourceSet := make(map[string]struct{})
	paramSet := make(map[string]struct{})
	var paths []string

	if rawPaths, ok := doc["paths"].(map[string]any); ok && len(rawPaths) > 0 {
		for p, opsRaw := range rawPaths {
			paths = append(paths, p)
			for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
				if seg == "" || strings.HasPrefix(seg, "{") || seg == "api" || (len(seg) == 2 && seg[0] == 'v') {
					continue
				}
				resourceSet[seg] = struct{}{}
			}
			if ops, ok := opsRaw.(map[string]any); ok {
				for _, opRaw := range ops {
					op, ok := opRaw.(map[string]any)
					if !ok {
						continue
					}
					if params, ok := op["parameters"].([]any); ok {
						for _, pRaw := range params {
							if pm, ok := pRaw.(map[string]any); ok {
								if name, ok := pm["name"].(string); ok && name != "" {
									paramSet[name] = struct{}{}
								}
							}
						}
					}
				}
			}
		}
		sort.Strings(paths)
		model.Paths = paths
	}

	if len(resourceSet) > 0 {
		model.Resources = sortedKeys(resourceSet)
	}
	if len(paramSet) > 0 {
		model.QueryParams = sortedKeys(paramSet)
	}

	if comps, ok := doc["components"].(map[string]any); ok {
		if schemas, ok := comps["schemas"].(map[string]any); ok && len(schemas) > 0 {
			fields := make(map[string][]string)
			for name, sRaw := range schemas {
				sMap, ok := sRaw.(map[string]any)
				if !ok {
					continue
				}
				if props, ok := sMap["properties"].(map[string]any); ok {
					var propNames []string
					for propName := range props {
						propNames = append(propNames, propName)
					}
					sort.Strings(propNames)
					if len(propNames) > 0 {
						fields[name] = propNames
					}
				}
			}
			if len(fields) > 0 {
				model.SchemaFields = fields
			}
		}
	}

	return model, nil
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
