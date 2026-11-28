package schema

import (
	"path/filepath"
	"testing"
)

func TestLoadExampleOpenAPI(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "openapi_saas.yaml")
	model, err := LoadOpenAPI(path, "internal.acme-cloud.local")
	if err != nil {
		t.Fatalf("LoadOpenAPI failed: %v", err)
	}
	if model.Title != "Acme Cloud Billing & Platform API" {
		t.Fatalf("unexpected title: %q", model.Title)
	}
	if len(model.Paths) != 6 {
		t.Fatalf("expected 6 paths, got %d (%v)", len(model.Paths), model.Paths)
	}
	if len(model.Resources) < 5 {
		t.Fatalf("expected >=5 resources, got %v", model.Resources)
	}
	if len(model.SchemaFields["Tenant"]) < 4 {
		t.Fatalf("expected Tenant schema fields, got %v", model.SchemaFields["Tenant"])
	}
}
