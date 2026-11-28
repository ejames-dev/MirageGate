package yamlmini

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseYAMLAndJSON(t *testing.T) {
	yamlInput := `
# Comment header
server:
  proxy_listen: ":8080"
  read_timeout_ms: 5000
  enabled: true
  empty_list: []
  inline_list: ["a", "b", "c"]
gate:
  canary_routes:
    - "/.env"
    - "/admin/debug"
  items:
    - name: "region"
      in: "query"
    - name: "cursor"
      in: "query"
`
	var dst struct {
		Server struct {
			ProxyListen   string   `json:"proxy_listen"`
			ReadTimeoutMs int      `json:"read_timeout_ms"`
			Enabled       bool     `json:"enabled"`
			EmptyList     []string `json:"empty_list"`
			InlineList    []string `json:"inline_list"`
		} `json:"server"`
		Gate struct {
			CanaryRoutes []string `json:"canary_routes"`
			Items        []struct {
				Name string `json:"name"`
				In   string `json:"in"`
			} `json:"items"`
		} `json:"gate"`
	}

	if err := Unmarshal([]byte(yamlInput), &dst); err != nil {
		t.Fatalf("Unmarshal YAML failed: %v", err)
	}
	if dst.Server.ProxyListen != ":8080" || dst.Server.ReadTimeoutMs != 5000 || !dst.Server.Enabled {
		t.Fatalf("unexpected server struct: %+v", dst.Server)
	}
	if len(dst.Server.EmptyList) != 0 || len(dst.Server.InlineList) != 3 {
		t.Fatalf("unexpected inline lists: %+v", dst.Server)
	}
	if len(dst.Gate.CanaryRoutes) != 2 || dst.Gate.CanaryRoutes[0] != "/.env" {
		t.Fatalf("unexpected canary routes: %+v", dst.Gate.CanaryRoutes)
	}
	if len(dst.Gate.Items) != 2 || dst.Gate.Items[1].Name != "cursor" || dst.Gate.Items[1].In != "query" {
		t.Fatalf("unexpected sequence of maps: %+v", dst.Gate.Items)
	}

	// JSON compatibility check
	jsonInput := `{"server":{"proxy_listen":":9090","read_timeout_ms":1234}}`
	var dst2 struct {
		Server struct {
			ProxyListen   string `json:"proxy_listen"`
			ReadTimeoutMs int    `json:"read_timeout_ms"`
		} `json:"server"`
	}
	if err := Unmarshal([]byte(jsonInput), &dst2); err != nil {
		t.Fatalf("Unmarshal JSON failed: %v", err)
	}
	if dst2.Server.ProxyListen != ":9090" || dst2.Server.ReadTimeoutMs != 1234 {
		t.Fatalf("unexpected JSON decode: %+v", dst2)
	}
}

func TestParseExampleOpenAPIFile(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "openapi_saas.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read example openapi: %v", err)
	}
	val, err := Parse(data)
	if err != nil {
		t.Fatalf("parse example openapi failed: %v", err)
	}
	m, ok := val.(map[string]any)
	if !ok {
		t.Fatalf("expected map root, got %T", val)
	}
	if m["openapi"] != "3.0.3" {
		t.Fatalf("expected openapi 3.0.3, got %v", m["openapi"])
	}
	paths, ok := m["paths"].(map[string]any)
	if !ok || len(paths) < 5 {
		t.Fatalf("expected >=5 paths, got %v", m["paths"])
	}
}
