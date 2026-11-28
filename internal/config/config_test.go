package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTestFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

func TestLoadExampleConfig(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "miragegate.yaml")
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile example config failed: %v", err)
	}
	if cfg.Server.ProxyListen != ":8080" {
		t.Fatalf("expected :8080, got %q", cfg.Server.ProxyListen)
	}
	if cfg.Crypto.APIKeyPrefix != "mg_live_" {
		t.Fatalf("expected mg_live_, got %q", cfg.Crypto.APIKeyPrefix)
	}
	if len(cfg.Gate.CanaryRoutes) < 5 {
		t.Fatalf("expected canary routes, got %v", cfg.Gate.CanaryRoutes)
	}
	if cfg.Labyrinth.MaxDepth != 6 || cfg.Labyrinth.RecordsPerPage != 12 {
		t.Fatalf("unexpected labyrinth config: %+v", cfg.Labyrinth)
	}
}

func TestResolveSecret(t *testing.T) {
	cfg := Default()
	t.Setenv("MIRAGEGATE_TEST_SECRET", "super-secret-key-for-test")
	cfg.Crypto.SecretEnv = "MIRAGEGATE_TEST_SECRET"

	sec, ephemeral, err := cfg.ResolveSecret()
	if err != nil {
		t.Fatalf("ResolveSecret failed: %v", err)
	}
	if ephemeral {
		t.Fatalf("expected non-ephemeral secret from env")
	}
	if string(sec) != "super-secret-key-for-test" {
		t.Fatalf("unexpected secret %q", string(sec))
	}

	cfg.Crypto.SecretEnv = "MIRAGEGATE_UNSET_VAR_XYZ"
	cfg.Crypto.Secret = ""
	sec2, ephemeral2, err := cfg.ResolveSecret()
	if err != nil {
		t.Fatalf("ResolveSecret ephemeral failed: %v", err)
	}
	if !ephemeral2 || len(sec2) < 32 {
		t.Fatalf("expected generated ephemeral secret, got ephemeral=%v len=%d", ephemeral2, len(sec2))
	}
}

func TestValidateRejectsBadCIDR(t *testing.T) {
	cfg := Default()
	cfg.Gate.BypassCIDRs = []string{"not-a-cidr"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestLoadFileRejectsUnknownKey(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "typo.yaml")
	data := []byte("gate:\n  bypass_cidr:\n    - \"10.0.0.0/8\"\n")
	if err := writeTestFile(tmp, data); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	if _, err := LoadFile(tmp); err == nil {
		t.Fatal("expected LoadFile to fail on unknown typo field bypass_cidr")
	}
}
