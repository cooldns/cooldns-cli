package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("COOLDNS_CONFIG_DIR", dir)
	t.Setenv("COOLDNS_TOKEN", "")
	t.Setenv("COOLDNS_API_URL", "")
	t.Setenv("COOLDNS_PROFILE", "")

	cfg := Config{Token: "stored-token", APIURL: "http://localhost:8010/api/v1", DefaultProfile: "Home"}

	if err := Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("expected mode 0600, got %o", mode)
	}

	loaded, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if loaded.Token != "stored-token" || loaded.APIURL != cfg.APIURL || loaded.DefaultProfile != "Home" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	t.Setenv("COOLDNS_TOKEN", "env-token")
	t.Setenv("COOLDNS_PROFILE", "Kids")

	overridden, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if overridden.Token != "env-token" || overridden.DefaultProfile != "Kids" {
		t.Fatalf("environment did not override: %+v", overridden)
	}
}
