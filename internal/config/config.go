package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const DefaultAPIURL = "https://api.cooldns.one/api/v1"

type Config struct {
	Token          string `json:"token,omitempty"`
	APIURL         string `json:"api_url,omitempty"`
	DefaultProfile string `json:"default_profile,omitempty"`
}

func Dir() (string, error) {
	if override := os.Getenv("COOLDNS_CONFIG_DIR"); override != "" {
		return override, nil
	}

	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(base, "cooldns"), nil
}

func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, "config.json"), nil
}

// Load reads the stored configuration and applies environment overrides.
func Load() (Config, error) {
	cfg := Config{APIURL: DefaultAPIURL}

	path, err := Path()
	if err != nil {
		return cfg, err
	}

	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return cfg, err
	}

	if err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, err
		}
	}

	if cfg.APIURL == "" {
		cfg.APIURL = DefaultAPIURL
	}

	if value := os.Getenv("COOLDNS_TOKEN"); value != "" {
		cfg.Token = value
	}

	if value := os.Getenv("COOLDNS_API_URL"); value != "" {
		cfg.APIURL = value
	}

	if value := os.Getenv("COOLDNS_PROFILE"); value != "" {
		cfg.DefaultProfile = value
	}

	return cfg, nil
}

// Save writes the config file with 0600 permissions inside a 0700 directory.
func Save(cfg Config) error {
	dir, err := Dir()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}

	path := filepath.Join(dir, "config.json")
	tmp, err := os.CreateTemp(dir, "config-*.json")
	if err != nil {
		return err
	}

	tmpPath := tmp.Name()

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}

	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}

	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}

	return os.Rename(tmpPath, path)
}
