package systemdns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func darwinProfileIdentifier(profileID string) string {
	return "com.cooldns.profile." + strings.ToLower(strings.TrimSpace(profileID))
}

func (m *Manager) darwinPollInterval() time.Duration {
	if m.DarwinPollInterval > 0 {
		return m.DarwinPollInterval
	}

	return 2 * time.Second
}

func (m *Manager) darwinPollTimeout() time.Duration {
	if m.DarwinPollTimeout > 0 {
		return m.DarwinPollTimeout
	}

	return 2 * time.Minute
}

func (m *Manager) downloadMobileConfig(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/x-apple-aspen-config, application/xml, */*")

	resp, err := m.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not download the profile: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("profile download failed with status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	if len(data) == 0 || !bytes.Contains(data, []byte("<plist")) {
		return nil, errors.New("the server did not return an Apple configuration profile")
	}

	return data, nil
}

func (m *Manager) darwinInstalledProfiles(ctx context.Context) ([]string, error) {
	out, err := m.runner().Run(ctx, "profiles", "list", "-type", "configuration")
	if err != nil {
		return nil, err
	}

	return parseInstalledProfiles(out), nil
}

func (m *Manager) connectDarwin(ctx context.Context, target Target) (*State, error) {
	identifier := darwinProfileIdentifier(target.ProfileID)

	if installed, err := m.darwinInstalledProfiles(ctx); err == nil && containsString(installed, identifier) {
		return &State{}, nil
	}

	data, err := m.downloadMobileConfig(ctx, target.MobileConfigURL)
	if err != nil {
		return nil, err
	}

	file, err := os.CreateTemp("", "cooldns-*.mobileconfig")
	if err != nil {
		return nil, err
	}

	path := file.Name()
	defer os.Remove(path)

	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, err
	}

	if _, err := file.Write(data); err != nil {
		file.Close()
		return nil, err
	}

	if err := file.Close(); err != nil {
		return nil, err
	}

	m.progressf("macOS does not allow the CLI to install a profile directly.\n")
	m.progressf("Opening System Settings with the downloaded CoolDNS profile. Click Install to continue.\n")

	if _, err := m.runner().Run(ctx, "open", path); err != nil {
		return nil, fmt.Errorf("opening the macOS profile failed: %w", err)
	}

	m.progressf("Waiting for the profile to be installed...\n")

	if err := m.waitForDarwinProfile(ctx, identifier); err != nil {
		return nil, err
	}

	return &State{}, nil
}

func (m *Manager) waitForDarwinProfile(ctx context.Context, identifier string) error {
	deadline := time.NewTimer(m.darwinPollTimeout())
	defer deadline.Stop()

	ticker := time.NewTicker(m.darwinPollInterval())
	defer ticker.Stop()

	for {
		if installed, err := m.darwinInstalledProfiles(ctx); err == nil && containsString(installed, identifier) {
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("the macOS profile was not installed. Open System Settings, Privacy and Security, Profiles, click Install, then run cooldns connect again")
		case <-ticker.C:
		}
	}
}

func (m *Manager) disconnectDarwin(ctx context.Context, state *State) error {
	identifier := darwinProfileIdentifier(state.ProfileID)

	if err := m.runner().RunInteractive(ctx, "sudo", "profiles", "remove", "-identifier", identifier); err != nil {
		installed, listErr := m.darwinInstalledProfiles(ctx)
		if listErr == nil && !containsString(installed, identifier) {
			return nil
		}

		return fmt.Errorf("removing the macOS DNS profile failed: %w", err)
	}

	return nil
}

func (m *Manager) statusDarwin(ctx context.Context, state *State) *Status {
	status := baseStatus("darwin", state)

	if installed, err := m.darwinInstalledProfiles(ctx); err == nil {
		status.InstalledProfiles = installed

		if state != nil {
			status.Connected = containsString(installed, darwinProfileIdentifier(state.ProfileID))
		}
	}

	if out, err := m.runner().Run(ctx, "scutil", "--dns"); err == nil {
		status.CurrentDNS = parseNameservers(out)
	}

	return status
}

func parseInstalledProfiles(output string) []string {
	identifiers := []string{}

	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, "profileIdentifier:")
		if idx < 0 {
			continue
		}

		value := strings.TrimSpace(line[idx+len("profileIdentifier:"):])
		if strings.HasPrefix(value, "com.cooldns.profile.") {
			identifiers = append(identifiers, value)
		}
	}

	return uniqueStrings(identifiers)
}

func parseNameservers(output string) []string {
	servers := []string{}

	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "nameserver[") {
			continue
		}

		idx := strings.Index(trimmed, " : ")
		if idx < 0 {
			continue
		}

		servers = append(servers, strings.TrimSpace(trimmed[idx+3:]))
	}

	return uniqueStrings(servers)
}
