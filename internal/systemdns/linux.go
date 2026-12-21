package systemdns

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const defaultLinuxDropInPath = "/etc/systemd/resolved.conf.d/cooldns.conf"

func (m *Manager) linuxDropIn() string {
	if strings.TrimSpace(m.LinuxDropInPath) != "" {
		return m.LinuxDropInPath
	}

	return defaultLinuxDropInPath
}

func linuxResolvedContent(target Target) string {
	return fmt.Sprintf("[Resolve]\nDNS=%s#%s\nDNSOverTLS=yes\nDomains=~.\n", target.ResolverIP, target.DoTHostname)
}

func (m *Manager) writeTempConf(content string) (string, error) {
	file, err := os.CreateTemp("", "cooldns-resolved-*.conf")
	if err != nil {
		return "", err
	}

	path := file.Name()

	if err := file.Chmod(0o644); err != nil {
		file.Close()
		os.Remove(path)
		return "", err
	}

	if _, err := file.WriteString(content); err != nil {
		file.Close()
		os.Remove(path)
		return "", err
	}

	if err := file.Close(); err != nil {
		os.Remove(path)
		return "", err
	}

	return path, nil
}

func (m *Manager) installLinuxDropIn(ctx context.Context, sourcePath string) error {
	dropIn := m.linuxDropIn()
	dir := filepath.Dir(dropIn)

	if err := m.runner().RunInteractive(ctx, "sudo", "mkdir", "-p", dir); err != nil {
		return fmt.Errorf("creating %s failed: %w", dir, err)
	}

	if err := m.runner().RunInteractive(ctx, "sudo", "install", "-m", "0644", sourcePath, dropIn); err != nil {
		return fmt.Errorf("writing %s failed: %w", dropIn, err)
	}

	return nil
}

func (m *Manager) restartLinuxResolved(ctx context.Context) error {
	if err := m.runner().RunInteractive(ctx, "sudo", "systemctl", "restart", "systemd-resolved"); err != nil {
		return fmt.Errorf("restarting systemd-resolved failed: %w", err)
	}

	return nil
}

func (m *Manager) restoreLinuxAfterFailure(ctx context.Context, hadFile bool, previous string) {
	if hadFile {
		if path, err := m.writeTempConf(previous); err == nil {
			_ = m.installLinuxDropIn(ctx, path)
			_ = os.Remove(path)
		}
	} else {
		_ = m.runner().RunInteractive(ctx, "sudo", "rm", "-f", m.linuxDropIn())
	}

	_ = m.restartLinuxResolved(ctx)
}

func (m *Manager) connectLinux(ctx context.Context, target Target) (*State, error) {
	out, err := m.runner().Run(ctx, "systemctl", "is-active", "systemd-resolved")
	if err != nil || strings.TrimSpace(out) != "active" {
		return nil, errors.New("systemd-resolved is not active. cooldns connect on Linux supports systemd-resolved only")
	}

	previous, readErr := os.ReadFile(m.linuxDropIn())
	hadFile := readErr == nil

	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, fmt.Errorf("could not read %s: %w", m.linuxDropIn(), readErr)
	}

	tempPath, err := m.writeTempConf(linuxResolvedContent(target))
	if err != nil {
		return nil, err
	}
	defer os.Remove(tempPath)

	if err := m.installLinuxDropIn(ctx, tempPath); err != nil {
		return nil, err
	}

	if err := m.restartLinuxResolved(ctx); err != nil {
		m.restoreLinuxAfterFailure(ctx, hadFile, string(previous))
		return nil, err
	}

	return &State{
		LinuxHadFile:      hadFile,
		LinuxPreviousFile: string(previous),
	}, nil
}

func (m *Manager) disconnectLinux(ctx context.Context, state *State) error {
	if state.LinuxHadFile {
		tempPath, err := m.writeTempConf(state.LinuxPreviousFile)
		if err != nil {
			return err
		}

		defer os.Remove(tempPath)

		if err := m.installLinuxDropIn(ctx, tempPath); err != nil {
			return err
		}
	} else {
		if err := m.runner().RunInteractive(ctx, "sudo", "rm", "-f", m.linuxDropIn()); err != nil {
			return fmt.Errorf("removing %s failed: %w", m.linuxDropIn(), err)
		}
	}

	return m.restartLinuxResolved(ctx)
}

func (m *Manager) statusLinux(ctx context.Context, state *State) *Status {
	status := baseStatus("linux", state)

	out, err := m.runner().Run(ctx, "resolvectl", "status")
	if err != nil {
		return status
	}

	status.CurrentDNS = parseLinuxDNSServers(out)

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)

		if strings.Contains(trimmed, "+DNSOverTLS") {
			status.DNSOverTLS = "yes"
		} else if strings.Contains(trimmed, "-DNSOverTLS") {
			status.DNSOverTLS = "no"
		}

		if strings.HasPrefix(trimmed, "DNSOverTLS setting:") {
			status.DNSOverTLS = strings.TrimSpace(strings.TrimPrefix(trimmed, "DNSOverTLS setting:"))
		}
	}

	if state != nil && len(status.CurrentDNS) > 0 {
		status.Connected = containsString(status.CurrentDNS, state.ResolverIP)
	}

	return status
}

func parseLinuxDNSServers(output string) []string {
	servers := []string{}

	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)

		switch {
		case strings.HasPrefix(trimmed, "DNS Servers:"):
			servers = append(servers, strings.Fields(strings.TrimPrefix(trimmed, "DNS Servers:"))...)
		case strings.HasPrefix(trimmed, "Current DNS Server:"):
			servers = append(servers, strings.Fields(strings.TrimPrefix(trimmed, "Current DNS Server:"))...)
		}
	}

	return uniqueStrings(servers)
}
