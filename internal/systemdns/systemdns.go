package systemdns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/cooldns/cooldns-cli/internal/config"
	"github.com/cooldns/cooldns-cli/internal/localproxy"
)

var (
	ErrNotConnected  = errors.New("no CoolDNS connection is managed by this CLI")
	ErrAdminRequired = errors.New("administrator privileges are required. Open Command Prompt or PowerShell as Administrator and run the command again")
)

type Target struct {
	ProfileID       string
	DNSID           string
	Name            string
	DoHURL          string
	DoTHostname     string
	ResolverIP      string
	MobileConfigURL string
}

type WindowsInterface struct {
	Alias          string   `json:"alias"`
	Index          int      `json:"index"`
	GUID           string   `json:"guid"`
	DHCP           bool     `json:"dhcp"`
	DNSServers     []string `json:"dns_servers,omitempty"`
	IPv6DHCP       bool     `json:"ipv6_dhcp,omitempty"`
	IPv6DNSServers []string `json:"ipv6_dns_servers,omitempty"`
	IPv6NetDHCP    string   `json:"ipv6_net_dhcp,omitempty"`
	IPv6RADNS      string   `json:"ipv6_ra_dns,omitempty"`
}

type State struct {
	Platform          string             `json:"platform"`
	Method            string             `json:"method,omitempty"`
	ProfileID         string             `json:"profile_id"`
	DNSID             string             `json:"dns_id"`
	Name              string             `json:"name"`
	ResolverIP        string             `json:"resolver_ip,omitempty"`
	DoHURL            string             `json:"doh_url,omitempty"`
	DoTHostname       string             `json:"dot_hostname,omitempty"`
	ListenAddr        string             `json:"listen_addr,omitempty"`
	AppliedAt         string             `json:"applied_at"`
	WindowsInterfaces []WindowsInterface `json:"windows_interfaces,omitempty"`
	LinuxHadFile      bool               `json:"linux_had_file,omitempty"`
	LinuxPreviousFile string             `json:"linux_previous_file,omitempty"`
}

type InterfaceStatus struct {
	Alias       string   `json:"alias"`
	Index       int      `json:"index,omitempty"`
	Servers     []string `json:"servers"`
	IPv6Servers []string `json:"ipv6_servers,omitempty"`
}

type Status struct {
	Platform          string            `json:"platform"`
	Connected         bool              `json:"connected"`
	Method            string            `json:"method,omitempty"`
	ProfileID         string            `json:"profile_id,omitempty"`
	DNSID             string            `json:"dns_id,omitempty"`
	Name              string            `json:"name,omitempty"`
	ResolverIP        string            `json:"resolver_ip,omitempty"`
	DoHURL            string            `json:"doh_url,omitempty"`
	DoTHostname       string            `json:"dot_hostname,omitempty"`
	ProxyAddr         string            `json:"proxy_addr,omitempty"`
	ProxyRunning      bool              `json:"proxy_running,omitempty"`
	AppliedAt         string            `json:"applied_at,omitempty"`
	CurrentDNS        []string          `json:"current_dns,omitempty"`
	IPv6DNS           []string          `json:"ipv6_dns,omitempty"`
	Interfaces        []InterfaceStatus `json:"interfaces,omitempty"`
	InstalledProfiles []string          `json:"installed_profiles,omitempty"`
	DNSOverTLS        string            `json:"dns_over_tls,omitempty"`
}

type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	RunInteractive(ctx context.Context, name string, args ...string) error
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (ExecRunner) RunInteractive(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

type Manager struct {
	Runner             Runner
	GOOS               string
	Method             string
	StatePath          string
	ProxyConfigPath    string
	ProxyListenAddr    string
	LinuxDropInPath    string
	HTTP               *http.Client
	Progress           io.Writer
	Executable         func() (string, error)
	CheckProxyPort     func(addr string) error
	ProbeProxy         func(ctx context.Context, addr string) error
	DarwinPollInterval time.Duration
	DarwinPollTimeout  time.Duration
}

func New() *Manager {
	return &Manager{
		Runner: ExecRunner{},
		GOOS:   runtime.GOOS,
		HTTP:   &http.Client{Timeout: 30 * time.Second},
	}
}

func (m *Manager) platform() string {
	if strings.TrimSpace(m.GOOS) != "" {
		return m.GOOS
	}

	return runtime.GOOS
}

func (m *Manager) runner() Runner {
	if m.Runner != nil {
		return m.Runner
	}

	return ExecRunner{}
}

func (m *Manager) httpClient() *http.Client {
	if m.HTTP != nil {
		return m.HTTP
	}

	return &http.Client{Timeout: 30 * time.Second}
}

func unsupportedPlatform(platform string) error {
	return fmt.Errorf("cooldns connect supports Windows, macOS and Linux only (this system is %s)", platform)
}

func (m *Manager) Connect(ctx context.Context, target Target) (*State, error) {
	platform := m.platform()
	if err := validateTarget(platform, target); err != nil {
		return nil, err
	}

	method, err := m.resolveMethod(ctx, platform)
	if err != nil {
		return nil, err
	}

	existing, err := m.loadState()
	if err != nil {
		return nil, err
	}

	if existing != nil {
		if err := m.disconnect(ctx, existing); err != nil {
			return nil, fmt.Errorf("could not replace the existing connection: %w", err)
		}

		if err := m.clearState(); err != nil {
			return nil, err
		}
	}

	var state *State

	switch platform {
	case "windows":
		if method == "proxy" {
			state, err = m.connectWindowsProxy(ctx, target)
		} else {
			state, err = m.connectWindows(ctx, target)
		}
	case "darwin":
		state, err = m.connectDarwin(ctx, target)
	case "linux":
		state, err = m.connectLinux(ctx, target)
	default:
		err = unsupportedPlatform(platform)
	}

	if err != nil {
		return nil, err
	}

	state.Platform = platform
	state.Method = method
	state.ProfileID = target.ProfileID
	state.DNSID = target.DNSID
	state.Name = target.Name
	state.ResolverIP = target.ResolverIP
	state.DoHURL = target.DoHURL
	state.DoTHostname = target.DoTHostname
	state.AppliedAt = time.Now().UTC().Format(time.RFC3339)

	if err := m.saveState(*state); err != nil {
		if rollbackErr := m.disconnect(ctx, state); rollbackErr != nil {
			return nil, fmt.Errorf("could not save the connection state (%v), and restoring DNS failed: %w", err, rollbackErr)
		}

		return nil, fmt.Errorf("could not save the connection state, DNS changes were restored: %w", err)
	}

	return state, nil
}

func (m *Manager) Disconnect(ctx context.Context) (*State, error) {
	state, err := m.loadState()
	if err != nil {
		return nil, err
	}

	if state == nil {
		return nil, ErrNotConnected
	}

	if err := m.disconnect(ctx, state); err != nil {
		return nil, err
	}

	if err := m.clearState(); err != nil {
		return nil, err
	}

	return state, nil
}

func (m *Manager) resolveMethod(ctx context.Context, platform string) (string, error) {
	requested := strings.ToLower(strings.TrimSpace(m.Method))
	if requested == "" {
		requested = "auto"
	}

	switch requested {
	case "native":
		return "native", nil
	case "proxy":
		if platform != "windows" {
			return "", errors.New("the proxy method is only supported on Windows")
		}

		return "proxy", nil
	case "auto":
		if platform != "windows" {
			return "native", nil
		}

		return m.detectWindowsMethod(ctx)
	default:
		return "", fmt.Errorf("unknown connect method %q; use auto, native or proxy", m.Method)
	}
}

func (m *Manager) disconnect(ctx context.Context, state *State) error {
	switch state.Platform {
	case "windows":
		if state.Method == "proxy" {
			return m.disconnectWindowsProxy(ctx, state)
		}

		return m.disconnectWindows(ctx, state)
	case "darwin":
		return m.disconnectDarwin(ctx, state)
	case "linux":
		return m.disconnectLinux(ctx, state)
	default:
		return unsupportedPlatform(state.Platform)
	}
}

func (m *Manager) Status(ctx context.Context) (*Status, error) {
	state, err := m.loadState()
	if err != nil {
		return nil, err
	}

	switch m.platform() {
	case "windows":
		return m.statusWindows(ctx, state), nil
	case "darwin":
		return m.statusDarwin(ctx, state), nil
	case "linux":
		return m.statusLinux(ctx, state), nil
	default:
		return nil, unsupportedPlatform(m.platform())
	}
}

func baseStatus(platform string, state *State) *Status {
	status := &Status{
		Platform:  platform,
		Connected: state != nil,
	}

	if state != nil {
		status.Method = state.Method
		if status.Method == "" {
			status.Method = "native"
		}

		status.ProfileID = state.ProfileID
		status.DNSID = state.DNSID
		status.Name = state.Name
		status.ResolverIP = state.ResolverIP
		status.DoHURL = state.DoHURL
		status.DoTHostname = state.DoTHostname
		status.ProxyAddr = state.ListenAddr
		status.AppliedAt = state.AppliedAt

		if status.Method == "proxy" && status.ProxyAddr == "" {
			status.ProxyAddr = localproxy.DefaultListenAddr
		}
	}

	return status
}

func validateTarget(platform string, target Target) error {
	if strings.TrimSpace(target.ProfileID) == "" || strings.TrimSpace(target.DNSID) == "" {
		return errors.New("profile information is incomplete")
	}

	switch platform {
	case "windows":
		if err := validateResolverIP(target.ResolverIP); err != nil {
			return err
		}

		if !validRemoteURL(target.DoHURL) {
			return errors.New("this profile has no valid HTTPS DoH URL")
		}
	case "darwin":
		if !validRemoteURL(target.MobileConfigURL) {
			return errors.New("this profile has no valid profile download URL")
		}
	case "linux":
		if err := validateResolverIP(target.ResolverIP); err != nil {
			return err
		}

		if strings.TrimSpace(target.DoTHostname) == "" {
			return errors.New("this profile has no DoT hostname")
		}

		if strings.ContainsAny(target.DoTHostname, " \t\r\n#/") {
			return errors.New("the DoT hostname is not valid")
		}
	default:
		return unsupportedPlatform(platform)
	}

	return nil
}

func validateResolverIP(value string) error {
	if net.ParseIP(strings.TrimSpace(value)) == nil {
		return errors.New("this profile has no valid resolver IP")
	}

	return nil
}

func validRemoteURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return false
	}

	switch parsed.Scheme {
	case "https":
		return true
	case "http":
		host := parsed.Hostname()
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	default:
		return false
	}
}

func (m *Manager) statePath() (string, error) {
	if strings.TrimSpace(m.StatePath) != "" {
		return m.StatePath, nil
	}

	dir, err := config.Dir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, "system-dns.json"), nil
}

func (m *Manager) loadState() (*State, error) {
	path, err := m.statePath()
	if err != nil {
		return nil, err
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}

		return nil, err
	}

	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("could not read %s: %w", path, err)
	}

	if strings.TrimSpace(state.ProfileID) == "" || strings.TrimSpace(state.Platform) == "" {
		return nil, fmt.Errorf("could not read %s: missing connection details", path)
	}

	return &state, nil
}

func (m *Manager) saveState(state State) error {
	path, err := m.statePath()
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}

	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, "system-dns-*.json")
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

func (m *Manager) clearState() error {
	path, err := m.statePath()
	if err != nil {
		return err
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	return nil
}

func encodePowerShell(script string) string {
	encoded := utf16.Encode([]rune(script))
	buf := make([]byte, 0, len(encoded)*2)

	for _, value := range encoded {
		buf = append(buf, byte(value), byte(value>>8))
	}

	return base64.StdEncoding.EncodeToString(buf)
}

func markerValue(output, marker string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)

		if idx := strings.Index(line, marker); idx >= 0 {
			return strings.TrimSpace(line[idx+len(marker):]), true
		}
	}

	return "", false
}

func hasMarker(output, marker string) bool {
	_, ok := markerValue(output, marker)
	return ok
}

func splitServers(value string) []string {
	parts := strings.Split(value, ",")
	servers := make([]string, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			servers = append(servers, part)
		}
	}

	return servers
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(target)) {
			return true
		}
	}

	return false
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))

	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}

		seen[value] = true
		result = append(result, value)
	}

	return result
}

func quotePowerShellSingle(value string) string {
	return strings.ReplaceAll(value, "'", "''")
}

func (m *Manager) progressf(format string, args ...any) {
	if m.Progress != nil {
		fmt.Fprintf(m.Progress, format, args...)
	}
}
