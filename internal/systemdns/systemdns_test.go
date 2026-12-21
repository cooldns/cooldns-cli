package systemdns

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

type runnerCall struct {
	name        string
	args        []string
	interactive bool
}

type fakeRunner struct {
	calls       []runnerCall
	run         func(name string, args ...string) (string, error)
	interactive func(name string, args ...string) error
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, runnerCall{name: name, args: append([]string{}, args...)})

	if f.run != nil {
		return f.run(name, args...)
	}

	return "", nil
}

func (f *fakeRunner) RunInteractive(ctx context.Context, name string, args ...string) error {
	f.calls = append(f.calls, runnerCall{name: name, args: append([]string{}, args...), interactive: true})

	if f.interactive != nil {
		return f.interactive(name, args...)
	}

	return nil
}

func decodePowerShell(t *testing.T, args []string) string {
	t.Helper()

	for i, arg := range args {
		if arg != "-EncodedCommand" || i+1 >= len(args) {
			continue
		}

		raw, err := base64.StdEncoding.DecodeString(args[i+1])
		if err != nil {
			t.Fatalf("decode encoded command: %v", err)
		}

		if len(raw)%2 != 0 {
			t.Fatalf("encoded command has an odd byte count")
		}

		units := make([]uint16, 0, len(raw)/2)
		for j := 0; j < len(raw); j += 2 {
			units = append(units, uint16(raw[j])|uint16(raw[j+1])<<8)
		}

		return string(utf16.Decode(units))
	}

	t.Fatalf("no encoded command in args: %v", args)
	return ""
}

func TestWindowsConnectStatusAndDisconnect(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "system-dns.json")

	runner := &fakeRunner{}
	runner.run = func(name string, args ...string) (string, error) {
		if name != "powershell.exe" {
			t.Fatalf("unexpected command %s", name)
		}

		script := decodePowerShell(t, args)

		switch {
		case strings.Contains(script, "Add-DnsClientDohServerAddress"):
			for _, want := range []string{
				"netsh interface ipv4 set dnsservers",
				"DohFlags",
				"DohTemplate",
				"3.6.74.129",
				"https://in.dns.cooldns.one/dns-query/027heq",
			} {
				if !strings.Contains(script, want) {
					t.Fatalf("connect script missing %q", want)
				}
			}

			return `COOLDNS_RESULT {"interfaces":[{"alias":"Wi-Fi","index":7,"guid":"{11111111-2222-3333-4444-555555555555}","dhcp":true,"dns_servers":"192.168.1.1,8.8.8.8"}]}`, nil
		case strings.Contains(script, "Remove-DnsClientDohServerAddress"):
			idx := strings.Index(script, "FromBase64String('")
			if idx < 0 {
				t.Fatalf("disconnect script is missing the saved state")
			}

			rest := script[idx+len("FromBase64String('"):]
			end := strings.Index(rest, "'")
			if end < 0 {
				t.Fatalf("disconnect script has an unterminated state value")
			}

			raw, err := base64.StdEncoding.DecodeString(rest[:end])
			if err != nil {
				t.Fatalf("decode state: %v", err)
			}

			if !strings.Contains(string(raw), "192.168.1.1") || !strings.Contains(string(raw), "3.6.74.129") {
				t.Fatalf("disconnect payload is missing saved details: %s", raw)
			}

			return "COOLDNS_RESULT ok\n", nil
		case strings.Contains(script, "Get-DnsClientServerAddress") && strings.Contains(script, "Get-NetAdapter"):
			return `COOLDNS_RESULT {"interfaces":[{"alias":"Wi-Fi","index":7,"guid":"{11111111-2222-3333-4444-555555555555}","dns_servers":"3.6.74.129"}]}`, nil
		default:
			t.Fatalf("unexpected script: %s", script)
			return "", nil
		}
	}

	manager := &Manager{Runner: runner, GOOS: "windows", Method: "native", StatePath: statePath}
	target := Target{
		ProfileID:  "01PROFILE0000000000000000",
		DNSID:      "027heq",
		Name:       "Laptop",
		DoHURL:     "https://in.dns.cooldns.one/dns-query/027heq",
		ResolverIP: "3.6.74.129",
	}

	state, err := manager.Connect(context.Background(), target)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	if state.Platform != "windows" || state.Name != "Laptop" || len(state.WindowsInterfaces) != 1 {
		t.Fatalf("unexpected state: %+v", state)
	}

	iface := state.WindowsInterfaces[0]
	if iface.Alias != "Wi-Fi" || !iface.DHCP || len(iface.DNSServers) != 2 || iface.DNSServers[0] != "192.168.1.1" {
		t.Fatalf("unexpected interface backup: %+v", iface)
	}

	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("state file missing: %v", err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected state file mode 0600, got %o", info.Mode().Perm())
	}

	status, err := manager.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}

	if !status.Connected || len(status.CurrentDNS) != 1 || status.CurrentDNS[0] != "3.6.74.129" {
		t.Fatalf("unexpected status: %+v", status)
	}

	disconnected, err := manager.Disconnect(context.Background())
	if err != nil {
		t.Fatalf("Disconnect: %v", err)
	}

	if disconnected.Name != "Laptop" {
		t.Fatalf("unexpected disconnected state: %+v", disconnected)
	}

	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file should be removed after disconnect, got %v", err)
	}
}

func TestWindowsConnectAdminRequired(t *testing.T) {
	manager := &Manager{
		Runner: &fakeRunner{run: func(name string, args ...string) (string, error) {
			return "COOLDNS_ADMIN_REQUIRED\n", errors.New("exit status 2")
		}},
		GOOS:      "windows",
		Method:    "native",
		StatePath: filepath.Join(t.TempDir(), "system-dns.json"),
	}

	_, err := manager.Connect(context.Background(), Target{
		ProfileID:  "01PROFILE",
		DNSID:      "027heq",
		Name:       "Laptop",
		DoHURL:     "https://in.dns.cooldns.one/dns-query/027heq",
		ResolverIP: "3.6.74.129",
	})

	if !errors.Is(err, ErrAdminRequired) {
		t.Fatalf("expected ErrAdminRequired, got %v", err)
	}
}

func TestDarwinConnectStatusAndDisconnect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string></dict></plist>`))
	}))
	defer server.Close()

	openedPath := ""
	installed := false
	const identifier = "com.cooldns.profile.01profile0000000000000000"

	runner := &fakeRunner{}
	runner.run = func(name string, args ...string) (string, error) {
		switch name {
		case "open":
			if len(args) != 1 {
				t.Fatalf("unexpected open args: %v", args)
			}

			openedPath = args[0]
			data, err := os.ReadFile(openedPath)
			if err != nil {
				t.Fatalf("opened profile was not written: %v", err)
			}

			if !strings.Contains(string(data), "<plist") {
				t.Fatalf("opened profile is not a plist: %s", data)
			}

			installed = true
			return "", nil
		case "profiles":
			if installed {
				return "wandinie[1] attribute: profileIdentifier: " + identifier + "\n", nil
			}

			return "There are 0 user configuration profiles installed for 'wandinie'\n", nil
		case "scutil":
			return "resolver #1\n  nameserver[0] : 192.168.1.254\n  nameserver[1] : fe80::1\nresolver #2\n  nameserver[0] : 192.168.1.254\n", nil
		default:
			return "", nil
		}
	}

	runner.interactive = func(name string, args ...string) error {
		if name != "sudo" || len(args) < 3 {
			t.Fatalf("unexpected interactive command %s %v", name, args)
		}

		if args[0] == "profiles" && args[1] == "remove" {
			installed = false
		}

		return nil
	}

	manager := &Manager{
		Runner:             runner,
		GOOS:               "darwin",
		StatePath:          filepath.Join(t.TempDir(), "system-dns.json"),
		HTTP:               server.Client(),
		DarwinPollInterval: time.Millisecond,
		DarwinPollTimeout:  time.Second,
	}

	state, err := manager.Connect(context.Background(), Target{
		ProfileID:       "01PROFILE0000000000000000",
		DNSID:           "027heq",
		Name:            "Laptop",
		MobileConfigURL: server.URL + "/dns/01PROFILE0000000000000000/profile.mobileconfig",
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	if state.Platform != "darwin" || state.Name != "Laptop" {
		t.Fatalf("unexpected state: %+v", state)
	}

	if openedPath == "" {
		t.Fatalf("expected the profile to be opened in System Settings")
	}

	if _, err := os.Stat(openedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary profile should be removed, got %v", err)
	}

	status, err := manager.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}

	if !status.Connected {
		t.Fatalf("expected connected status: %+v", status)
	}

	if len(status.InstalledProfiles) != 1 || status.InstalledProfiles[0] != identifier {
		t.Fatalf("unexpected installed profiles: %+v", status.InstalledProfiles)
	}

	if len(status.CurrentDNS) != 2 || status.CurrentDNS[0] != "192.168.1.254" || status.CurrentDNS[1] != "fe80::1" {
		t.Fatalf("unexpected nameservers: %+v", status.CurrentDNS)
	}

	if _, err := manager.Disconnect(context.Background()); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}

	foundRemove := false
	for _, call := range runner.calls {
		if call.name == "sudo" && len(call.args) >= 3 && call.args[0] == "profiles" && call.args[1] == "remove" && call.args[2] == "-identifier" && call.args[3] == identifier {
			foundRemove = true
		}
	}

	if !foundRemove {
		t.Fatalf("expected profiles remove command, got %+v", runner.calls)
	}
}

func TestLinuxConnectStatusAndDisconnect(t *testing.T) {
	dir := t.TempDir()
	dropIn := filepath.Join(dir, "resolved.conf.d", "cooldns.conf")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	previous := "[Resolve]\nDNS=9.9.9.9\n"
	if err := os.WriteFile(dropIn, []byte(previous), 0o644); err != nil {
		t.Fatalf("write previous drop-in: %v", err)
	}

	var installedContent string

	runner := &fakeRunner{}
	runner.run = func(name string, args ...string) (string, error) {
		switch name {
		case "systemctl":
			return "active\n", nil
		case "resolvectl":
			return "Global\n         Protocols: +DefaultRoute +DNSOverTLS DNSSEC=no\nLink 2 (eth0)\nCurrent DNS Server: 3.6.74.129\n       DNS Servers: 3.6.74.129\n", nil
		default:
			return "", nil
		}
	}

	runner.interactive = func(name string, args ...string) error {
		if name != "sudo" {
			t.Fatalf("unexpected interactive command %s", name)
		}

		if len(args) >= 5 && args[0] == "install" {
			data, err := os.ReadFile(args[3])
			if err != nil {
				t.Fatalf("install source missing: %v", err)
			}

			installedContent = string(data)
		}

		return nil
	}

	manager := &Manager{
		Runner:          runner,
		GOOS:            "linux",
		StatePath:       filepath.Join(t.TempDir(), "system-dns.json"),
		LinuxDropInPath: dropIn,
	}

	state, err := manager.Connect(context.Background(), Target{
		ProfileID:   "01PROFILE0000000000000000",
		DNSID:       "027heq",
		Name:        "Laptop",
		ResolverIP:  "3.6.74.129",
		DoTHostname: "027heq.in.dns.cooldns.one",
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	want := "[Resolve]\nDNS=3.6.74.129#027heq.in.dns.cooldns.one\nDNSOverTLS=yes\nDomains=~.\n"
	if installedContent != want {
		t.Fatalf("unexpected drop-in:\n%s\nwant:\n%s", installedContent, want)
	}

	if !state.LinuxHadFile || state.LinuxPreviousFile != previous {
		t.Fatalf("unexpected linux backup: %+v", state)
	}

	status, err := manager.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}

	if !status.Connected || status.DNSOverTLS != "yes" {
		t.Fatalf("unexpected status: %+v", status)
	}

	installedContent = ""
	if _, err := manager.Disconnect(context.Background()); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}

	if installedContent != previous {
		t.Fatalf("expected previous drop-in restored, got %q", installedContent)
	}
}

func TestLinuxInactiveResolved(t *testing.T) {
	manager := &Manager{
		Runner: &fakeRunner{run: func(name string, args ...string) (string, error) {
			return "inactive\n", errors.New("exit status 3")
		}},
		GOOS:            "linux",
		StatePath:       filepath.Join(t.TempDir(), "system-dns.json"),
		LinuxDropInPath: filepath.Join(t.TempDir(), "cooldns.conf"),
	}

	_, err := manager.Connect(context.Background(), Target{
		ProfileID:   "01PROFILE",
		DNSID:       "027heq",
		Name:        "Laptop",
		ResolverIP:  "3.6.74.129",
		DoTHostname: "027heq.in.dns.cooldns.one",
	})

	if err == nil || !strings.Contains(err.Error(), "systemd-resolved") {
		t.Fatalf("expected a systemd-resolved error, got %v", err)
	}
}

func TestConnectValidation(t *testing.T) {
	valid := Target{
		ProfileID:       "01PROFILE",
		DNSID:           "027heq",
		Name:            "Laptop",
		DoHURL:          "https://in.dns.cooldns.one/dns-query/027heq",
		DoTHostname:     "027heq.in.dns.cooldns.one",
		ResolverIP:      "3.6.74.129",
		MobileConfigURL: "https://api.cooldns.one/api/v1/dns/01PROFILE/profile.mobileconfig",
	}

	cases := []struct {
		name     string
		platform string
		target   Target
		wantErr  string
	}{
		{"windows needs ip", "windows", Target{ProfileID: "p", DNSID: "d", Name: "n", DoHURL: valid.DoHURL}, "resolver IP"},
		{"windows needs https", "windows", Target{ProfileID: "p", DNSID: "d", Name: "n", ResolverIP: "3.6.74.129", DoHURL: "http://example.com/dns-query"}, "DoH URL"},
		{"darwin needs url", "darwin", Target{ProfileID: "p", DNSID: "d", Name: "n"}, "profile download URL"},
		{"linux needs dot", "linux", Target{ProfileID: "p", DNSID: "d", Name: "n", ResolverIP: "3.6.74.129"}, "DoT hostname"},
		{"unsupported", "freebsd", valid, "supports Windows, macOS and Linux only"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager := &Manager{
				Runner:    &fakeRunner{},
				GOOS:      tc.platform,
				StatePath: filepath.Join(t.TempDir(), "system-dns.json"),
			}

			_, err := manager.Connect(context.Background(), tc.target)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestParseWindowsRowsSingleObject(t *testing.T) {
	rows, err := parseWindowsRows(`{"interfaces":{"alias":"Ethernet","index":3,"guid":"{G}","dns_servers":"3.6.74.129"}}`)
	if err != nil {
		t.Fatalf("parseWindowsRows: %v", err)
	}

	if len(rows) != 1 || rows[0].Alias != "Ethernet" || rows[0].DNSServers != "3.6.74.129" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}
