package systemdns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsProxyConnectStatusAndDisconnect(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "system-dns.json")
	configPath := filepath.Join(dir, "proxy.json")

	serviceInstalled := false
	adaptersPointed := false
	removedService := false
	checkedAddr := ""
	probedAddr := ""

	runner := &fakeRunner{}
	runner.run = func(name string, args ...string) (string, error) {
		if name != "powershell.exe" {
			t.Fatalf("unexpected command %s", name)
		}

		script := decodePowerShell(t, args)

		switch {
		case strings.Contains(script, "New-Service"):
			for _, want := range []string{
				`C:\Program Files\CoolDNS\cooldns.exe`,
				configPath,
				statePath,
				"proxy --config",
				"--state",
				"CoolDNSProxy",
				"failureflag",
			} {
				if !strings.Contains(script, want) {
					t.Fatalf("install script missing %q: %s", want, script)
				}
			}

			serviceInstalled = true
			return "COOLDNS_RESULT ok\n", nil
		case strings.Contains(script, "FromBase64String") && strings.Contains(script, "netsh interface ipv4 set dnsservers"):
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

			var payload windowsDisconnectPayload
			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Fatalf("decode payload: %v", err)
			}

			if len(payload.Interfaces) != 1 || payload.Interfaces[0].DNSServers[0] != "192.168.1.1" {
				t.Fatalf("disconnect payload is missing saved DNS: %+v", payload)
			}

			if len(payload.Interfaces[0].IPv6DNSServers) != 1 || payload.Interfaces[0].IPv6DNSServers[0] != "fe80::1" {
				t.Fatalf("disconnect payload is missing saved IPv6 DNS: %+v", payload)
			}

			if payload.Interfaces[0].IPv6NetDHCP != "Enabled" || payload.Interfaces[0].IPv6RADNS != "enabled" {
				t.Fatalf("disconnect payload is missing saved IPv6 interface state: %+v", payload.Interfaces[0])
			}

			for _, want := range []string{
				`rabaseddnsconfig=$($row.ipv6_ra_dns)`,
				`-Dhcp ([string]$row.ipv6_net_dhcp)`,
			} {
				if !strings.Contains(script, want) {
					t.Fatalf("proxy disconnect script missing %q: %s", want, script)
				}
			}

			if strings.Contains(script, "Remove-DnsClientDohServerAddress") {
				t.Fatalf("proxy disconnect script must not touch native DoH registration: %s", script)
			}

			adaptersPointed = false
			return "COOLDNS_RESULT ok\n", nil
		case strings.Contains(script, "Stop-Service -Name $name") && strings.Contains(script, "Could not stop"):
			return "COOLDNS_RESULT ok\n", nil
		case strings.Contains(script, "sc.exe delete"):
			serviceInstalled = false
			removedService = true
			return "COOLDNS_RESULT ok\n", nil
		case strings.Contains(script, "Get-Service -Name") && strings.Contains(script, "status ="):
			if serviceInstalled {
				return `COOLDNS_RESULT {"status":"Running"}` + "\n", nil
			}

			return `COOLDNS_RESULT {"status":"Missing"}` + "\n", nil
		case strings.Contains(script, "Get-DnsClientServerAddress") && strings.Contains(script, "Get-NetAdapter") && strings.Contains(script, "netsh interface ipv6 set dnsservers"):
			for _, want := range []string{
				`netsh interface ipv4 set dnsservers "name=$alias" source=static "address=$ip"`,
				`netsh interface ipv6 set dnsservers "name=$alias" source=static "address=::1"`,
				"$after6 -notcontains '::1'",
				"-InterfaceAlias $alias -AddressFamily IPv6",
				"Services\\Tcpip6\\Parameters\\Interfaces",
				"Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -Dhcp Disabled",
				"$dhcpAfter -ne 'Disabled'",
				"netsh interface ipv6 set interface $alias rabaseddnsconfig=disabled",
				"netsh interface ipv6 set interface $alias rabaseddnsconfig=disabled store=persistent",
				"RA Based DNS Config",
			} {
				if !strings.Contains(script, want) {
					t.Fatalf("proxy connect script missing %q: %s", want, script)
				}
			}

			if strings.Contains(script, "Add-DnsClientDohServerAddress") {
				t.Fatalf("proxy connect script must not register native DoH: %s", script)
			}

			if !strings.Contains(script, "$ip = '127.0.0.1'") {
				t.Fatalf("proxy connect script did not set loopback DNS: %s", script)
			}

			adaptersPointed = true
			return `COOLDNS_RESULT {"interfaces":[{"alias":"Wi-Fi","index":7,"guid":"{11111111-2222-3333-4444-555555555555}","dhcp":true,"dns_servers":"192.168.1.1,8.8.8.8","ipv6_dhcp":false,"ipv6_dns_servers":"fe80::1","ipv6_net_dhcp":"Enabled","ipv6_ra_dns":"enabled"}]}`, nil
		case strings.Contains(script, "Get-DnsClientServerAddress") && strings.Contains(script, "Get-NetAdapter"):
			dns := "192.168.1.1"
			ipv6 := "fe80::1"
			if adaptersPointed {
				dns = "127.0.0.1"
				ipv6 = "::1"
			}

			return fmt.Sprintf(`COOLDNS_RESULT {"interfaces":[{"alias":"Wi-Fi","index":7,"guid":"{11111111-2222-3333-4444-555555555555}","dhcp":true,"dns_servers":"%s","ipv6_dns_servers":"%s"}]}`, dns, ipv6), nil
		default:
			t.Fatalf("unexpected script: %s", script)
			return "", nil
		}
	}

	manager := &Manager{
		Runner:          runner,
		GOOS:            "windows",
		Method:          "proxy",
		StatePath:       statePath,
		ProxyConfigPath: configPath,
		ProxyListenAddr: "127.0.0.1:53",
		Executable: func() (string, error) {
			return `C:\Program Files\CoolDNS\cooldns.exe`, nil
		},
		CheckProxyPort: func(addr string) error {
			checkedAddr = addr
			return nil
		},
		ProbeProxy: func(ctx context.Context, addr string) error {
			probedAddr = addr
			return nil
		},
	}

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

	if state.Method != "proxy" || state.ListenAddr != "127.0.0.1:53" || len(state.WindowsInterfaces) != 1 {
		t.Fatalf("unexpected state: %+v", state)
	}

	if checkedAddr != "127.0.0.1:53" || probedAddr != "127.0.0.1:53" {
		t.Fatalf("unexpected check/probe addresses: %q %q", checkedAddr, probedAddr)
	}

	if !serviceInstalled || !adaptersPointed {
		t.Fatalf("expected service and adapters to be configured")
	}

	rawConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("proxy config missing: %v", err)
	}

	var savedConfig map[string]any
	if err := json.Unmarshal(rawConfig, &savedConfig); err != nil {
		t.Fatalf("decode proxy config: %v", err)
	}

	if savedConfig["doh_url"] != target.DoHURL || savedConfig["doh_ip"] != target.ResolverIP || savedConfig["listen_addr"] != "127.0.0.1:53" {
		t.Fatalf("unexpected proxy config: %s", rawConfig)
	}

	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("proxy config stat: %v", err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected proxy config mode 0600, got %o", info.Mode().Perm())
	}

	status, err := manager.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}

	if !status.Connected || !status.ProxyRunning || status.Method != "proxy" || status.ProxyAddr != "127.0.0.1:53" {
		t.Fatalf("unexpected status: %+v", status)
	}

	if len(status.CurrentDNS) != 1 || status.CurrentDNS[0] != "127.0.0.1" {
		t.Fatalf("unexpected current DNS: %+v", status.CurrentDNS)
	}

	if len(status.IPv6DNS) != 1 || status.IPv6DNS[0] != "::1" {
		t.Fatalf("unexpected IPv6 DNS: %+v", status.IPv6DNS)
	}

	if _, err := manager.Disconnect(context.Background()); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}

	if !removedService || adaptersPointed || serviceInstalled {
		t.Fatalf("expected the service and adapters to be restored")
	}

	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("proxy config should be removed after disconnect, got %v", err)
	}

	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file should be removed after disconnect, got %v", err)
	}
}

func TestWindowsMethodDetection(t *testing.T) {
	cases := []struct {
		name     string
		method   string
		platform string
		output   string
		want     string
		wantErr  string
	}{
		{name: "windows 10 uses proxy", method: "auto", platform: "windows", output: "COOLDNS_BUILD 19045\n", want: "proxy"},
		{name: "windows 11 21h2 uses proxy", method: "auto", platform: "windows", output: "COOLDNS_BUILD 22000\n", want: "proxy"},
		{name: "windows 11 22h2 uses native", method: "auto", platform: "windows", output: "COOLDNS_BUILD 22621\n", want: "native"},
		{name: "explicit native", method: "native", platform: "windows", want: "native"},
		{name: "explicit proxy", method: "proxy", platform: "windows", want: "proxy"},
		{name: "non windows uses native", method: "auto", platform: "darwin", want: "native"},
		{name: "proxy on non windows", method: "proxy", platform: "linux", wantErr: "only supported on Windows"},
		{name: "detect error", method: "auto", platform: "windows", output: "COOLDNS_ERROR boom\n", wantErr: "could not detect"},
		{name: "detect invalid", method: "auto", platform: "windows", output: "COOLDNS_BUILD abc\n", wantErr: "could not detect"},
		{name: "unknown method", method: "bogus", platform: "windows", wantErr: "unknown connect method"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{run: func(name string, args ...string) (string, error) {
				return tc.output, nil
			}}

			manager := &Manager{Runner: runner, GOOS: tc.platform, Method: tc.method}
			got, err := manager.resolveMethod(context.Background(), tc.platform)

			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}

				return
			}

			if err != nil {
				t.Fatalf("resolveMethod: %v", err)
			}

			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWindowsProxyPortConflict(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "proxy.json")
	runner := &fakeRunner{run: func(name string, args ...string) (string, error) {
		t.Fatalf("no PowerShell command should run when port 53 is busy")
		return "", nil
	}}

	manager := &Manager{
		Runner:          runner,
		GOOS:            "windows",
		Method:          "proxy",
		StatePath:       filepath.Join(t.TempDir(), "system-dns.json"),
		ProxyConfigPath: configPath,
		CheckProxyPort: func(addr string) error {
			return errors.New("port 53 is already in use")
		},
		Executable: func() (string, error) {
			return `C:\cooldns.exe`, nil
		},
	}

	_, err := manager.Connect(context.Background(), Target{
		ProfileID:  "01PROFILE",
		DNSID:      "027heq",
		Name:       "Laptop",
		DoHURL:     "https://in.dns.cooldns.one/dns-query/027heq",
		ResolverIP: "3.6.74.129",
	})

	if err == nil || !strings.Contains(err.Error(), "port 53") {
		t.Fatalf("expected a port conflict error, got %v", err)
	}

	if _, statErr := os.Stat(configPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("proxy config should not be written on port conflict, got %v", statErr)
	}
}

func TestWindowsProxyAdminRequired(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "proxy.json")
	runner := &fakeRunner{run: func(name string, args ...string) (string, error) {
		return "COOLDNS_ADMIN_REQUIRED\n", errors.New("exit status 2")
	}}

	manager := &Manager{
		Runner:          runner,
		GOOS:            "windows",
		Method:          "proxy",
		StatePath:       filepath.Join(t.TempDir(), "system-dns.json"),
		ProxyConfigPath: configPath,
		CheckProxyPort:  func(addr string) error { return nil },
		ProbeProxy:      func(ctx context.Context, addr string) error { return nil },
		Executable: func() (string, error) {
			return `C:\cooldns.exe`, nil
		},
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

	if _, statErr := os.Stat(configPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("proxy config should be cleaned up after failure, got %v", statErr)
	}
}

func TestWindowsProxyProbeFailureCleansUp(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "proxy.json")
	serviceInstalled := false
	serviceRemoved := false

	runner := &fakeRunner{}
	runner.run = func(name string, args ...string) (string, error) {
		script := decodePowerShell(t, args)
		switch {
		case strings.Contains(script, "New-Service"):
			serviceInstalled = true
			return "COOLDNS_RESULT ok\n", nil
		case strings.Contains(script, "sc.exe delete"):
			serviceInstalled = false
			serviceRemoved = true
			return "COOLDNS_RESULT ok\n", nil
		default:
			t.Fatalf("unexpected script: %s", script)
			return "", nil
		}
	}

	manager := &Manager{
		Runner:          runner,
		GOOS:            "windows",
		Method:          "proxy",
		StatePath:       filepath.Join(t.TempDir(), "system-dns.json"),
		ProxyConfigPath: configPath,
		CheckProxyPort:  func(addr string) error { return nil },
		ProbeProxy: func(ctx context.Context, addr string) error {
			return errors.New("no answer")
		},
		Executable: func() (string, error) {
			return `C:\cooldns.exe`, nil
		},
	}

	_, err := manager.Connect(context.Background(), Target{
		ProfileID:  "01PROFILE",
		DNSID:      "027heq",
		Name:       "Laptop",
		DoHURL:     "https://in.dns.cooldns.one/dns-query/027heq",
		ResolverIP: "3.6.74.129",
	})

	if err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Fatalf("expected the probe error, got %v", err)
	}

	if serviceInstalled || !serviceRemoved {
		t.Fatalf("expected the service to be removed after a probe failure")
	}

	if _, statErr := os.Stat(configPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("proxy config should be cleaned up after failure, got %v", statErr)
	}
}

func TestWindowsProxyReapplyScript(t *testing.T) {
	payload := windowsDisconnectPayload{
		ResolverIP: "3.6.74.129",
		Interfaces: []WindowsInterface{{
			Alias: "Wi-Fi",
			GUID:  "{11111111-2222-3333-4444-555555555555}",
		}},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}

	script := windowsProxyReapplyScript(base64.StdEncoding.EncodeToString(raw), "127.0.0.1")
	for _, want := range []string{
		`$ip = '127.0.0.1'`,
		"FromBase64String",
		"Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -Dhcp Disabled -PolicyStore PersistentStore",
		"netsh interface ipv6 set interface $alias rabaseddnsconfig=disabled store=persistent",
		`netsh interface ipv4 set dnsservers "name=$alias" source=static "address=$ip" register=primary validate=no`,
		`netsh interface ipv6 set dnsservers "name=$alias" source=static "address=::1" register=primary validate=no`,
		"foreach ($server in $after6)",
		"$server -ne '::1'",
		"Clear-DnsClientCache",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("proxy reapply script missing %q: %s", want, script)
		}
	}

	if strings.Contains(script, "Add-DnsClientDohServerAddress") {
		t.Fatalf("proxy reapply script must not touch native DoH: %s", script)
	}
}

func TestWindowsProxyNeedsRepair(t *testing.T) {
	saved := []WindowsInterface{{Alias: "Wi-Fi", GUID: "{11111111-2222-3333-4444-555555555555}"}}
	guid := "11111111-2222-3333-4444-555555555555"

	cases := []struct {
		name     string
		adapters map[string]windowsAdapterDNS
		want     bool
	}{
		{
			name: "healthy loopback",
			adapters: map[string]windowsAdapterDNS{
				guid: {Up: true, IPv4: []string{"127.0.0.1"}, IPv6: []string{"::1"}},
			},
			want: false,
		},
		{
			name: "healthy without IPv6 DNS",
			adapters: map[string]windowsAdapterDNS{
				guid: {Up: true, IPv4: []string{"127.0.0.1"}},
			},
			want: false,
		},
		{
			name: "router IPv6 DNS returned",
			adapters: map[string]windowsAdapterDNS{
				guid: {Up: true, IPv4: []string{"127.0.0.1"}, IPv6: []string{"fe80::1"}},
			},
			want: true,
		},
		{
			name: "IPv4 reverted to DHCP",
			adapters: map[string]windowsAdapterDNS{
				guid: {Up: true, IPv4: []string{"192.168.1.1"}, IPv6: []string{"::1"}},
			},
			want: true,
		},
		{
			name: "IPv4 has an extra resolver",
			adapters: map[string]windowsAdapterDNS{
				guid: {Up: true, IPv4: []string{"127.0.0.1", "8.8.8.8"}, IPv6: []string{"::1"}},
			},
			want: true,
		},
		{
			name: "IPv4 DNS missing",
			adapters: map[string]windowsAdapterDNS{
				guid: {Up: true, IPv6: []string{"::1"}},
			},
			want: true,
		},
		{
			name: "adapter down",
			adapters: map[string]windowsAdapterDNS{
				guid: {Up: false, IPv4: []string{"192.168.1.1"}, IPv6: []string{"fe80::1"}},
			},
			want: false,
		},
		{
			name:     "adapter missing",
			adapters: map[string]windowsAdapterDNS{},
			want:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := windowsProxyNeedsRepair(saved, tc.adapters, "127.0.0.1"); got != tc.want {
				t.Fatalf("windowsProxyNeedsRepair() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWindowsProxyStatusDetectsIPv6Leak(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "system-dns.json")

	runner := &fakeRunner{}
	runner.run = func(name string, args ...string) (string, error) {
		script := decodePowerShell(t, args)

		switch {
		case strings.Contains(script, "Get-Service -Name") && strings.Contains(script, "status ="):
			return `COOLDNS_RESULT {"status":"Running"}` + "\n", nil
		case strings.Contains(script, "Get-DnsClientServerAddress") && strings.Contains(script, "Get-NetAdapter"):
			return `COOLDNS_RESULT {"interfaces":[{"alias":"Wi-Fi","index":7,"guid":"{11111111-2222-3333-4444-555555555555}","dhcp":true,"dns_servers":"127.0.0.1","ipv6_dns_servers":"fe80::1"}]}`, nil
		default:
			t.Fatalf("unexpected script: %s", script)
			return "", nil
		}
	}

	manager := &Manager{
		Runner:    runner,
		GOOS:      "windows",
		StatePath: statePath,
	}

	state := State{
		Platform:   "windows",
		Method:     "proxy",
		ProfileID:  "01PROFILE",
		DNSID:      "027heq",
		Name:       "Laptop",
		ResolverIP: "3.6.74.129",
		ListenAddr: "127.0.0.1:53",
		AppliedAt:  "2026-12-21T15:33:03Z",
	}

	if err := manager.saveState(state); err != nil {
		t.Fatalf("saveState: %v", err)
	}

	status, err := manager.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}

	if status.Connected {
		t.Fatalf("expected Connected false when IPv6 DNS is not loopback: %+v", status)
	}

	if !status.ProxyRunning {
		t.Fatalf("expected ProxyRunning true: %+v", status)
	}

	if len(status.IPv6DNS) != 1 || status.IPv6DNS[0] != "fe80::1" {
		t.Fatalf("unexpected IPv6 DNS: %+v", status.IPv6DNS)
	}
}
