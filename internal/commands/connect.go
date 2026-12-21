package commands

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/cooldns/cooldns-cli/internal/systemdns"
)

func (a *App) runConnect(ctx context.Context, global globals, args []string) int {
	pos, values, err := parseFlags(args, map[string]flagSpec{
		"yes":    {Bool: true},
		"method": {Default: "auto", HasDefault: true},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 1 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[1]))
	}

	method := strings.ToLower(strings.TrimSpace(values["method"]))
	if method == "" {
		method = "auto"
	}

	switch method {
	case "auto", "native", "proxy":
	default:
		return a.fail(fmt.Errorf("--method must be auto, native or proxy"))
	}

	if method == "proxy" && runtime.GOOS != "windows" {
		return a.fail(errors.New("--method proxy is only supported on Windows"))
	}

	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	selector := ""
	if len(pos) == 1 {
		selector = pos[0]
	}

	profile, err := a.serviceFor(client).GetProfile(ctx, selectorFor(global, cfg, selector))
	if err != nil {
		return a.fail(err)
	}

	target := systemdns.Target{
		ProfileID:       profile.ID,
		DNSID:           profile.DNSID,
		Name:            profile.Name,
		DoHURL:          profile.DNS.DohURL,
		DoTHostname:     profile.DNS.DotHostname,
		ResolverIP:      profile.DNS.PlainIP,
		MobileConfigURL: client.BaseURL + "/dns/" + profile.ID + "/profile.mobileconfig",
	}

	if !flagBool(values, "yes") {
		fmt.Fprintf(a.Out, "Profile: %s (%s)\n", profile.Name, profile.DNSID)

		if target.ResolverIP != "" {
			fmt.Fprintf(a.Out, "Resolver IP: %s\n", target.ResolverIP)
		}

		if target.DoHURL != "" {
			fmt.Fprintf(a.Out, "DoH URL: %s\n", target.DoHURL)
		}

		if target.DoTHostname != "" {
			fmt.Fprintf(a.Out, "DoT hostname: %s\n", target.DoTHostname)
		}

		switch runtime.GOOS {
		case "windows":
			switch method {
			case "proxy":
				fmt.Fprintln(a.Out, "This installs a local CoolDNS DNS proxy on 127.0.0.1:53 and points IPv4 DNS on active network interfaces to it. Run it in an Administrator terminal.")
			case "native":
				fmt.Fprintln(a.Out, "This sets IPv4 DNS on active network interfaces and registers the DoH template. Run it in an Administrator terminal.")
			default:
				fmt.Fprintln(a.Out, "This uses native Windows DoH on Windows 11 22H2 or later, and a local DNS over HTTPS proxy on older Windows versions. Run it in an Administrator terminal.")
			}
		case "darwin":
			fmt.Fprintln(a.Out, "This downloads a CoolDNS DNS configuration profile and opens System Settings so you can install it.")
		case "linux":
			fmt.Fprintln(a.Out, "This writes /etc/systemd/resolved.conf.d/cooldns.conf and restarts systemd-resolved. sudo will ask for your password.")
		}

		if !a.confirm("Continue? [y/N]: ") {
			fmt.Fprintln(a.Out, "Cancelled.")
			return 1
		}
	}

	manager := systemdns.New()
	manager.Progress = a.Out
	manager.Method = method

	state, err := manager.Connect(ctx, target)
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, state)
		return 0
	}

	fmt.Fprintf(a.Out, "Connected this device to %s (%s).\n", state.Name, state.DNSID)

	switch state.Platform {
	case "windows":
		if state.Method == "proxy" {
			fmt.Fprintf(a.Out, "Started the CoolDNS local DNS proxy on %s and pointed %d active interface(s) to it.\n", dash(state.ListenAddr), len(state.WindowsInterfaces))
		} else {
			fmt.Fprintf(a.Out, "Updated IPv4 DNS on %d active interface(s) and registered the DoH template for %s.\n", len(state.WindowsInterfaces), state.ResolverIP)
		}
	case "darwin":
		fmt.Fprintf(a.Out, "Installed the DNS profile %s.\n", "com.cooldns.profile."+strings.ToLower(state.ProfileID))
	case "linux":
		fmt.Fprintln(a.Out, "Wrote /etc/systemd/resolved.conf.d/cooldns.conf and restarted systemd-resolved.")
	}

	fmt.Fprintln(a.Out, "Run cooldns disconnect to restore the previous DNS settings.")
	return 0
}

func (a *App) runDisconnect(ctx context.Context, global globals, args []string) int {
	pos, values, err := parseFlags(args, map[string]flagSpec{
		"yes": {Bool: true},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 0 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[0]))
	}

	if !flagBool(values, "yes") {
		fmt.Fprintln(a.Out, "This restores the DNS settings saved by cooldns connect.")
		fmt.Fprintln(a.Out, "Your administrator password may be requested.")

		if !a.confirm("Restore the previous DNS settings? [y/N]: ") {
			fmt.Fprintln(a.Out, "Cancelled.")
			return 1
		}
	}

	state, err := systemdns.New().Disconnect(ctx)
	if errors.Is(err, systemdns.ErrNotConnected) {
		fmt.Fprintln(a.Out, "This CLI has no saved connection to remove.")
		return 0
	}

	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, state)
		return 0
	}

	fmt.Fprintf(a.Out, "Disconnected %s (%s) and restored the previous DNS settings.\n", state.Name, state.DNSID)
	return 0
}

func (a *App) runDNSStatus(ctx context.Context, global globals, args []string) int {
	pos, _, err := parseFlags(args, map[string]flagSpec{})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 0 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[0]))
	}

	status, err := systemdns.New().Status(ctx)
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, status)
		return 0
	}

	fmt.Fprintf(a.Out, "Platform: %s\n", status.Platform)
	fmt.Fprintf(a.Out, "Connected: %s\n", yesNo(status.Connected))

	if status.Method != "" {
		if status.Method == "proxy" {
			fmt.Fprintln(a.Out, "Method: local DNS proxy")
		} else {
			fmt.Fprintln(a.Out, "Method: native DoH or system DNS")
		}
	}

	if status.ProxyAddr != "" {
		fmt.Fprintf(a.Out, "Local proxy: %s\n", status.ProxyAddr)
	}

	if status.Method == "proxy" {
		fmt.Fprintf(a.Out, "Proxy running: %s\n", yesNo(status.ProxyRunning))
	}

	if status.Name != "" {
		fmt.Fprintf(a.Out, "Profile: %s (%s)\n", status.Name, status.DNSID)
	}

	if status.ResolverIP != "" {
		fmt.Fprintf(a.Out, "Resolver IP: %s\n", status.ResolverIP)
	}

	if status.DoHURL != "" {
		fmt.Fprintf(a.Out, "DoH URL: %s\n", status.DoHURL)
	}

	if status.DoTHostname != "" {
		fmt.Fprintf(a.Out, "DoT hostname: %s\n", status.DoTHostname)
	}

	if status.AppliedAt != "" {
		fmt.Fprintf(a.Out, "Applied: %s\n", status.AppliedAt)
	}

	if len(status.Interfaces) > 0 {
		for _, iface := range status.Interfaces {
			fmt.Fprintf(a.Out, "Interface %s: %s\n", iface.Alias, dash(strings.Join(iface.Servers, ", ")))
		}
	} else if len(status.CurrentDNS) > 0 {
		fmt.Fprintf(a.Out, "Current DNS: %s\n", strings.Join(status.CurrentDNS, ", "))
	}

	if len(status.IPv6DNS) > 0 {
		fmt.Fprintf(a.Out, "IPv6 DNS: %s\n", strings.Join(status.IPv6DNS, ", "))
	}

	if len(status.InstalledProfiles) > 0 {
		fmt.Fprintf(a.Out, "Installed CoolDNS profiles: %s\n", strings.Join(status.InstalledProfiles, ", "))
	}

	if status.DNSOverTLS != "" {
		fmt.Fprintf(a.Out, "DNS over TLS: %s\n", status.DNSOverTLS)
	}

	return 0
}

func (a *App) confirm(prompt string) bool {
	fmt.Fprint(a.Out, prompt)

	reader := bufio.NewReader(a.In)
	line, err := reader.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		fmt.Fprintln(a.Out)
		return false
	}

	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}
