//go:build windows

package systemdns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsProxyGuardInterval = 2 * time.Second

type windowsAdapterAddressRow struct {
	guid string
	up   bool
	dns  []string
}

// RunWindowsProxyGuard keeps the saved interfaces pointed at the local proxy.
// Windows can overwrite static IPv6 DNS with router-advertised DNS when an
// adapter initializes at boot, so the service re-applies the saved state when
// it detects drift.
func RunWindowsProxyGuard(ctx context.Context, statePath, listenAddr string, logf func(string, ...any)) {
	desiredIPv4 := proxyListenHost(listenAddr)
	if desiredIPv4 == "" {
		return
	}

	manager := &Manager{GOOS: "windows", StatePath: statePath}
	lastAttempt := time.Time{}

	for {
		if ctx.Err() != nil {
			return
		}

		state, err := manager.loadState()
		if err == nil && state != nil && state.Platform == "windows" && state.Method == "proxy" && len(state.WindowsInterfaces) > 0 {
			adapters, snapshotErr := windowsAdapterDNSSnapshot()
			if snapshotErr == nil && windowsProxyNeedsRepair(state.WindowsInterfaces, adapters, desiredIPv4) {
				if lastAttempt.IsZero() || time.Since(lastAttempt) >= 3*time.Second {
					lastAttempt = time.Now()
					reapplyWindowsProxyDNS(ctx, manager, state, desiredIPv4, logf)
				}
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(windowsProxyGuardInterval):
		}
	}
}

func reapplyWindowsProxyDNS(ctx context.Context, manager *Manager, state *State, ip string, logf func(string, ...any)) {
	payload := windowsDisconnectPayload{
		ResolverIP: state.ResolverIP,
		Interfaces: state.WindowsInterfaces,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}

	script := windowsProxyReapplyScript(base64.StdEncoding.EncodeToString(raw), ip)
	if err := manager.runWindowsResultScript(ctx, script, "could not re-apply Windows DNS settings"); err != nil {
		if logf != nil {
			logf("could not re-apply Windows DNS settings: %v", err)
		}

		return
	}

	if logf != nil {
		logf("re-applied Windows DNS settings after the adapters changed")
	}
}

func windowsAdapterDNSSnapshot() (map[string]windowsAdapterDNS, error) {
	result := map[string]windowsAdapterDNS{}

	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		rows, err := windowsAdaptersByFamily(family)
		if err != nil {
			return nil, err
		}

		for _, row := range rows {
			guid := normalizeWindowsGUID(row.guid)
			if guid == "" {
				continue
			}

			current := result[guid]
			if row.up {
				current.Up = true
			}

			if family == windows.AF_INET {
				current.IPv4 = append(current.IPv4, row.dns...)
			} else {
				current.IPv6 = append(current.IPv6, row.dns...)
			}

			result[guid] = current
		}
	}

	return result, nil
}

func windowsAdaptersByFamily(family uint32) ([]windowsAdapterAddressRow, error) {
	size := uint32(32768)

	for attempt := 0; attempt < 4; attempt++ {
		buffer := make([]byte, size)
		addresses := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(family, windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, addresses, &size)
		if err != nil {
			if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
				if size <= uint32(len(buffer)) {
					size = uint32(len(buffer)) + 16384
				}
				continue
			}

			return nil, fmt.Errorf("could not read Windows adapter DNS settings: %w", err)
		}

		rows := make([]windowsAdapterAddressRow, 0)
		for adapter := addresses; adapter != nil; adapter = adapter.Next {
			row := windowsAdapterAddressRow{
				guid: windows.BytePtrToString(adapter.AdapterName),
				up:   adapter.OperStatus == windows.IfOperStatusUp,
			}

			for server := adapter.FirstDnsServerAddress; server != nil; server = server.Next {
				ip := server.Address.IP()
				if ip == nil {
					continue
				}
				row.dns = append(row.dns, ip.String())
			}

			rows = append(rows, row)
		}

		return rows, nil
	}

	return nil, errors.New("could not read Windows adapter DNS settings")
}
