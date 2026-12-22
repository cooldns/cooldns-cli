package systemdns

import "strings"

type windowsAdapterDNS struct {
	Up   bool
	IPv4 []string
	IPv6 []string
}

func normalizeWindowsGUID(value string) string {
	value = strings.ToUpper(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "{")
	return strings.TrimSuffix(value, "}")
}

func windowsProxyNeedsRepair(saved []WindowsInterface, adapters map[string]windowsAdapterDNS, desiredIPv4 string) bool {
	desiredIPv4 = strings.TrimSpace(desiredIPv4)
	if desiredIPv4 == "" {
		return false
	}

	for _, iface := range saved {
		guid := normalizeWindowsGUID(iface.GUID)
		if guid == "" {
			continue
		}

		adapter, ok := adapters[guid]
		if !ok || !adapter.Up {
			continue
		}

		if len(adapter.IPv4) == 0 {
			return true
		}

		for _, server := range adapter.IPv4 {
			if strings.TrimSpace(server) != desiredIPv4 {
				return true
			}
		}

		for _, server := range adapter.IPv6 {
			if strings.TrimSpace(server) != "::1" {
				return true
			}
		}
	}

	return false
}
