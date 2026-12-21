package systemdns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type windowsRow struct {
	Alias          string `json:"alias"`
	Index          int    `json:"index"`
	GUID           string `json:"guid"`
	DHCP           bool   `json:"dhcp"`
	DNSServers     string `json:"dns_servers"`
	IPv6DHCP       bool   `json:"ipv6_dhcp"`
	IPv6DNSServers string `json:"ipv6_dns_servers"`
	IPv6NetDHCP    string `json:"ipv6_net_dhcp"`
	IPv6RADNS      string `json:"ipv6_ra_dns"`
}

type windowsDisconnectPayload struct {
	ResolverIP string             `json:"resolver_ip"`
	Interfaces []WindowsInterface `json:"interfaces"`
}

const windowsAdminCheck = `$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Output 'COOLDNS_ADMIN_REQUIRED'
  exit 2
}`

const windowsConnectTemplate = windowsAdminCheck + `
$ip = '{{IP}}'
$template = '{{TEMPLATE}}'
$applied = @()
try {
  Remove-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue
  Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $template -AllowFallbackToUdp $False -AutoUpgrade $True
  $adapters = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
  if ($adapters.Count -eq 0) { throw 'No active physical network interface was found.' }
  $rows = @()
  foreach ($adapter in $adapters) {
    $idx = [int]$adapter.ifIndex
    $guid = [string]$adapter.InterfaceGuid
    $alias = [string]$adapter.Name
    $servers = @((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses | Where-Object { $_ })
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
    $nameServer = ''
    $prop = Get-ItemProperty -Path $regPath -Name NameServer -ErrorAction SilentlyContinue
    if ($prop) { $nameServer = [string]$prop.NameServer }
    $row = [pscustomobject]@{ alias = $alias; index = $idx; guid = $guid; dhcp = [string]::IsNullOrWhiteSpace($nameServer); dns_servers = ($servers -join ',') }
    & netsh interface ipv4 set dnsservers "name=$idx" source=static "address=$ip" register=primary validate=no | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to set DNS on interface $alias." }
    $applied += $row
    $dohKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$guid\DohInterfaceSettings\Doh\$ip"
    New-Item -Path $dohKey -Force | Out-Null
    New-ItemProperty -Path $dohKey -Name 'DohFlags' -Value 2 -PropertyType QWORD -Force | Out-Null
    New-ItemProperty -Path $dohKey -Name 'DohTemplate' -Value $template -PropertyType String -Force | Out-Null
    $rows += $row
  }
  Clear-DnsClientCache
  Write-Output ('COOLDNS_RESULT ' + ([pscustomobject]@{ interfaces = $rows } | ConvertTo-Json -Depth 5 -Compress))
} catch {
  $message = $_.Exception.Message
  foreach ($row in $applied) {
    try {
      $servers = @(([string]$row.dns_servers) -split ',' | Where-Object { $_ })
      if ($row.dhcp -or $servers.Count -eq 0) {
        & netsh interface ipv4 set dnsservers "name=$($row.index)" source=dhcp | Out-Null
      } else {
        & netsh interface ipv4 set dnsservers "name=$($row.index)" source=static "address=$($servers[0])" register=primary validate=no | Out-Null
        for ($i = 1; $i -lt $servers.Count; $i++) {
          & netsh interface ipv4 add dnsservers "name=$($row.index)" "address=$($servers[$i])" "index=$($i + 1)" validate=no | Out-Null
        }
      }
      Remove-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$($row.guid)\DohInterfaceSettings\Doh\$ip" -Recurse -Force -ErrorAction SilentlyContinue
    } catch {}
  }
  Remove-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue
  Write-Output ('COOLDNS_ERROR ' + $message)
  exit 1
}`

const windowsDisconnectTemplate = windowsAdminCheck + `
$state = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{{STATE}}')) | ConvertFrom-Json
$ip = [string]$state.resolver_ip
$interfaces = @($state.interfaces)
$failed = @()
foreach ($row in $interfaces) {
  $adapter = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $row.guid } | Select-Object -First 1
  $alias = if ($adapter) { [string]$adapter.Name } else { [string]$row.alias }
  $idx = if ($adapter) { [int]$adapter.ifIndex } else { [int]$row.index }
  $servers = @(([string]$row.dns_servers) -split ',' | Where-Object { $_ })
  if ($row.dhcp -or $servers.Count -eq 0) {
    & netsh interface ipv4 set dnsservers "name=$idx" source=dhcp | Out-Null
    if ($LASTEXITCODE -ne 0) { $failed += $alias }
  } else {
    & netsh interface ipv4 set dnsservers "name=$idx" source=static "address=$($servers[0])" register=primary validate=no | Out-Null
    if ($LASTEXITCODE -ne 0) {
      $failed += $alias
    } else {
      for ($i = 1; $i -lt $servers.Count; $i++) {
        & netsh interface ipv4 add dnsservers "name=$idx" "address=$($servers[$i])" "index=$($i + 1)" validate=no | Out-Null
      }
    }
  }
  if ($row.guid) {
    Remove-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$($row.guid)\DohInterfaceSettings\Doh\$ip" -Recurse -Force -ErrorAction SilentlyContinue
  }
}
if ($ip) {
  Remove-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue
}
Clear-DnsClientCache
if ($failed.Count -gt 0) {
  Write-Output ('COOLDNS_ERROR Failed to restore DNS on ' + ($failed -join ', '))
  exit 1
}
Write-Output 'COOLDNS_RESULT ok'`

const windowsStatusScriptText = `$ErrorActionPreference = 'Stop'
try {
  $rows = @()
  foreach ($adapter in @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })) {
    $idx = [int]$adapter.ifIndex
    $alias = [string]$adapter.Name
    $servers = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4).ServerAddresses | Where-Object { $_ })
    $servers6 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6).ServerAddresses | Where-Object { $_ })
    $rows += [pscustomobject]@{ alias = $alias; index = $idx; guid = [string]$adapter.InterfaceGuid; dhcp = $false; dns_servers = ($servers -join ','); ipv6_dhcp = $false; ipv6_dns_servers = ($servers6 -join ',') }
  }
  Write-Output ('COOLDNS_RESULT ' + ([pscustomobject]@{ interfaces = $rows } | ConvertTo-Json -Depth 5 -Compress))
} catch {
  Write-Output ('COOLDNS_ERROR ' + $_.Exception.Message)
  exit 1
}`

func windowsConnectScript(ip, template string) string {
	script := strings.ReplaceAll(windowsConnectTemplate, "{{IP}}", quotePowerShellSingle(ip))
	return strings.ReplaceAll(script, "{{TEMPLATE}}", quotePowerShellSingle(template))
}

func windowsDisconnectScript(encodedState string) string {
	return strings.ReplaceAll(windowsDisconnectTemplate, "{{STATE}}", encodedState)
}

func (m *Manager) runPowerShellRaw(ctx context.Context, script string) (string, error) {
	return m.runner().Run(
		ctx,
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-ExecutionPolicy",
		"Bypass",
		"-EncodedCommand",
		encodePowerShell(script),
	)
}

func (m *Manager) connectWindows(ctx context.Context, target Target) (*State, error) {
	script := windowsConnectScript(target.ResolverIP, target.DoHURL)
	out, runErr := m.runPowerShellRaw(ctx, script)

	rows, err := windowsRowsFromScript(out, runErr, "could not change Windows DNS settings")
	if err != nil {
		return nil, err
	}

	return windowsStateFromRows(rows), nil
}

func windowsRowsFromScript(out string, runErr error, failMessage string) ([]windowsRow, error) {
	if hasMarker(out, "COOLDNS_ADMIN_REQUIRED") {
		return nil, ErrAdminRequired
	}

	if msg, ok := markerValue(out, "COOLDNS_ERROR "); ok && msg != "" {
		return nil, errors.New(msg)
	}

	if runErr != nil {
		return nil, fmt.Errorf("%s: %w", failMessage, runErr)
	}

	payload, ok := markerValue(out, "COOLDNS_RESULT ")
	if !ok {
		return nil, fmt.Errorf("%s: the command returned no result", failMessage)
	}

	rows, err := parseWindowsRows(payload)
	if err != nil {
		return nil, fmt.Errorf("could not read the Windows DNS result: %w", err)
	}

	if len(rows) == 0 {
		return nil, errors.New("no active network interface was updated")
	}

	return rows, nil
}

func windowsStateFromRows(rows []windowsRow) *State {
	state := &State{}

	for _, row := range rows {
		state.WindowsInterfaces = append(state.WindowsInterfaces, WindowsInterface{
			Alias:          row.Alias,
			Index:          row.Index,
			GUID:           row.GUID,
			DHCP:           row.DHCP,
			DNSServers:     splitServers(row.DNSServers),
			IPv6DHCP:       row.IPv6DHCP,
			IPv6DNSServers: splitServers(row.IPv6DNSServers),
			IPv6NetDHCP:    row.IPv6NetDHCP,
			IPv6RADNS:      row.IPv6RADNS,
		})
	}

	return state
}

func (m *Manager) disconnectWindows(ctx context.Context, state *State) error {
	payload := windowsDisconnectPayload{
		ResolverIP: state.ResolverIP,
		Interfaces: state.WindowsInterfaces,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	script := windowsDisconnectScript(base64.StdEncoding.EncodeToString(raw))
	out, runErr := m.runPowerShellRaw(ctx, script)

	if hasMarker(out, "COOLDNS_ADMIN_REQUIRED") {
		return ErrAdminRequired
	}

	if msg, ok := markerValue(out, "COOLDNS_ERROR "); ok && msg != "" {
		return errors.New(msg)
	}

	if runErr != nil {
		return fmt.Errorf("could not restore Windows DNS settings: %w", runErr)
	}

	return nil
}

func (m *Manager) statusWindows(ctx context.Context, state *State) *Status {
	status := baseStatus("windows", state)

	out, err := m.runPowerShellRaw(ctx, windowsStatusScriptText)
	if err != nil {
		return status
	}

	payload, ok := markerValue(out, "COOLDNS_RESULT ")
	if !ok {
		return status
	}

	rows, err := parseWindowsRows(payload)
	if err != nil {
		return status
	}

	current := make([]string, 0, len(rows))
	current6 := make([]string, 0, len(rows))

	for _, row := range rows {
		servers := splitServers(row.DNSServers)
		servers6 := splitServers(row.IPv6DNSServers)
		status.Interfaces = append(status.Interfaces, InterfaceStatus{
			Alias:       row.Alias,
			Index:       row.Index,
			Servers:     servers,
			IPv6Servers: servers6,
		})
		current = append(current, servers...)
		current6 = append(current6, servers6...)
	}

	status.CurrentDNS = uniqueStrings(current)
	status.IPv6DNS = uniqueStrings(current6)

	if state != nil && state.Method == "proxy" {
		status.ProxyRunning = m.windowsProxyRunning(ctx)
		host := proxyListenHost(state.ListenAddr)
		ipv6OK := true

		for _, server := range status.IPv6DNS {
			if server != "::1" {
				ipv6OK = false
				break
			}
		}

		status.Connected = status.ProxyRunning && host != "" && containsString(status.CurrentDNS, host) && ipv6OK
	} else if state != nil && len(status.Interfaces) > 0 {
		status.Connected = containsString(status.CurrentDNS, state.ResolverIP)
	}

	return status
}

func parseWindowsRows(payload string) ([]windowsRow, error) {
	var wrapped struct {
		Interfaces json.RawMessage `json:"interfaces"`
	}

	if err := json.Unmarshal([]byte(payload), &wrapped); err != nil {
		return nil, err
	}

	if len(wrapped.Interfaces) == 0 || string(wrapped.Interfaces) == "null" {
		return nil, nil
	}

	var rows []windowsRow

	if err := json.Unmarshal(wrapped.Interfaces, &rows); err != nil {
		var single windowsRow
		if singleErr := json.Unmarshal(wrapped.Interfaces, &single); singleErr != nil {
			return nil, err
		}

		rows = []windowsRow{single}
	}

	return rows, nil
}
