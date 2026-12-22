package systemdns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cooldns/cooldns-cli/internal/config"
	"github.com/cooldns/cooldns-cli/internal/localproxy"
)

const windowsBuildForNativeDoH = 22621

const windowsDetectBuildScript = `$ErrorActionPreference = 'Stop'
try {
  Write-Output ('COOLDNS_BUILD ' + [System.Environment]::OSVersion.Version.Build)
} catch {
  Write-Output ('COOLDNS_ERROR ' + $_.Exception.Message)
  exit 1
}`

const windowsProxyConnectTemplate = windowsAdminCheck + `
$ip = '{{IP}}'
$applied = @()
try {
  $adapters = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
  if ($adapters.Count -eq 0) { throw 'No active physical network interface was found.' }
  $rows = @()
  foreach ($adapter in $adapters) {
    $idx = [int]$adapter.ifIndex
    $guid = [string]$adapter.InterfaceGuid
    $alias = [string]$adapter.Name
    $servers = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4).ServerAddresses | Where-Object { $_ })
    $servers6 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6).ServerAddresses | Where-Object { $_ })
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
    $nameServer = ''
    $prop = Get-ItemProperty -Path $regPath -Name NameServer -ErrorAction SilentlyContinue
    if ($prop) { $nameServer = [string]$prop.NameServer }
    $regPath6 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid"
    $nameServer6 = ''
    $prop6 = Get-ItemProperty -Path $regPath6 -Name NameServer -ErrorAction SilentlyContinue
    if ($prop6) { $nameServer6 = [string]$prop6.NameServer }
    $v6if = Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue
    $v6dhcp = if ($v6if) { [string]$v6if.Dhcp } else { 'Enabled' }
    $ra6 = 'enabled'
    if ($v6if) {
      try {
        $raOut = (& netsh interface ipv6 show interface $alias 2>$null | Out-String)
        if ($raOut -match 'RA Based DNS Config[^:]*:\s*(\w+)') { $ra6 = $Matches[1].ToLower() }
      } catch {}
    }
    $row = [pscustomobject]@{ alias = $alias; index = $idx; guid = $guid; dhcp = [string]::IsNullOrWhiteSpace($nameServer); dns_servers = ($servers -join ','); ipv6_dhcp = [string]::IsNullOrWhiteSpace($nameServer6); ipv6_dns_servers = ($servers6 -join ','); ipv6_net_dhcp = $v6dhcp; ipv6_ra_dns = $ra6 }
    $applied += $row
    if ($v6if) {
      try {
        Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -Dhcp Disabled -PolicyStore PersistentStore -ErrorAction Stop
      } catch {
        Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -Dhcp Disabled -ErrorAction Stop
      }
      $dhcpAfter = [string](Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6).Dhcp
      if ($dhcpAfter -ne 'Disabled') { throw "Failed to disable IPv6 DHCP on interface $alias." }
      & netsh interface ipv6 set interface $alias rabaseddnsconfig=disabled 2>$null | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "Failed to disable router-advertised DNS on interface $alias." }
      & netsh interface ipv6 set interface $alias rabaseddnsconfig=disabled store=persistent 2>$null | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "Failed to save router-advertised DNS setting on interface $alias." }
      $raAfter = (& netsh interface ipv6 show interface $alias 2>$null | Out-String)
      if ($raAfter -match 'RA Based DNS Config[^:]*:\s*(\w+)' -and $Matches[1].ToLower() -ne 'disabled') {
        throw "Failed to disable router-advertised DNS on interface $alias."
      }
    }
    & netsh interface ipv4 set dnsservers "name=$alias" source=static "address=$ip" register=primary validate=no | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to set IPv4 DNS on interface $alias." }
    & netsh interface ipv6 set dnsservers "name=$alias" source=static "address=::1" register=primary validate=no | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to set IPv6 DNS on interface $alias." }
    $after = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4).ServerAddresses | Where-Object { $_ })
    $after6 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6).ServerAddresses | Where-Object { $_ })
    if ($after -notcontains $ip) { throw "Failed to set IPv4 DNS on interface $alias." }
    if ($after6 -notcontains '::1') { throw "Failed to set IPv6 DNS on interface $alias." }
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
        & netsh interface ipv4 set dnsservers "name=$($row.alias)" source=dhcp | Out-Null
      } else {
        & netsh interface ipv4 set dnsservers "name=$($row.alias)" source=static "address=$($servers[0])" register=primary validate=no | Out-Null
        for ($i = 1; $i -lt $servers.Count; $i++) {
          & netsh interface ipv4 add dnsservers "name=$($row.alias)" "address=$($servers[$i])" "index=$($i + 1)" validate=no | Out-Null
        }
      }
      $servers6 = @(([string]$row.ipv6_dns_servers) -split ',' | Where-Object { $_ })
      if ($row.ipv6_dhcp -or $servers6.Count -eq 0) {
        & netsh interface ipv6 set dnsservers "name=$($row.alias)" source=dhcp | Out-Null
      } else {
        & netsh interface ipv6 set dnsservers "name=$($row.alias)" source=static "address=$($servers6[0])" register=primary validate=no | Out-Null
        for ($i = 1; $i -lt $servers6.Count; $i++) {
          & netsh interface ipv6 add dnsservers "name=$($row.alias)" "address=$($servers6[$i])" "index=$($i + 1)" validate=no | Out-Null
        }
      }
    } catch {}
    try {
      $if6 = Get-NetIPInterface -InterfaceAlias ([string]$row.alias) -AddressFamily IPv6 -ErrorAction SilentlyContinue
      if ($row.ipv6_ra_dns -and $if6) {
        & netsh interface ipv6 set interface ([string]$row.alias) "rabaseddnsconfig=$($row.ipv6_ra_dns)" 2>$null | Out-Null
        & netsh interface ipv6 set interface ([string]$row.alias) "rabaseddnsconfig=$($row.ipv6_ra_dns)" store=persistent 2>$null | Out-Null
      }
      if ($row.ipv6_net_dhcp -and $if6) {
        Set-NetIPInterface -InterfaceAlias ([string]$row.alias) -AddressFamily IPv6 -Dhcp ([string]$row.ipv6_net_dhcp) -ErrorAction SilentlyContinue
      }
    } catch {}
  }
  Write-Output ('COOLDNS_ERROR ' + $message)
  exit 1
}`

const windowsProxyDisconnectTemplate = windowsAdminCheck + `
$state = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{{STATE}}')) | ConvertFrom-Json
$interfaces = @($state.interfaces)
$failed = @()
foreach ($row in $interfaces) {
  $adapter = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $row.guid } | Select-Object -First 1
  $alias = if ($adapter) { [string]$adapter.Name } else { [string]$row.alias }
  $idx = if ($adapter) { [int]$adapter.ifIndex } else { [int]$row.index }
  $servers = @(([string]$row.dns_servers) -split ',' | Where-Object { $_ })
  if ($row.dhcp -or $servers.Count -eq 0) {
    & netsh interface ipv4 set dnsservers "name=$alias" source=dhcp | Out-Null
    if ($LASTEXITCODE -ne 0) { $failed += $alias }
  } else {
    & netsh interface ipv4 set dnsservers "name=$alias" source=static "address=$($servers[0])" register=primary validate=no | Out-Null
    if ($LASTEXITCODE -ne 0) {
      $failed += $alias
    } else {
      for ($i = 1; $i -lt $servers.Count; $i++) {
        & netsh interface ipv4 add dnsservers "name=$alias" "address=$($servers[$i])" "index=$($i + 1)" validate=no | Out-Null
      }
    }
  }
  $servers6 = @(([string]$row.ipv6_dns_servers) -split ',' | Where-Object { $_ })
  try {
    if ($row.ipv6_dhcp -or $servers6.Count -eq 0) {
      & netsh interface ipv6 set dnsservers "name=$alias" source=dhcp | Out-Null
    } else {
      & netsh interface ipv6 set dnsservers "name=$alias" source=static "address=$($servers6[0])" register=primary validate=no | Out-Null
      for ($i = 1; $i -lt $servers6.Count; $i++) {
        & netsh interface ipv6 add dnsservers "name=$alias" "address=$($servers6[$i])" "index=$($i + 1)" validate=no | Out-Null
      }
    }
  } catch {}
  try {
    $if6 = Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue
    if ($row.ipv6_ra_dns -and $if6) {
      & netsh interface ipv6 set interface $alias "rabaseddnsconfig=$($row.ipv6_ra_dns)" 2>$null | Out-Null
      & netsh interface ipv6 set interface $alias "rabaseddnsconfig=$($row.ipv6_ra_dns)" store=persistent 2>$null | Out-Null
    }
    if ($row.ipv6_net_dhcp -and $if6) {
      Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -Dhcp ([string]$row.ipv6_net_dhcp) -ErrorAction SilentlyContinue
    }
  } catch {}
}
Clear-DnsClientCache
if ($failed.Count -gt 0) {
  Write-Output ('COOLDNS_ERROR Failed to restore DNS on ' + ($failed -join ', '))
  exit 1
}
Write-Output 'COOLDNS_RESULT ok'`

const windowsProxyReapplyTemplate = windowsAdminCheck + `
$ip = '{{IP}}'
$state = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{{STATE}}')) | ConvertFrom-Json
$interfaces = @($state.interfaces)
foreach ($row in $interfaces) {
  $adapter = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $row.guid } | Select-Object -First 1
  if (-not $adapter) { continue }
  if ($adapter.Status.ToString() -ne 'Up') { continue }
  $alias = [string]$adapter.Name
  $v6if = Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue
  if ($v6if) {
    try {
      Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -Dhcp Disabled -PolicyStore PersistentStore -ErrorAction Stop
    } catch {
      Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -Dhcp Disabled -ErrorAction Stop
    }
    $dhcpAfter = [string](Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6).Dhcp
    if ($dhcpAfter -ne 'Disabled') { throw "Failed to disable IPv6 DHCP on interface $alias." }
    & netsh interface ipv6 set interface $alias rabaseddnsconfig=disabled 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to disable router-advertised DNS on interface $alias." }
    & netsh interface ipv6 set interface $alias rabaseddnsconfig=disabled store=persistent 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to save router-advertised DNS setting on interface $alias." }
  }
  & netsh interface ipv4 set dnsservers "name=$alias" source=static "address=$ip" register=primary validate=no | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Failed to set IPv4 DNS on interface $alias." }
  & netsh interface ipv6 set dnsservers "name=$alias" source=static "address=::1" register=primary validate=no | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Failed to set IPv6 DNS on interface $alias." }
  $after = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4).ServerAddresses | Where-Object { $_ })
  $after6 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6).ServerAddresses | Where-Object { $_ })
  if ($after -notcontains $ip) { throw "Failed to set IPv4 DNS on interface $alias." }
  if ($after6 -notcontains '::1') { throw "Failed to set IPv6 DNS on interface $alias." }
  foreach ($server in $after) {
    if ($server -ne $ip) { throw "IPv4 DNS on interface $alias is not the local proxy." }
  }
  foreach ($server in $after6) {
    if ($server -ne '::1') { throw "IPv6 DNS on interface $alias is not loopback." }
  }
}
Clear-DnsClientCache
Write-Output 'COOLDNS_RESULT ok'`

const windowsProxyStopTemplate = windowsAdminCheck + `
$name = '{{SERVICE}}'
try {
  $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status.ToString() -ne 'Stopped') {
    Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 20; $i++) {
      Start-Sleep -Milliseconds 250
      $current = Get-Service -Name $name -ErrorAction SilentlyContinue
      if (-not $current -or $current.Status.ToString() -eq 'Stopped') { break }
    }
    $current = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($current -and $current.Status.ToString() -ne 'Stopped') {
      throw "Could not stop the CoolDNS local DNS proxy service."
    }
  }
  Write-Output 'COOLDNS_RESULT ok'
} catch {
  Write-Output ('COOLDNS_ERROR ' + $_.Exception.Message)
  exit 1
}`

const windowsProxyStartTemplate = windowsAdminCheck + `
$name = '{{SERVICE}}'
try {
  $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status.ToString() -ne 'Running') {
    Start-Service -Name $name
  }
  Write-Output 'COOLDNS_RESULT ok'
} catch {
  Write-Output ('COOLDNS_ERROR ' + $_.Exception.Message)
  exit 1
}`

const windowsProxyInstallTemplate = windowsAdminCheck + `
$name = '{{SERVICE}}'
try {
  $exe = '{{EXE}}'
  $cfg = '{{CONFIG}}'
  $state = '{{STATE}}'
  $bin = '"' + $exe + '" proxy --config "' + $cfg + '" --state "' + $state + '"'
  $existing = Get-Service -Name $name -ErrorAction SilentlyContinue
  if ($existing) {
    if ($existing.Status.ToString() -ne 'Stopped') {
      Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
      for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 250
        $current = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $current -or $current.Status.ToString() -eq 'Stopped') { break }
      }
    }
    & sc.exe delete $name | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
      Start-Sleep -Milliseconds 250
      $check = Get-Service -Name $name -ErrorAction SilentlyContinue
      if (-not $check) { break }
    }
  }
  $portUsers = @()
  $portUsers += @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue)
  $portUsers += @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue)
  if ($portUsers.Count -gt 0) {
    throw 'Port 53 is already in use by another application. Stop AdGuard, YogaDNS or any other local DNS server and run cooldns connect again.'
  }
  New-Service -Name $name -BinaryPathName $bin -DisplayName 'CoolDNS DNS Proxy' -StartupType Automatic | Out-Null
  & sc.exe description $name 'Local DNS over HTTPS proxy for CoolDNS' | Out-Null
  & sc.exe failure $name reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
  & sc.exe failureflag $name 1 | Out-Null
  Start-Service -Name $name
  $svc = $null
  for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 250
    $svc = Get-Service -Name $name
    if ($svc.Status.ToString() -eq 'Running') { break }
    if ($svc.Status.ToString() -eq 'Stopped') { break }
  }
  if (-not $svc -or $svc.Status.ToString() -ne 'Running') {
    $state = if ($svc) { $svc.Status.ToString() } else { 'missing' }
    throw "The CoolDNS proxy service is $state."
  }
  Write-Output 'COOLDNS_RESULT ok'
} catch {
  Write-Output ('COOLDNS_ERROR ' + $_.Exception.Message)
  exit 1
}`

const windowsProxyRemoveTemplate = windowsAdminCheck + `
$name = '{{SERVICE}}'
try {
  $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
  if ($svc) {
    if ($svc.Status.ToString() -ne 'Stopped') {
      Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
      for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 250
        $current = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $current -or $current.Status.ToString() -eq 'Stopped') { break }
      }
    }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060) { throw 'Could not delete the CoolDNS proxy service.' }
    for ($i = 0; $i -lt 20; $i++) {
      Start-Sleep -Milliseconds 250
      $check = Get-Service -Name $name -ErrorAction SilentlyContinue
      if (-not $check) { break }
    }
  }
  Write-Output 'COOLDNS_RESULT ok'
} catch {
  Write-Output ('COOLDNS_ERROR ' + $_.Exception.Message)
  exit 1
}`

const windowsProxyStatusTemplate = `$ErrorActionPreference = 'Stop'
try {
  $svc = Get-Service -Name '{{SERVICE}}' -ErrorAction SilentlyContinue
  $status = if ($svc) { $svc.Status.ToString() } else { 'Missing' }
  Write-Output ('COOLDNS_RESULT ' + ([pscustomobject]@{ status = $status } | ConvertTo-Json -Compress))
} catch {
  Write-Output ('COOLDNS_ERROR ' + $_.Exception.Message)
  exit 1
}`

func windowsProxyConnectScript(ip string) string {
	return strings.ReplaceAll(windowsProxyConnectTemplate, "{{IP}}", quotePowerShellSingle(ip))
}

func windowsProxyDisconnectScript(encodedState string) string {
	return strings.ReplaceAll(windowsProxyDisconnectTemplate, "{{STATE}}", encodedState)
}

func windowsProxyReapplyScript(encodedState, ip string) string {
	script := strings.ReplaceAll(windowsProxyReapplyTemplate, "{{STATE}}", encodedState)
	return strings.ReplaceAll(script, "{{IP}}", quotePowerShellSingle(ip))
}

func windowsProxyInstallScript(exePath, configPath, statePath string) string {
	script := strings.ReplaceAll(windowsProxyInstallTemplate, "{{SERVICE}}", quotePowerShellSingle(localproxy.WindowsServiceName))
	script = strings.ReplaceAll(script, "{{EXE}}", quotePowerShellSingle(exePath))
	script = strings.ReplaceAll(script, "{{CONFIG}}", quotePowerShellSingle(configPath))
	return strings.ReplaceAll(script, "{{STATE}}", quotePowerShellSingle(statePath))
}

func windowsProxyRemoveScript() string {
	return strings.ReplaceAll(windowsProxyRemoveTemplate, "{{SERVICE}}", quotePowerShellSingle(localproxy.WindowsServiceName))
}

func windowsProxyStopScript() string {
	return strings.ReplaceAll(windowsProxyStopTemplate, "{{SERVICE}}", quotePowerShellSingle(localproxy.WindowsServiceName))
}

func windowsProxyStartScript() string {
	return strings.ReplaceAll(windowsProxyStartTemplate, "{{SERVICE}}", quotePowerShellSingle(localproxy.WindowsServiceName))
}

func windowsProxyStatusScript() string {
	return strings.ReplaceAll(windowsProxyStatusTemplate, "{{SERVICE}}", quotePowerShellSingle(localproxy.WindowsServiceName))
}

func (m *Manager) detectWindowsMethod(ctx context.Context) (string, error) {
	out, runErr := m.runPowerShellRaw(ctx, windowsDetectBuildScript)

	if msg, ok := markerValue(out, "COOLDNS_ERROR "); ok && msg != "" {
		return "", fmt.Errorf("could not detect the Windows version: %s", msg)
	}

	if runErr != nil {
		return "", fmt.Errorf("could not detect the Windows version: %w", runErr)
	}

	buildValue, ok := markerValue(out, "COOLDNS_BUILD ")
	if !ok {
		return "", errors.New("could not detect the Windows version; use --method native or --method proxy")
	}

	build, err := strconv.Atoi(strings.TrimSpace(buildValue))
	if err != nil {
		return "", errors.New("could not detect the Windows version; use --method native or --method proxy")
	}

	if build >= windowsBuildForNativeDoH {
		return "native", nil
	}

	return "proxy", nil
}

func (m *Manager) proxyListenAddr() string {
	if strings.TrimSpace(m.ProxyListenAddr) != "" {
		return strings.TrimSpace(m.ProxyListenAddr)
	}

	return localproxy.DefaultListenAddr
}

func proxyListenHost(addr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return ""
	}

	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1"
	}

	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || !ip.IsLoopback() {
		return ""
	}

	return ip.String()
}

func (m *Manager) proxyConfigPath() (string, error) {
	if strings.TrimSpace(m.ProxyConfigPath) != "" {
		return m.ProxyConfigPath, nil
	}

	dir, err := config.Dir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, "proxy.json"), nil
}

func (m *Manager) executablePath() (string, error) {
	if m.Executable != nil {
		return m.Executable()
	}

	return os.Executable()
}

func (m *Manager) checkProxyPort(addr string) error {
	if m.CheckProxyPort != nil {
		return m.CheckProxyPort(addr)
	}

	return defaultCheckProxyPort(addr)
}

func defaultCheckProxyPort(addr string) error {
	addresses := []string{addr}

	if host, port, err := net.SplitHostPort(addr); err == nil && port != "0" {
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil && ip.IsLoopback() {
			addresses = append(addresses, net.JoinHostPort("::1", port))
		}
	}

	for _, address := range addresses {
		pc, err := net.ListenPacket("udp", address)
		if err != nil {
			return fmt.Errorf("could not use %s for the local DNS proxy: %w. Another DNS application (for example AdGuard, YogaDNS or Internet Connection Sharing) may already be using port 53", address, err)
		}

		_ = pc.Close()

		ln, err := net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("could not use %s for the local DNS proxy: %w. Another DNS application (for example AdGuard, YogaDNS or Internet Connection Sharing) may already be using port 53", address, err)
		}

		_ = ln.Close()
	}

	return nil
}

func (m *Manager) probeProxy(ctx context.Context, addr string) error {
	if m.ProbeProxy != nil {
		return m.ProbeProxy(ctx, addr)
	}

	return defaultProbeProxy(ctx, addr)
}

func defaultProbeProxy(ctx context.Context, addr string) error {
	deadline := time.Now().Add(8 * time.Second)
	var lastErr error

	for {
		queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := localproxy.Probe(queryCtx, addr)
		cancel()

		if err == nil {
			return nil
		}

		lastErr = err
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("the local DNS proxy did not answer on %s: %w", addr, lastErr)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func writeProxyConfig(path string, cfg localproxy.Config) error {
	dir := filepath.Dir(path)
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

	tmp, err := os.CreateTemp(dir, "proxy-*.json")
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

func (m *Manager) runWindowsResultScript(ctx context.Context, script, failMessage string) error {
	out, runErr := m.runPowerShellRaw(ctx, script)

	if hasMarker(out, "COOLDNS_ADMIN_REQUIRED") {
		return ErrAdminRequired
	}

	if msg, ok := markerValue(out, "COOLDNS_ERROR "); ok && msg != "" {
		return errors.New(msg)
	}

	if runErr != nil {
		return fmt.Errorf("%s: %w", failMessage, runErr)
	}

	if !hasMarker(out, "COOLDNS_RESULT") {
		return fmt.Errorf("%s: the command returned no result", failMessage)
	}

	return nil
}

func (m *Manager) installWindowsProxyService(ctx context.Context, exePath, configPath, statePath string) error {
	return m.runWindowsResultScript(ctx, windowsProxyInstallScript(exePath, configPath, statePath), "could not install the CoolDNS local DNS proxy service")
}

func (m *Manager) removeWindowsProxyService(ctx context.Context) error {
	return m.runWindowsResultScript(ctx, windowsProxyRemoveScript(), "could not remove the CoolDNS local DNS proxy service")
}

func (m *Manager) stopWindowsProxyService(ctx context.Context) error {
	return m.runWindowsResultScript(ctx, windowsProxyStopScript(), "could not stop the CoolDNS local DNS proxy service")
}

func (m *Manager) startWindowsProxyService(ctx context.Context) error {
	return m.runWindowsResultScript(ctx, windowsProxyStartScript(), "could not start the CoolDNS local DNS proxy service")
}

func (m *Manager) connectWindowsProxy(ctx context.Context, target Target) (*State, error) {
	addr := m.proxyListenAddr()
	listenHost := proxyListenHost(addr)
	if listenHost == "" {
		return nil, fmt.Errorf("the local proxy address %q must use an IPv4 loopback address such as 127.0.0.1", addr)
	}

	if err := m.checkProxyPort(addr); err != nil {
		return nil, err
	}

	configPath, err := m.proxyConfigPath()
	if err != nil {
		return nil, err
	}

	statePath, err := m.statePath()
	if err != nil {
		return nil, err
	}

	cfg := localproxy.Config{
		DoHURL:     target.DoHURL,
		DoHIP:      target.ResolverIP,
		ListenAddr: addr,
	}

	if err := writeProxyConfig(configPath, cfg); err != nil {
		return nil, fmt.Errorf("could not write the proxy configuration: %w", err)
	}

	exePath, err := m.executablePath()
	if err != nil {
		_ = os.Remove(configPath)
		return nil, fmt.Errorf("could not find the cooldns executable: %w", err)
	}

	cleanup := func() {
		_ = m.removeWindowsProxyService(ctx)
		_ = os.Remove(configPath)
	}

	m.progressf("Installing the CoolDNS local DNS proxy service...\n")

	if err := m.installWindowsProxyService(ctx, exePath, configPath, statePath); err != nil {
		cleanup()
		return nil, err
	}

	m.progressf("Checking the local DNS proxy on %s...\n", addr)

	if err := m.probeProxy(ctx, addr); err != nil {
		cleanup()
		return nil, err
	}

	m.progressf("Pointing active network interfaces to %s...\n", listenHost)

	rows, err := m.runPowerShellScriptRows(ctx, windowsProxyConnectScript(listenHost), "could not change Windows DNS settings")
	if err != nil {
		cleanup()
		return nil, err
	}

	state := windowsStateFromRows(rows)
	state.ListenAddr = addr
	return state, nil
}

func (m *Manager) runPowerShellScriptRows(ctx context.Context, script, failMessage string) ([]windowsRow, error) {
	out, runErr := m.runPowerShellRaw(ctx, script)
	return windowsRowsFromScript(out, runErr, failMessage)
}

func (m *Manager) disconnectWindowsProxy(ctx context.Context, state *State) error {
	if err := m.stopWindowsProxyService(ctx); err != nil {
		return err
	}

	payload := windowsDisconnectPayload{
		ResolverIP: state.ResolverIP,
		Interfaces: state.WindowsInterfaces,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	script := windowsProxyDisconnectScript(base64.StdEncoding.EncodeToString(raw))
	out, runErr := m.runPowerShellRaw(ctx, script)

	if hasMarker(out, "COOLDNS_ADMIN_REQUIRED") {
		_ = m.startWindowsProxyService(ctx)
		return ErrAdminRequired
	}

	if msg, ok := markerValue(out, "COOLDNS_ERROR "); ok && msg != "" {
		_ = m.startWindowsProxyService(ctx)
		return errors.New(msg)
	}

	if runErr != nil {
		_ = m.startWindowsProxyService(ctx)
		return fmt.Errorf("could not restore Windows DNS settings: %w", runErr)
	}

	if !hasMarker(out, "COOLDNS_RESULT") {
		_ = m.startWindowsProxyService(ctx)
		return errors.New("could not restore Windows DNS settings: the command returned no result")
	}

	if err := m.removeWindowsProxyService(ctx); err != nil {
		return err
	}

	configPath, err := m.proxyConfigPath()
	if err != nil {
		return err
	}

	if err := os.Remove(configPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not remove %s: %w", configPath, err)
	}

	return nil
}

func (m *Manager) windowsProxyRunning(ctx context.Context) bool {
	out, err := m.runPowerShellRaw(ctx, windowsProxyStatusScript())
	if err != nil {
		return false
	}

	payload, ok := markerValue(out, "COOLDNS_RESULT ")
	if !ok {
		return false
	}

	var result struct {
		Status string `json:"status"`
	}

	if err := json.Unmarshal([]byte(payload), &result); err != nil {
		return false
	}

	return strings.EqualFold(strings.TrimSpace(result.Status), "Running")
}
