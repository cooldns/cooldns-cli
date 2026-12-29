# CoolDNS CLI

Command-line client and MCP server for CoolDNS DNS filtering profiles.

One small Go binary, `cooldns`, with an `mcp` subcommand that speaks the Model Context Protocol over stdio.

Access is open to every signed-in registered CoolDNS account. Guests and the internal system account are excluded.

## Install

Download the archive for your platform from the GitHub Releases page and put `cooldns` on your `PATH`.

Or build from source with Go 1.25 or newer:

```sh
go install github.com/cooldns/cooldns-cli@latest
```

## Sign in

### Browser login

```sh
cooldns login
```

The command prints a link and a short code, opens the link in your browser (use `--no-browser` to skip that), and waits while you approve the sign-in in the portal. On the approval screen choose Read only or Read and write. The token is stored at `~/.config/cooldns/config.json` with mode 0600 (on macOS: `~/Library/Application Support/cooldns/config.json`; `COOLDNS_CONFIG_DIR` overrides the directory).

The approval page is at `https://app.cooldns.one/device`. It works with email, Google and two factor accounts because approval happens in the browser session you already have.

### Personal access token

Create a token in My account under "MCP and CLI", then either paste it with:

```sh
cooldns login --token <token>
```

or pass it through the environment for scripts, CI and MCP:

```sh
export COOLDNS_TOKEN=<token>
```

Tokens created by `cooldns login` stay active until you revoke them. Personal access tokens expire according to the expiry you choose in the portal. A read-only token can view profiles, logs and test domains. A read and write token can also change custom rules and blocklists.

```sh
cooldns logout      # revokes the token and clears the stored copy
cooldns whoami      # shows the signed-in account
```

## Commands

A profile selector is the profile id, the 6-character DNS id or the profile name. It can be omitted when the account has one profile. `COOLDNS_PROFILE` sets the default and `--profile` overrides it for one command. Add `--json` to any command for machine-readable output.

```sh
cooldns profiles                                  # list profiles
cooldns profiles show Home                        # one profile
cooldns setup Home                                # DoH URL, DoT hostname, resolver IP, iOS profile, portal link
cooldns connect Home                              # set this computer's system DNS to the profile
cooldns connect Home --method proxy               # force the Windows local DNS proxy mode
cooldns dns-status                                # show whether the CLI connection is active
cooldns disconnect                                # restore the previous system DNS
cooldns test ads.example.com --profile Home       # resolve through this profile's DoH endpoint
cooldns logs Home --action blocked --limit 20
cooldns logs clear Home --yes                 # delete stored query logs and block reason totals
cooldns block-reasons Home
cooldns top-domains Home
cooldns rules Home                                # custom rules and allowlist
cooldns rules add Home ads.example.com            # adds ||ads.example.com^
cooldns rules allow Home safe.example.com         # adds to the allowlist
cooldns rules remove Home "||ads.example.com^"
cooldns rules remove Home safe.example.com --allowlist
cooldns blocklists Home                           # catalog with enabled marks
cooldns blocklists enable Home hagezi-pro
cooldns blocklists disable Home hagezi-pro
cooldns benchmark Home --count 10                 # DoH and DoT latency for example.com
```

### How `test` works

`cooldns test` sends a real DNS query over HTTPS directly to the profile's DoH URL from your machine. The answer `0.0.0.0` for A or `::` for AAAA means blocked. Otherwise the answer is allowed and the addresses are printed.

When the query is blocked and query logging is on, the CLI polls the logs endpoint for up to 15 seconds (the engine flushes logs every 10 seconds) and prints the block reason and the blocklist name. If query logging is off, the block reason is not available; the CLI says so.

For query types other than A and AAAA the engine answers a blocked query with NXDOMAIN, which looks the same as a real NXDOMAIN. A is the reliable test. Queries sent by `test` and `benchmark` count against your normal per-IP and per-profile rate limits.

### Connect this device

`cooldns connect <profile>` sets the computer's system DNS to the chosen profile, using DNS over HTTPS or DNS over TLS (never plain DNS). It prints the resolver IP, DoH URL and DoT hostname, asks for confirmation, and `--yes` skips the prompt. `cooldns connect` on a machine that is already connected first removes the previous CoolDNS setup, then applies the new one.

The CLI saves what it changed in `system-dns.json` next to the config file so `cooldns disconnect` can restore the previous DNS servers. `cooldns dns-status` (or `cooldns dns-status --json`) shows the saved connection, the current DNS servers and installed CoolDNS profiles. On Windows, `--method auto` is the default: Windows 11 22H2 or later uses native DoH, and older Windows versions use the local DNS proxy. Use `--method native` or `--method proxy` to force a mode.

Platform support:

- **Windows 11 (22H2 or later)**: run from an Administrator terminal (PowerShell or Windows Terminal). The CLI sets the resolver IP on active physical adapters, registers the per-profile DoH template with Windows, enables automatic DoH on each adapter and flushes the DNS cache. It refuses to run without Administrator rights and shows how to reopen the terminal elevated.
- **Windows 10 (and Windows 11 21H2)**: the CLI installs a Windows service named `CoolDNSProxy` that listens on `127.0.0.1:53` and `[::1]:53` (UDP and TCP) and forwards every DNS query over HTTPS to the profile's DoH endpoint. Active adapters get IPv4 DNS `127.0.0.1` and IPv6 DNS `::1`. While connected, the CLI disables IPv6 DHCP and router-advertised DNS on those adapters so Windows cannot overwrite `::1` with the router's IPv6 DNS after a reconnect or reboot; `cooldns disconnect` restores those settings. The service starts automatically at boot, checks the saved adapter DNS every two seconds, and re-applies `127.0.0.1` and `::1` if Windows or the router changes them; the check uses the saved connection state passed with `--state`. The service is configured to restart on failure and has no plain DNS fallback when the upstream is unavailable (it returns SERVFAIL). The DoH hostname is reached through the resolver IP from the API, so the proxy does not depend on the system resolver while it is active. Stop other local DNS applications such as AdGuard or YogaDNS first: port 53 must be free. Run `cooldns connect` from an Administrator terminal. `cooldns disconnect` restores the previous IPv4 and IPv6 DNS servers and removes the service. `cooldns dns-status` checks both IPv4 and IPv6 and reports not connected when a non-loopback IPv6 DNS server is still present.
- **macOS**: the CLI downloads the encrypted DNS configuration profile from the API and opens it in System Settings (Privacy and Security, Profiles). Approve the profile there; the CLI polls until it is installed, then saves the connection. `cooldns disconnect` removes the profile and asks for your administrator password. A browser may have its own DNS over HTTPS setting that still needs to be set separately.
- **Linux**: systemd-resolved only. The CLI writes `/etc/systemd/resolved.conf.d/cooldns.conf` with `DNS=<resolver>#<DoT host>`, `DNSOverTLS=yes` and `Domains=~.`, then restarts systemd-resolved. It needs `sudo` and stops with a clear message when systemd-resolved is not active. `cooldns disconnect` restores the previous drop-in file (or removes it) and restarts the service.

The Windows proxy service runs `cooldns proxy --config <path> --state <path>`. You can run `cooldns proxy --config <path>` in the foreground for debugging; the proxy configuration is stored in `proxy.json` next to the config file with mode 0600 and contains no account token.

The CLI cannot change DNS on phones, routers or other machines, and it does not bypass browser-level settings such as Secure DNS in Chrome, Edge or Firefox. Use the portal Setup tab for those devices.

### Rule edits

`rules add`, `rules allow` and `rules remove` read the profile, change the rules text and send the whole string back. Edits made in the portal at the same moment can be overwritten; this is last-write-wins. A read-only token gets a clear refusal.

## MCP server

The primary MCP path is the hosted Streamable HTTP endpoint at `https://mcp.cooldns.one/mcp` (with `https://api.cooldns.one/api/v1/mcp` kept as a compatibility alias). It needs no CLI install. OAuth-capable clients use browser sign-in and no API key:

```sh
claude mcp add --transport http --scope user cooldns https://mcp.cooldns.one/mcp
```

Run `/mcp` in Claude Code and choose Authenticate. Claude web and desktop, ChatGPT (supported workspaces), Codex, Gemini CLI, VS Code, Cursor and other remote MCP clients can use the same URL with OAuth. The server supports Dynamic Client Registration and Client ID Metadata Documents.

Clients that only accept an Authorization header can create a read or read and write token in My account under "MCP and CLI":

```sh
claude mcp add --transport http cooldns https://mcp.cooldns.one/mcp \
  --header "Authorization: Bearer YOUR_TOKEN"
```

Read tokens get the 8 read tools. Read and write tokens also get `add_rule`, `remove_rule`, `set_blocklist`, `set_parental` and `clear_logs`, and every write tool requires `confirm: true`. The public setup guide is at https://cooldns.one/mcp/install.

### Local stdio server (optional)

`cooldns mcp` runs a local stdio MCP server built on the same API client. It reads the token from `COOLDNS_TOKEN` or the config file written by `cooldns login`. All logging goes to stderr, so stdout carries only protocol messages. This is useful when you have the CLI installed and want a local process instead of the hosted endpoint.

```sh
# Claude Code (read only)
claude mcp add cooldns -e COOLDNS_TOKEN=<read-token> -- cooldns mcp

# Claude Code with write tools enabled (use a read and write token)
claude mcp add cooldns-write -e COOLDNS_TOKEN=<write-token> -- cooldns mcp --allow-write
```

Read-only tools are always listed:

- `list_profiles`
- `get_profile`
- `get_setup`
- `test_domain`
- `get_logs`
- `get_block_reasons`
- `get_top_domains`
- `list_blocklists`

Write tools are only listed with `--allow-write`:

- `add_rule` (`block` or `allow`)
- `remove_rule`
- `set_blocklist`
- `set_parental` (parental apps and recreation windows)
- `clear_logs` (delete query logs and block reason totals without resetting monthly usage)

Every write tool requires `confirm: true` in its arguments. Without it the server returns an error and does not call the API. A read-only token is rejected by the API as the final guard.

## Configuration

Config file: `$COOLDNS_CONFIG_DIR/config.json`, or the usual user config directory under `cooldns/config.json`. It holds the token, the API base URL and an optional default profile, with mode 0600. The saved system DNS connection lives in `system-dns.json` in the same directory, also mode 0600. Proxy mode also writes `proxy.json` there for the Windows service.

Environment variables:

- `COOLDNS_TOKEN` overrides the stored token.
- `COOLDNS_API_URL` overrides the API base URL (default `https://api.cooldns.one/api/v1`).
- `COOLDNS_PROFILE` sets the default profile selector.
- `COOLDNS_CONFIG_DIR` overrides the config directory.
- `COOLDNS_PORTAL_URL` overrides `https://app.cooldns.one` for the link printed by `setup`.

Every request sends `User-Agent: cooldns-cli/<version>` and `X-Cooldns-Client: cli`.

## Development

```sh
go test ./...
go vet ./...
go build -o cooldns .
```

Tagging `v*` runs GoReleaser through GitHub Actions and publishes macOS, Linux and Windows binaries for amd64 and arm64 with checksums.

Never commit tokens, API keys or real account details to this repository.
