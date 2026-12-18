# CoolDNS CLI

Command-line client and MCP server for CoolDNS DNS filtering profiles.

One small Go binary, `cooldns`, with an `mcp` subcommand that speaks the Model Context Protocol over stdio.

Access is currently in an admin-only beta on the CoolDNS API. Other accounts get a clear refusal until access is opened to every signed-in customer.

## Install

Download the archive for your platform from the GitHub Releases page and put `cooldns` on your `PATH`.

Or build from source with Go 1.25 or newer:

```sh
go install github.com/wanasma/cooldns-cli@latest
```

## Sign in

### Browser login

```sh
cooldns login
```

The command prints a link and a short code, opens the link in your browser (use `--no-browser` to skip that), and waits while you approve the sign-in in the portal. On the approval screen choose Read only or Read and write. The token is stored at `~/.config/cooldns/config.json` with mode 0600 (on macOS: `~/Library/Application Support/cooldns/config.json`; `COOLDNS_CONFIG_DIR` overrides the directory).

The approval page is at `https://app.cooldns.one/device`. It works with email, Google and two factor accounts because approval happens in the browser session you already have.

### Personal access token

Create a token in My account under "CLI and API tokens", then either paste it with:

```sh
cooldns login --token <token>
```

or pass it through the environment for scripts, CI and MCP:

```sh
export COOLDNS_TOKEN=<token>
```

Tokens expire 30 days after creation. A read-only token can view profiles, logs and test domains. A read and write token can also change custom rules and blocklists.

```sh
cooldns logout      # revokes the token and clears the stored copy
cooldns whoami      # shows the signed-in account
```

## Commands

A profile selector is the profile id, the 6-character DNS id or the profile name. It can be omitted when the account has one profile. `COOLDNS_PROFILE` sets the default and `--profile` overrides it for one command. Add `--json` to any command for machine-readable output.

```sh
cooldns profiles                                  # list profiles
cooldns profiles show Home                        # one profile
cooldns setup Home                                # DoH URL, DoT hostname, iOS profile, portal link
cooldns test ads.example.com --profile Home       # resolve through this profile's DoH endpoint
cooldns logs Home --action blocked --limit 20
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

### Rule edits

`rules add`, `rules allow` and `rules remove` read the profile, change the rules text and send the whole string back. Edits made in the portal at the same moment can be overwritten; this is last-write-wins. A read-only token gets a clear refusal.

## MCP server

The primary MCP path is the hosted Streamable HTTP endpoint at `https://mcp.cooldns.one/mcp` (with `https://api.cooldns.one/api/v1/mcp` kept as a compatibility alias). It needs no CLI install. OAuth-capable clients use browser sign-in and no API key:

```sh
claude mcp add --transport http --scope user cooldns https://mcp.cooldns.one/mcp
```

Run `/mcp` in Claude Code and choose Authenticate. Claude web and desktop, ChatGPT (supported workspaces), Codex, Gemini CLI, VS Code, Cursor and other remote MCP clients can use the same URL with OAuth. The server supports Dynamic Client Registration and Client ID Metadata Documents.

Clients that only accept an Authorization header can create a read or read and write token in My account under "AI Agent and MCP":

```sh
claude mcp add --transport http cooldns https://mcp.cooldns.one/mcp \
  --header "Authorization: Bearer YOUR_TOKEN"
```

Read tokens get the 8 read tools. Read and write tokens also get `add_rule`, `remove_rule` and `set_blocklist`, and every write tool requires `confirm: true`. MCP access is currently in an admin-only beta. The public setup guide is at https://cooldns.one/mcp/install.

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

Every write tool requires `confirm: true` in its arguments. Without it the server returns an error and does not call the API. A read-only token is rejected by the API as the final guard.

## Configuration

Config file: `$COOLDNS_CONFIG_DIR/config.json`, or the usual user config directory under `cooldns/config.json`. It holds the token, the API base URL and an optional default profile, with mode 0600.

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
