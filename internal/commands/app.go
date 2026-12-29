package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cooldns/cooldns-cli/internal/api"
	"github.com/cooldns/cooldns-cli/internal/config"
	"github.com/cooldns/cooldns-cli/internal/service"
)

type App struct {
	In      io.Reader
	Out     io.Writer
	Err     io.Writer
	Version string
}

func (a *App) ensureStreams() {
	if a.In == nil {
		a.In = os.Stdin
	}

	if a.Out == nil {
		a.Out = os.Stdout
	}

	if a.Err == nil {
		a.Err = os.Stderr
	}
}

func (a *App) Run(ctx context.Context, args []string) int {
	a.ensureStreams()

	global, rest, err := extractGlobals(args)
	if err != nil {
		return a.fail(err)
	}

	if global.ShowVersion {
		fmt.Fprintf(a.Out, "cooldns %s\n", a.Version)
		return 0
	}

	if len(rest) == 0 || rest[0] == "help" || rest[0] == "--help" || rest[0] == "-h" {
		a.printUsage()
		return 0
	}

	for _, arg := range rest[1:] {
		if arg == "--help" || arg == "-h" {
			a.printUsage()
			return 0
		}
	}

	command := rest[0]
	commandArgs := rest[1:]

	switch command {
	case "version":
		fmt.Fprintf(a.Out, "cooldns %s\n", a.Version)
		return 0
	case "login":
		return a.runLogin(ctx, global, commandArgs)
	case "logout":
		return a.runLogout(ctx, global)
	case "whoami":
		return a.runWhoami(ctx, global)
	case "profiles":
		return a.runProfiles(ctx, global, commandArgs)
	case "setup":
		return a.runSetup(ctx, global, commandArgs)
	case "connect":
		return a.runConnect(ctx, global, commandArgs)
	case "disconnect":
		return a.runDisconnect(ctx, global, commandArgs)
	case "dns-status":
		return a.runDNSStatus(ctx, global, commandArgs)
	case "proxy":
		return a.runProxy(ctx, global, commandArgs)
	case "test":
		return a.runTest(ctx, global, commandArgs)
	case "logs":
		return a.runLogs(ctx, global, commandArgs)
	case "block-reasons":
		return a.runBlockReasons(ctx, global, commandArgs)
	case "top-domains":
		return a.runTopDomains(ctx, global, commandArgs)
	case "rules":
		return a.runRules(ctx, global, commandArgs)
	case "blocklists":
		return a.runBlocklists(ctx, global, commandArgs)
	case "benchmark":
		return a.runBenchmark(ctx, global, commandArgs)
	case "mcp":
		return a.runMCP(ctx, global, commandArgs)
	default:
		fmt.Fprintf(a.Err, "Error: unknown command %q\n\n", command)
		a.printUsage()
		return 1
	}
}

func (a *App) printUsage() {
	fmt.Fprint(a.Out, `CoolDNS CLI

Usage:
  cooldns login [--no-browser] [--token <pat>]   Sign in with the browser or a personal access token
  cooldns logout                                 Sign out and clear the stored token
  cooldns whoami                                 Show the signed-in account
  cooldns profiles [list]                        List profiles
  cooldns profiles show [profile]                Show one profile
  cooldns setup [profile]                        Print DNS endpoints and setup URLs
  cooldns connect [profile] [--method auto] [--yes]
                                                Set this device to use the profile DNS (DoH or DoT)
  cooldns disconnect [--yes]                    Restore the DNS settings saved by connect
  cooldns dns-status                            Show the managed profile and current system DNS
  cooldns proxy [--config <path>]               Run the local DNS over HTTPS proxy (used by Windows 10)
  cooldns test <domain> [--type A] [--profile]   Test a domain through the profile DoH endpoint
  cooldns logs [profile] [--action] [--search] [--limit]
  cooldns logs clear [profile] [--yes]         Delete stored query logs and block reason totals
  cooldns block-reasons [profile]
  cooldns top-domains [profile]
  cooldns rules [profile]                        Show custom rules and allowlist
  cooldns rules add [profile] <rule>             Add a custom block rule
  cooldns rules allow [profile] <domain>         Add a domain to the allowlist
  cooldns rules remove [profile] <line> [--allowlist]
  cooldns blocklists [profile]                   List the catalog and enabled state
  cooldns blocklists enable <profile> <slug|id>
  cooldns blocklists disable <profile> <slug|id>
  cooldns benchmark [profile] [--count 10]       Measure DoH and DoT latency
  cooldns mcp [--allow-write]                    Run the MCP server over stdio

Global flags:
  --json              Print machine readable JSON
  --profile <name>    Profile selector (name, dns id or id)
  --token <pat>       Use this token for one command (or COOLDNS_TOKEN)
  --api-url <url>     Override the API base (or COOLDNS_API_URL)

Profile selectors accept the profile id, the 6-character dns id or the profile name.
When the account has one profile it can be omitted. COOLDNS_PROFILE sets the default.
`)
}

func (a *App) fail(err error) int {
	fmt.Fprintln(a.Err, "Error: "+service.FriendlyError(err))
	return 1
}

func (a *App) loadClient(global globals) (*api.Client, config.Config, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, cfg, err
	}

	apiURL := cfg.APIURL
	if global.APIURL != "" {
		apiURL = global.APIURL
	}

	token := cfg.Token
	if global.Token != "" {
		token = global.Token
	}

	return api.New(apiURL, token, a.Version), cfg, nil
}

func requireToken(client *api.Client) error {
	if client.Token == "" {
		return errors.New("not signed in. Run cooldns login or set COOLDNS_TOKEN")
	}

	return nil
}

func selectorFor(global globals, cfg config.Config, positional string) string {
	if positional != "" {
		return positional
	}

	if global.Profile != "" {
		return global.Profile
	}

	return cfg.DefaultProfile
}

func (a *App) serviceFor(client *api.Client) *service.Service {
	return service.New(client, a.Version)
}
