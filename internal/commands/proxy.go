package commands

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/cooldns/cooldns-cli/internal/config"
	"github.com/cooldns/cooldns-cli/internal/localproxy"
	"github.com/cooldns/cooldns-cli/internal/systemdns"
)

func (a *App) runProxy(ctx context.Context, global globals, args []string) int {
	pos, values, err := parseFlags(args, map[string]flagSpec{
		"config": {},
		"state":  {},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 0 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[0]))
	}

	path := strings.TrimSpace(values["config"])
	if path == "" {
		dir, err := config.Dir()
		if err != nil {
			return a.fail(err)
		}

		path = filepath.Join(dir, "proxy.json")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return a.fail(fmt.Errorf("could not read the proxy configuration: %w", err))
	}

	var cfg localproxy.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return a.fail(fmt.Errorf("could not parse the proxy configuration: %w", err))
	}

	logger := log.New(a.Err, "", log.LstdFlags)
	server, err := localproxy.NewServer(cfg, logger)
	if err != nil {
		return a.fail(err)
	}

	if localproxy.IsWindowsService() {
		statePath := strings.TrimSpace(values["state"])
		run := func(runCtx context.Context) error {
			if statePath != "" {
				go systemdns.RunWindowsProxyGuard(runCtx, statePath, server.ListenAddr(), logger.Printf)
			}
			return server.Run(runCtx)
		}

		if err := localproxy.RunWindowsService(localproxy.WindowsServiceName, run); err != nil {
			return a.fail(err)
		}

		return 0
	}

	fmt.Fprintf(a.Out, "Starting CoolDNS local DNS proxy on %s\n", server.ListenAddr())

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()

	if err := server.Run(ctx); err != nil {
		return a.fail(err)
	}

	return 0
}
