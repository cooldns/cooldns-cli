package commands

import (
	"context"
	"fmt"
	"strconv"

	"github.com/cooldns/cooldns-cli/internal/mcp"
	"github.com/cooldns/cooldns-cli/internal/service"
)

func (a *App) runRules(ctx context.Context, global globals, args []string) int {
	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	svc := a.serviceFor(client)
	action := "list"
	rest := args

	if len(args) > 0 {
		switch args[0] {
		case "list", "add", "allow", "remove":
			action = args[0]
			rest = args[1:]
		}
	}

	if action == "list" {
		if len(rest) > 1 {
			return a.fail(fmt.Errorf("unexpected argument %q", rest[1]))
		}

		selector := ""
		if len(rest) == 1 {
			selector = rest[0]
		}

		custom, allow, profile, err := svc.Rules(ctx, selectorFor(global, cfg, selector))
		if err != nil {
			return a.fail(err)
		}

		if global.JSON {
			writeJSON(a.Out, map[string]any{
				"profile_id":   profile.ID,
				"dns_id":       profile.DNSID,
				"custom_rules": custom,
				"allowlist":    allow,
			})
			return 0
		}

		fmt.Fprintf(a.Out, "Profile: %s (%s)\n\n", profile.Name, profile.DNSID)
		fmt.Fprintln(a.Out, "Custom rules:")
		printBlock(a.Out, custom)
		fmt.Fprintln(a.Out, "\nAllowlist:")
		printBlock(a.Out, allow)
		return 0
	}

	specs := map[string]flagSpec{}
	if action == "remove" {
		specs["allowlist"] = flagSpec{Bool: true}
	}

	pos, values, err := parseFlags(rest, specs)
	if err != nil {
		return a.fail(err)
	}

	selector := ""
	value := ""

	switch len(pos) {
	case 1:
		value = pos[0]
	case 2:
		selector = pos[0]
		value = pos[1]
	default:
		return a.fail(fmt.Errorf("usage: cooldns rules %s [profile] <rule>", action))
	}

	selection := selectorFor(global, cfg, selector)

	var result *service.RuleResult

	switch action {
	case "add":
		result, err = svc.AddRule(ctx, selection, "block", value)
	case "allow":
		result, err = svc.AddRule(ctx, selection, "allow", value)
	case "remove":
		result, err = svc.RemoveRule(ctx, selection, value, flagBool(values, "allowlist"))
	}

	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, result)
		return 0
	}

	fmt.Fprintln(a.Out, result.Message)
	return 0
}

func (a *App) runBlocklists(ctx context.Context, global globals, args []string) int {
	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	svc := a.serviceFor(client)

	if len(args) > 0 && (args[0] == "enable" || args[0] == "disable") {
		action := args[0]
		pos, _, err := parseFlags(args[1:], map[string]flagSpec{})
		if err != nil {
			return a.fail(err)
		}

		selector := ""
		target := ""

		switch len(pos) {
		case 1:
			target = pos[0]
		case 2:
			selector = pos[0]
			target = pos[1]
		default:
			return a.fail(fmt.Errorf("usage: cooldns blocklists %s [profile] <slug|id>", action))
		}

		result, err := svc.SetBlocklist(ctx, selectorFor(global, cfg, selector), target, action == "enable")
		if err != nil {
			return a.fail(err)
		}

		if global.JSON {
			writeJSON(a.Out, result)
			return 0
		}

		fmt.Fprintln(a.Out, result.Message)
		return 0
	}

	selector := ""
	rest := args

	if len(args) > 0 && args[0] == "list" {
		rest = args[1:]
	}

	if len(rest) > 1 {
		return a.fail(fmt.Errorf("unexpected argument %q", rest[1]))
	}

	if len(rest) == 1 {
		selector = rest[0]
	}

	catalog, err := svc.ListBlocklists(ctx, selectorFor(global, cfg, selector))
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, catalog)
		return 0
	}

	if catalog.Profile != nil {
		fmt.Fprintf(a.Out, "Blocklists for %s (%s)\n", catalog.Profile.Name, catalog.Profile.DNSID)
	}

	table := newTable(a.Out)

	if catalog.Profile != nil {
		fmt.Fprintln(table, "ID\tSLUG\tNAME\tCATEGORY\tENTRIES\tENABLED")
	} else {
		fmt.Fprintln(table, "ID\tSLUG\tNAME\tCATEGORY\tENTRIES")
	}

	for _, item := range catalog.Blocklists {
		if catalog.Profile != nil {
			fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%d\t%s\n",
				item.ID, item.Slug, item.Name, item.Category, item.Entries, yesNo(item.Enabled))
		} else {
			fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%d\n",
				item.ID, item.Slug, item.Name, item.Category, item.Entries)
		}
	}

	_ = table.Flush()
	return 0
}

func (a *App) runBenchmark(ctx context.Context, global globals, args []string) int {
	pos, values, err := parseFlags(args, map[string]flagSpec{
		"count": {Default: "10", HasDefault: true},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 1 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[1]))
	}

	count, err := strconv.Atoi(values["count"])
	if err != nil || count < 1 {
		return a.fail(fmt.Errorf("--count must be a positive number"))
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

	profile, results, err := a.serviceFor(client).Benchmark(ctx, selectorFor(global, cfg, selector), count)
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, map[string]any{
			"profile_id": profile.ID,
			"dns_id":     profile.DNSID,
			"name":       profile.Name,
			"domain":     "example.com",
			"results":    results,
		})
		return 0
	}

	fmt.Fprintf(a.Out, "Benchmark %s (%s) for example.com, %d queries\n\n", profile.Name, profile.DNSID, count)
	table := newTable(a.Out)
	fmt.Fprintln(table, "PROTOCOL\tSUCCESS\tMIN\tAVG\tP50\tP95")

	for _, result := range results {
		fmt.Fprintf(table, "%s\t%d/%d\t%.2f ms\t%.2f ms\t%.2f ms\t%.2f ms\n",
			result.Protocol,
			result.Success,
			result.Count,
			result.MinMS,
			result.AvgMS,
			result.P50MS,
			result.P95MS,
		)
	}

	_ = table.Flush()

	for _, result := range results {
		if result.Error != "" {
			fmt.Fprintf(a.Err, "%s error: %s\n", result.Protocol, result.Error)
		}
	}

	return 0
}

func (a *App) runMCP(ctx context.Context, global globals, args []string) int {
	pos, values, err := parseFlags(args, map[string]flagSpec{
		"allow-write": {Bool: true},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 0 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[0]))
	}

	client, _, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	if _, err := client.Me(ctx); err != nil {
		return a.fail(err)
	}

	svc := a.serviceFor(client)

	if err := mcp.Serve(ctx, a.In, a.Out, svc, mcp.Options{
		AllowWrite: flagBool(values, "allow-write"),
		Version:    a.Version,
	}); err != nil {
		return a.fail(err)
	}

	return 0
}

func printBlock(out interface{ Write([]byte) (int, error) }, text string) {
	trimmed := text
	written := false

	for _, line := range splitStringLines(trimmed) {
		if len(line) == 0 {
			continue
		}

		fmt.Fprintln(out, line)
		written = true
	}

	if !written {
		fmt.Fprintln(out, "  (none)")
	}
}

func splitStringLines(text string) []string {
	if text == "" {
		return nil
	}

	lines := []string{}
	current := ""

	for _, ch := range text {
		if ch == '\n' {
			lines = append(lines, current)
			current = ""
			continue
		}

		if ch != '\r' {
			current += string(ch)
		}
	}

	lines = append(lines, current)
	return lines
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}

	return "no"
}
