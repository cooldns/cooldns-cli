package commands

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/cooldns/cooldns-cli/internal/api"
	"github.com/cooldns/cooldns-cli/internal/service"
)

func (a *App) runProfiles(ctx context.Context, global globals, args []string) int {
	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	svc := a.serviceFor(client)

	if len(args) > 0 && args[0] == "show" {
		selector := ""
		if len(args) > 1 {
			selector = args[1]
		}
		if len(args) > 2 {
			return a.fail(fmt.Errorf("unexpected argument %q", args[2]))
		}

		profile, err := svc.GetProfile(ctx, selectorFor(global, cfg, selector))
		if err != nil {
			return a.fail(err)
		}

		if global.JSON {
			writeJSON(a.Out, profile)
			return 0
		}

		fmt.Fprintf(a.Out, "Name: %s\n", profile.Name)
		fmt.Fprintf(a.Out, "ID: %s\n", profile.ID)
		fmt.Fprintf(a.Out, "DNS ID: %s\n", profile.DNSID)
		fmt.Fprintf(a.Out, "Plan: %s\n", dash(profile.Plan))
		fmt.Fprintf(a.Out, "Region: %s\n", dash(profile.RegionLabel))
		fmt.Fprintf(a.Out, "Query logging: %s\n", onOff(profile.QueryLogging))
		fmt.Fprintf(a.Out, "YouTube ad rerouting: %s\n", onOff(profile.YouTubeAdReroute))
		fmt.Fprintf(a.Out, "Usage: %s\n", usageText(profile.Usage))
		fmt.Fprintf(a.Out, "DoH URL: %s\n", dash(profile.DNS.DohURL))
		fmt.Fprintf(a.Out, "DoT hostname: %s\n", dash(profile.DNS.DotHostname))
		return 0
	}

	if len(args) > 0 && args[0] != "list" {
		return a.fail(fmt.Errorf("unknown profiles subcommand %q; use list or show", args[0]))
	}

	profiles, err := client.Profiles(ctx)
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, profiles)
		return 0
	}

	table := newTable(a.Out)
	fmt.Fprintln(table, "DNS ID\tNAME\tREGION\tLOGGING\tUSAGE")

	for _, profile := range profiles {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n",
			profile.DNSID,
			profile.Name,
			profile.Region,
			onOff(profile.QueryLogging),
			usageText(profile.Usage),
		)
	}

	_ = table.Flush()
	return 0
}

func (a *App) runSetup(ctx context.Context, global globals, args []string) int {
	if len(args) > 1 {
		return a.fail(fmt.Errorf("unexpected argument %q", args[1]))
	}

	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	selector := ""
	if len(args) == 1 {
		selector = args[0]
	}

	setup, err := a.serviceFor(client).Setup(ctx, selectorFor(global, cfg, selector))
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, setup)
		return 0
	}

	fmt.Fprintf(a.Out, "Profile: %s (%s)\n", setup.Name, setup.DNSID)
	fmt.Fprintf(a.Out, "Region: %s\n", dash(setup.Region))
	fmt.Fprintf(a.Out, "Resolver IP: %s\n", dash(setup.ResolverIP))
	fmt.Fprintf(a.Out, "DoH URL: %s\n", setup.DoHURL)
	fmt.Fprintf(a.Out, "DoT hostname: %s\n", dash(setup.DoTHostname))
	fmt.Fprintf(a.Out, "iOS profile: %s\n", setup.MobileConfigURL)
	fmt.Fprintf(a.Out, "Portal setup: %s\n", setup.PortalURL)
	fmt.Fprintf(a.Out, "Connect this device: cooldns connect %s\n", setup.DNSID)
	return 0
}

func (a *App) runTest(ctx context.Context, global globals, args []string) int {
	pos, values, err := parseFlags(args, map[string]flagSpec{
		"type": {Default: "A", HasDefault: true},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) != 1 {
		return a.fail(fmt.Errorf("usage: cooldns test <domain> [--type A]"))
	}

	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	result, err := a.serviceFor(client).TestDomain(ctx, selectorFor(global, cfg, ""), pos[0], values["type"])
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, result)
		return 0
	}

	fmt.Fprintf(a.Out, "Profile: %s (%s)\n", result.ProfileName, result.DNSID)
	fmt.Fprintf(a.Out, "Domain: %s (%s)\n", result.Domain, result.Qtype)
	fmt.Fprintf(a.Out, "Result: %s\n", result.Action)

	if result.Blocklist != "" {
		fmt.Fprintf(a.Out, "Reason: %s (%s)\n", result.Blocklist, service.ReasonLabel(result.Reason))
	} else if result.Reason != "" {
		fmt.Fprintf(a.Out, "Reason: %s\n", service.ReasonLabel(result.Reason))
	}

	if len(result.Answers) > 0 {
		fmt.Fprintf(a.Out, "Answers: %s\n", joinAnswers(result.Answers))
	}

	fmt.Fprintf(a.Out, "Latency: %.2f ms\n", result.LatencyMS)

	if result.ReasonNote != "" {
		fmt.Fprintf(a.Out, "Note: %s\n", result.ReasonNote)
	}

	return 0
}

func (a *App) runLogs(ctx context.Context, global globals, args []string) int {
	if len(args) > 0 && args[0] == "clear" {
		return a.runClearLogs(ctx, global, args[1:])
	}

	pos, values, err := parseFlags(args, map[string]flagSpec{
		"action": {},
		"search": {},
		"limit":  {Default: "100", HasDefault: true},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 1 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[1]))
	}

	action := values["action"]
	if action != "" && action != "blocked" && action != "allowed" {
		return a.fail(fmt.Errorf("--action must be blocked or allowed"))
	}

	limit, err := strconv.Atoi(values["limit"])
	if err != nil || limit < 1 {
		return a.fail(fmt.Errorf("--limit must be a positive number"))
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

	svc := a.serviceFor(client)
	profile, err := svc.ResolveProfile(ctx, selectorFor(global, cfg, selector))
	if err != nil {
		return a.fail(err)
	}

	logs, err := client.Logs(ctx, profile.ID, action, values["search"], limit)
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, logs)
		return 0
	}

	if !logs.LoggingEnabled {
		fmt.Fprintln(a.Out, "Query logging is off for this profile; detailed logs are not stored.")
	}

	if len(logs.Data) == 0 {
		fmt.Fprintln(a.Out, "No log rows.")
		return 0
	}

	table := newTable(a.Out)
	fmt.Fprintln(table, "TIME\tACTION\tDOMAIN\tQTYPE\tREASON\tLIST")

	for _, row := range logs.Data {
		reason := "-"
		if row.Reason != "" {
			reason = service.ReasonLabel(row.Reason)
		}

		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n",
			formatTime(row.CreatedAt),
			row.Action,
			row.Domain,
			row.Qtype,
			reason,
			dash(row.BlocklistName),
		)
	}

	_ = table.Flush()
	return 0
}

func (a *App) runClearLogs(ctx context.Context, global globals, args []string) int {
	pos, values, err := parseFlags(args, map[string]flagSpec{
		"yes": {Bool: true},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 1 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[1]))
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

	svc := a.serviceFor(client)
	profile, err := svc.ResolveProfile(ctx, selectorFor(global, cfg, selector))
	if err != nil {
		return a.fail(err)
	}

	if !flagBool(values, "yes") {
		prompt := fmt.Sprintf(
			"Delete all query logs and block reason totals for %s (%s)? Monthly usage is not reset. [y/N]: ",
			profile.Name,
			profile.DNSID,
		)
		if !a.confirm(prompt) {
			fmt.Fprintln(a.Out, "Cancelled.")
			return 1
		}
	}

	result, err := svc.ClearLogs(ctx, profile.ID)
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

func (a *App) runBlockReasons(ctx context.Context, global globals, args []string) int {
	if len(args) > 1 {
		return a.fail(fmt.Errorf("unexpected argument %q", args[1]))
	}

	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	selector := ""
	if len(args) == 1 {
		selector = args[0]
	}

	profile, err := a.serviceFor(client).ResolveProfile(ctx, selectorFor(global, cfg, selector))
	if err != nil {
		return a.fail(err)
	}

	response, err := client.BlockReasons(ctx, profile.ID)
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, response)
		return 0
	}

	if !response.LoggingEnabled {
		fmt.Fprintln(a.Out, "Query logging is off; these counts come from daily aggregates.")
	}

	if len(response.Data) == 0 {
		fmt.Fprintln(a.Out, "No blocked queries in the retention window.")
		return 0
	}

	table := newTable(a.Out)
	fmt.Fprintln(table, "LABEL\tCOUNT\tPERCENT")

	for _, row := range response.Data {
		fmt.Fprintf(table, "%s\t%d\t%.1f%%\n", row.Label, row.Count, row.Percent)
	}

	_ = table.Flush()
	fmt.Fprintf(a.Out, "\nTotal blocked: %d in the last %d days\n", response.TotalBlocked, response.WindowDays)
	return 0
}

func (a *App) runTopDomains(ctx context.Context, global globals, args []string) int {
	if len(args) > 1 {
		return a.fail(fmt.Errorf("unexpected argument %q", args[1]))
	}

	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	selector := ""
	if len(args) == 1 {
		selector = args[0]
	}

	profile, err := a.serviceFor(client).ResolveProfile(ctx, selectorFor(global, cfg, selector))
	if err != nil {
		return a.fail(err)
	}

	response, err := client.TopDomains(ctx, profile.ID)
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, response)
		return 0
	}

	if len(response.Data) == 0 {
		fmt.Fprintln(a.Out, "No queries in the retention window.")
		return 0
	}

	table := newTable(a.Out)
	fmt.Fprintln(table, "DOMAIN\tREQUESTS\tPERCENT")

	for _, row := range response.Data {
		fmt.Fprintf(table, "%s\t%d\t%.1f%%\n", row.Domain, row.Requests, row.Percent)
	}

	_ = table.Flush()
	fmt.Fprintf(a.Out, "\nTotal queries: %d in the last %d days\n", response.Total, response.WindowDays)
	return 0
}

func usageText(usage api.ProfileUsage) string {
	if usage.Unlimited || usage.Quota <= 0 {
		return fmt.Sprintf("%d queries (unlimited)", usage.Queries)
	}

	return fmt.Sprintf("%d / %d", usage.Queries, usage.Quota)
}

func onOff(value bool) string {
	if value {
		return "on"
	}

	return "off"
}

func joinAnswers(answers []string) string {
	if len(answers) == 0 {
		return "-"
	}

	out := answers[0]
	for _, answer := range answers[1:] {
		out += ", " + answer
	}

	return out
}

func formatTime(value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}

	return parsed.Local().Format("2006-01-02 15:04:05")
}
