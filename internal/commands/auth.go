package commands

import (
	"context"
	"fmt"
	"os"

	"github.com/wanasma/cooldns-cli/internal/api"
	"github.com/wanasma/cooldns-cli/internal/auth"
	"github.com/wanasma/cooldns-cli/internal/config"
)

func (a *App) runLogin(ctx context.Context, global globals, args []string) int {
	pos, values, err := parseFlags(args, map[string]flagSpec{
		"no-browser": {Bool: true},
	})
	if err != nil {
		return a.fail(err)
	}

	if len(pos) > 0 {
		return a.fail(fmt.Errorf("unexpected argument %q", pos[0]))
	}

	cfg, err := config.Load()
	if err != nil {
		return a.fail(err)
	}

	apiURL := cfg.APIURL
	if global.APIURL != "" {
		apiURL = global.APIURL
	}

	if global.Token != "" {
		client := api.New(apiURL, global.Token, a.Version)
		user, err := client.Me(ctx)
		if err != nil {
			return a.fail(err)
		}

		cfg.Token = global.Token
		cfg.APIURL = apiURL

		if err := config.Save(cfg); err != nil {
			return a.fail(err)
		}

		fmt.Fprintf(a.Out, "Signed in as %s.\n", displayUser(user))
		return 0
	}

	anonymous := api.New(apiURL, "", a.Version)

	result, err := auth.DeviceLogin(ctx, anonymous, auth.Options{
		NoBrowser: flagBool(values, "no-browser"),
		Out:       a.Out,
	})
	if err != nil {
		return a.fail(err)
	}

	client := api.New(apiURL, result.Token, a.Version)
	user := &result.User

	if verified, err := client.Me(ctx); err == nil {
		user = verified
	}

	cfg.Token = result.Token
	cfg.APIURL = apiURL

	if err := config.Save(cfg); err != nil {
		return a.fail(err)
	}

	fmt.Fprintf(a.Out, "Signed in as %s.\n", displayUser(user))
	return 0
}

func (a *App) runLogout(ctx context.Context, global globals) int {
	client, cfg, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if client.Token != "" {
		_ = client.Logout(ctx)
	}

	cfg.Token = ""

	if err := config.Save(cfg); err != nil {
		return a.fail(err)
	}

	fmt.Fprintln(a.Out, "Signed out.")

	if os.Getenv("COOLDNS_TOKEN") != "" {
		fmt.Fprintln(a.Err, "Note: COOLDNS_TOKEN is still set in the environment.")
	}

	return 0
}

func (a *App) runWhoami(ctx context.Context, global globals) int {
	client, _, err := a.loadClient(global)
	if err != nil {
		return a.fail(err)
	}

	if err := requireToken(client); err != nil {
		return a.fail(err)
	}

	account, err := client.Account(ctx)
	if err != nil {
		return a.fail(err)
	}

	if global.JSON {
		writeJSON(a.Out, account)
		return 0
	}

	name := account.Plan.Name
	if name == "" {
		name = account.User.Plan
	}

	fmt.Fprintf(a.Out, "Name: %s\n", account.User.Name)
	fmt.Fprintf(a.Out, "Email: %s\n", account.User.Email)
	fmt.Fprintf(a.Out, "Plan: %s\n", dash(name))

	region := account.User.RegionLabel
	if region == "" {
		region = account.User.Region
	}

	fmt.Fprintf(a.Out, "Region: %s\n", dash(region))

	if account.Usage.Quota == 0 {
		fmt.Fprintf(a.Out, "Usage: %d queries (unlimited)\n", account.Usage.Queries)
	} else {
		fmt.Fprintf(a.Out, "Usage: %d / %d queries this month\n", account.Usage.Queries, account.Usage.Quota)
	}

	return 0
}

func displayUser(user *api.User) string {
	if user == nil {
		return "your account"
	}

	if user.Email != "" {
		return user.Email
	}

	if user.Name != "" {
		return user.Name
	}

	return "your account"
}
