package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/cooldns/cooldns-cli/internal/api"
	"github.com/cooldns/cooldns-cli/internal/service"
)

type Options struct {
	AllowWrite bool
	Version    string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolResponse struct {
	Data    any
	Summary string
}

type tool struct {
	definition Tool
	handler    func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error)
}

type contentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callResult struct {
	Content []contentItem `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

func Serve(ctx context.Context, r io.Reader, w io.Writer, svc *service.Service, opts Options) error {
	tools := buildTools(opts.AllowWrite)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	writer := bufio.NewWriter(w)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			writeResponse(writer, rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "Parse error"},
			})
			writer.Flush()
			continue
		}

		if len(req.ID) == 0 {
			// Notifications carry no id and get no response.
			continue
		}

		response := handleRequest(ctx, svc, tools, opts, &req)
		writeResponse(writer, response)
		writer.Flush()

		if err := ctx.Err(); err != nil {
			return err
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}

	return nil
}

func handleRequest(ctx context.Context, svc *service.Service, tools map[string]tool, opts Options, req *rpcRequest) rpcResponse {
	response := rpcResponse{JSONRPC: "2.0", ID: req.ID}

	switch req.Method {
	case "initialize":
		protocol := "2025-06-18"

		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}

		if len(req.Params) > 0 && json.Unmarshal(req.Params, &params) == nil && params.ProtocolVersion != "" {
			protocol = params.ProtocolVersion
		}

		response.Result = map[string]any{
			"protocolVersion": protocol,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "cooldns",
				"version": opts.Version,
			},
			"instructions": "CoolDNS DNS filtering tools. Start with list_profiles. Read tools are always available. Write tools are only exposed with --allow-write, need confirm=true and a read and write token.",
		}
	case "notifications/initialized":
		response.Result = map[string]any{}
	case "ping":
		response.Result = map[string]any{}
	case "tools/list":
		list := make([]Tool, 0, len(tools))

		for _, name := range toolOrder {
			if item, ok := tools[name]; ok {
				list = append(list, item.definition)
			}
		}

		response.Result = map[string]any{"tools": list}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}

		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			response.Error = &rpcError{Code: -32602, Message: "Invalid tool call parameters"}
			return response
		}

		item, ok := tools[params.Name]
		if !ok {
			response.Error = &rpcError{Code: -32602, Message: fmt.Sprintf("Unknown tool %q", params.Name)}
			return response
		}

		result, err := item.handler(ctx, svc, params.Arguments)
		if err != nil {
			response.Result = callResult{
				Content: []contentItem{{Type: "text", Text: service.FriendlyError(err)}},
				IsError: true,
			}
			return response
		}

		response.Result = callResult{
			Content: []contentItem{{Type: "text", Text: formatToolOutput(result)}},
		}
	default:
		response.Error = &rpcError{Code: -32601, Message: "Method not found"}
	}

	return response
}

func writeResponse(writer *bufio.Writer, response rpcResponse) {
	encoded, err := json.Marshal(response)
	if err != nil {
		encoded = []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"Internal error"}}`)
	}

	writer.Write(encoded)
	writer.WriteByte('\n')
}

func formatToolOutput(result *toolResponse) string {
	if result == nil {
		return ""
	}

	encoded, err := json.Marshal(result.Data)
	if err != nil || result.Data == nil {
		return result.Summary
	}

	if result.Summary == "" {
		return string(encoded)
	}

	return result.Summary + "\n" + string(encoded)
}

func decodeArgs(raw json.RawMessage, out any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}

	return json.Unmarshal(raw, out)
}

var toolOrder = []string{
	"list_profiles",
	"get_profile",
	"get_setup",
	"test_domain",
	"get_logs",
	"get_block_reasons",
	"get_top_domains",
	"list_blocklists",
	"add_rule",
	"remove_rule",
	"set_blocklist",
	"set_parental",
	"clear_logs",
}

func buildTools(allowWrite bool) map[string]tool {
	tools := map[string]tool{}

	add := func(item tool) {
		tools[item.definition.Name] = item
	}

	add(tool{
		definition: Tool{
			Name:        "list_profiles",
			Description: "List the DNS filtering profiles on this CoolDNS account with usage and endpoints.",
			InputSchema: objectSchema(map[string]any{}, nil),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			profiles, err := svc.Client.Profiles(ctx)
			if err != nil {
				return nil, err
			}

			items := make([]map[string]any, 0, len(profiles))
			names := make([]string, 0, len(profiles))

			for _, profile := range profiles {
				items = append(items, map[string]any{
					"id":                 profile.ID,
					"dns_id":             profile.DNSID,
					"name":               profile.Name,
					"plan":               profile.Plan,
					"query_logging":      profile.QueryLogging,
					"youtube_ad_reroute": profile.YouTubeAdReroute,
					"region":             profile.Region,
					"usage":              profile.Usage,
					"doh_url":            profile.DNS.DohURL,
					"dot_hostname":       profile.DNS.DotHostname,
				})
				names = append(names, profile.Name+" ("+profile.DNSID+")")
			}

			return &toolResponse{
				Data:    items,
				Summary: fmt.Sprintf("%d profile(s): %s", len(items), strings.Join(names, ", ")),
			}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "get_profile",
			Description: "Get one profile including its rules, blocklists, logging state and DNS endpoints.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id. Optional when the account has exactly one profile."),
			}, nil),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			profile, err := svc.GetProfile(ctx, args.Profile)
			if err != nil {
				return nil, err
			}
			return &toolResponse{
				Data:    profile,
				Summary: fmt.Sprintf("%s (%s), logging %s, %d blocklist(s)", profile.Name, profile.DNSID, onOff(profile.QueryLogging), blocklistCount(profile)),
			}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "get_setup",
			Description: "Get the DoH URL, DoT hostname, iOS profile URL and portal setup link for a profile.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id."),
			}, nil),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			setup, err := svc.Setup(ctx, args.Profile)
			if err != nil {
				return nil, err
			}
			return &toolResponse{
				Data:    setup,
				Summary: fmt.Sprintf("DoH %s, DoT %s", setup.DoHURL, setup.DoTHostname),
			}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "test_domain",
			Description: "Resolve a domain through the profile's DoH endpoint and report allowed or blocked, plus the block reason when query logging is on.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id."),
				"domain":  stringProp("Domain name to test, e.g. ads.example.com."),
				"type": map[string]any{
					"type":        "string",
					"description": "DNS query type. Defaults to A.",
					"enum":        []string{"A", "AAAA", "CNAME", "MX", "TXT"},
				},
			}, []string{"domain"}),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
				Domain  string `json:"domain"`
				Type    string `json:"type"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			result, err := svc.TestDomain(ctx, args.Profile, args.Domain, args.Type)
			if err != nil {
				return nil, err
			}
			return &toolResponse{Data: result, Summary: testSummary(result)}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "get_logs",
			Description: "Read recent DNS query logs for a profile. Requires query logging to be on.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id."),
				"action":  enumProp("Filter by action.", []string{"blocked", "allowed"}),
				"search":  stringProp("Filter by domain substring."),
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum rows to return, 1 to 200. Defaults to 100.",
				},
			}, nil),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
				Action  string `json:"action"`
				Search  string `json:"search"`
				Limit   int    `json:"limit"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			if args.Action != "" && args.Action != "blocked" && args.Action != "allowed" {
				return nil, errors.New("action must be blocked or allowed")
			}
			profile, err := svc.ResolveProfile(ctx, args.Profile)
			if err != nil {
				return nil, err
			}
			logs, err := svc.Client.Logs(ctx, profile.ID, args.Action, args.Search, args.Limit)
			if err != nil {
				return nil, err
			}
			summary := fmt.Sprintf("%d log row(s) for %s; query logging %s", len(logs.Data), profile.Name, onOff(logs.LoggingEnabled))
			return &toolResponse{Data: logs, Summary: summary}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "get_block_reasons",
			Description: "Show the last 7 days of blocked queries grouped by blocklist and reason for a profile.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id."),
			}, nil),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			profile, err := svc.ResolveProfile(ctx, args.Profile)
			if err != nil {
				return nil, err
			}
			reasons, err := svc.Client.BlockReasons(ctx, profile.ID)
			if err != nil {
				return nil, err
			}
			return &toolResponse{
				Data:    reasons,
				Summary: fmt.Sprintf("%d blocked queries in the last %d days", reasons.TotalBlocked, reasons.WindowDays),
			}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "get_top_domains",
			Description: "Show the top queried domains for a profile in the retention window.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id."),
			}, nil),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			profile, err := svc.ResolveProfile(ctx, args.Profile)
			if err != nil {
				return nil, err
			}
			top, err := svc.Client.TopDomains(ctx, profile.ID)
			if err != nil {
				return nil, err
			}
			return &toolResponse{
				Data:    top,
				Summary: fmt.Sprintf("%d total queries across %d top domains", top.Total, len(top.Data)),
			}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "list_blocklists",
			Description: "List the customer blocklist catalog and, when a profile is given, whether each list is enabled.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Optional profile name, dns id or id."),
			}, nil),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			catalog, err := svc.ListBlocklists(ctx, args.Profile)
			if err != nil {
				return nil, err
			}
			return &toolResponse{
				Data:    catalog,
				Summary: fmt.Sprintf("%d blocklists in the catalog", len(catalog.Blocklists)),
			}, nil
		},
	})

	if !allowWrite {
		return tools
	}

	add(tool{
		definition: Tool{
			Name:        "add_rule",
			Description: "Add a custom block rule or allowlist entry to a profile. Requires confirm=true.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id."),
				"type":    enumProp("Rule kind.", []string{"block", "allow"}),
				"value":   stringProp("Domain or rule, e.g. ads.example.com or ||ads.example.com^."),
				"confirm": confirmProp(),
			}, []string{"type", "value", "confirm"}),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
				Type    string `json:"type"`
				Value   string `json:"value"`
				Confirm bool   `json:"confirm"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			if !args.Confirm {
				return nil, errors.New("Set confirm=true to apply this change.")
			}
			result, err := svc.AddRule(ctx, args.Profile, args.Type, args.Value)
			if err != nil {
				return nil, err
			}
			return &toolResponse{Data: result, Summary: result.Message}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "remove_rule",
			Description: "Remove an exact line from a profile's custom rules or allowlist. Requires confirm=true.",
			InputSchema: objectSchema(map[string]any{
				"profile":   stringProp("Profile name, dns id or id."),
				"value":     stringProp("Exact rule or domain line to remove."),
				"allowlist": boolProp("Remove from the allowlist instead of custom rules."),
				"confirm":   confirmProp(),
			}, []string{"value", "confirm"}),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile   string `json:"profile"`
				Value     string `json:"value"`
				Allowlist bool   `json:"allowlist"`
				Confirm   bool   `json:"confirm"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			if !args.Confirm {
				return nil, errors.New("Set confirm=true to apply this change.")
			}
			result, err := svc.RemoveRule(ctx, args.Profile, args.Value, args.Allowlist)
			if err != nil {
				return nil, err
			}
			return &toolResponse{Data: result, Summary: result.Message}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "set_blocklist",
			Description: "Enable or disable a catalog blocklist on a profile. Requires confirm=true.",
			InputSchema: objectSchema(map[string]any{
				"profile":   stringProp("Profile name, dns id or id."),
				"blocklist": stringProp("Blocklist slug or id from list_blocklists."),
				"enabled":   boolProp("true to enable, false to disable."),
				"confirm":   confirmProp(),
			}, []string{"blocklist", "enabled", "confirm"}),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile   string `json:"profile"`
				Blocklist string `json:"blocklist"`
				Enabled   *bool  `json:"enabled"`
				Confirm   bool   `json:"confirm"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			if !args.Confirm {
				return nil, errors.New("Set confirm=true to apply this change.")
			}
			if args.Enabled == nil {
				return nil, errors.New("enabled is required")
			}
			result, err := svc.SetBlocklist(ctx, args.Profile, args.Blocklist, *args.Enabled)
			if err != nil {
				return nil, err
			}
			return &toolResponse{Data: result, Summary: result.Message}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "set_parental",
			Description: "Set parental controls on a profile: apps that stay blocked outside recreation time and the recreation windows when they open. Uses the account timezone. Requires confirm=true.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id."),
				"apps": map[string]any{
					"type":        "array",
					"description": "App slugs such as roblox or tiktok. Replaces the current list when provided.",
					"items":       map[string]any{"type": "string"},
				},
				"recreation_windows": map[string]any{
					"type":        "array",
					"description": "Windows when recreation-exempt apps open, using the account timezone. Days use 1 (Monday) to 7 (Sunday), times use 24 hour HH:MM. Replaces the current list when provided.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"days": map[string]any{
								"type":  "array",
								"items": map[string]any{"type": "integer", "minimum": 1, "maximum": 7},
							},
							"start": stringProp("Start time HH:MM."),
							"end":   stringProp("End time HH:MM."),
						},
						"required": []string{"days", "start", "end"},
					},
				},
				"confirm": confirmProp(),
			}, []string{"confirm"}),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile           string                  `json:"profile"`
				Apps              *[]string               `json:"apps"`
				RecreationWindows *[]api.RecreationWindow `json:"recreation_windows"`
				Confirm           bool                    `json:"confirm"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			if !args.Confirm {
				return nil, errors.New("Set confirm=true to apply this change.")
			}
			if args.Apps == nil && args.RecreationWindows == nil {
				return nil, errors.New("apps or recreation_windows is required")
			}
			result, err := svc.SetParental(ctx, args.Profile, args.Apps, args.RecreationWindows)
			if err != nil {
				return nil, err
			}
			return &toolResponse{Data: result, Summary: result.Message}, nil
		},
	})

	add(tool{
		definition: Tool{
			Name:        "clear_logs",
			Description: "Delete query logs and block reason history for a profile without resetting monthly usage quota. Requires confirm=true.",
			InputSchema: objectSchema(map[string]any{
				"profile": stringProp("Profile name, dns id or id."),
				"confirm": confirmProp(),
			}, []string{"confirm"}),
		},
		handler: func(ctx context.Context, svc *service.Service, raw json.RawMessage) (*toolResponse, error) {
			var args struct {
				Profile string `json:"profile"`
				Confirm bool   `json:"confirm"`
			}
			if err := decodeArgs(raw, &args); err != nil {
				return nil, err
			}
			if !args.Confirm {
				return nil, errors.New("Set confirm=true to apply this change.")
			}
			result, err := svc.ClearLogs(ctx, args.Profile)
			if err != nil {
				return nil, err
			}
			return &toolResponse{Data: result, Summary: result.Message}, nil
		},
	})

	return tools
}

func objectSchema(properties map[string]any, required []string) map[string]any {
	schema := map[string]any{
		"type":       "object",
		"properties": properties,
	}

	if len(required) > 0 {
		schema["required"] = required
	}

	return schema
}

func stringProp(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

func boolProp(description string) map[string]any {
	return map[string]any{"type": "boolean", "description": description}
}

func enumProp(description string, values []string) map[string]any {
	return map[string]any{
		"type":        "string",
		"description": description,
		"enum":        values,
	}
}

func confirmProp() map[string]any {
	return boolProp("Set true to apply the change. The server refuses writes without it.")
}

func onOff(value bool) string {
	if value {
		return "on"
	}

	return "off"
}

func blocklistCount(profile *api.Profile) int {
	if len(profile.BlocklistIDs) > 0 {
		return len(profile.BlocklistIDs)
	}

	return len(profile.Blocklists)
}

func testSummary(result *service.TestResult) string {
	summary := fmt.Sprintf("%s %s: %s", result.Domain, result.Qtype, result.Action)

	if result.Blocklist != "" {
		summary += " by " + result.Blocklist
	} else if result.Reason != "" {
		summary += " (" + service.ReasonLabel(result.Reason) + ")"
	}

	summary += fmt.Sprintf(" in %.1f ms", result.LatencyMS)

	if result.ReasonNote != "" {
		summary += " - " + result.ReasonNote
	}

	return summary
}
