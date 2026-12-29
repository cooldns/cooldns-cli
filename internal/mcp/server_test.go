package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cooldns/cooldns-cli/internal/api"
	"github.com/cooldns/cooldns-cli/internal/service"
)

func setupMCPFakeAPI(t *testing.T) (*service.Service, *[]map[string]any) {
	t.Helper()

	profile := map[string]any{
		"id":            "p1",
		"dns_id":        "abc123",
		"name":          "Home",
		"query_logging": true,
		"custom_rules":  "",
		"allowlist":     "",
		"blocklist_ids": []int{},
		"parental_settings": map[string]any{
			"ads":                  false,
			"trackers":             false,
			"malware":              false,
			"family":               true,
			"categories":           []string{"social"},
			"apps":                 []string{"tiktok"},
			"recreation_windows":   []any{},
			"timezone":             "Asia/Kuala_Lumpur",
			"safesearch":           true,
			"youtube_restricted":   false,
			"allow_tracking_links": false,
		},
		"dns": map[string]any{"doh_url": "http://127.0.0.1:1", "dot_hostname": ""},
	}
	patches := []map[string]any{}

	mux := http.NewServeMux()
	mux.HandleFunc("/profiles", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{profile}})
	})
	mux.HandleFunc("/profiles/p1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodPatch {
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			patches = append(patches, patch)

			for key, value := range patch {
				profile[key] = value
			}
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"data": profile})
	})
	mux.HandleFunc("/profiles/p1/logs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodDelete {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cleared":               true,
				"query_logs_deleted":    3,
				"block_reasons_deleted": 2,
				"cleared_at":            "2026-12-29T09:00:00+00:00",
			})
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}, "logging_enabled": true, "retention_days": 7})
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	svc := service.New(api.New(server.URL, "token", "test"), "test")

	return svc, &patches
}

func callMCP(t *testing.T, svc *service.Service, allowWrite bool, requests []string) []map[string]any {
	t.Helper()

	input := strings.Join(requests, "\n") + "\n"
	var out bytes.Buffer

	if err := Serve(context.Background(), strings.NewReader(input), &out, svc, Options{
		AllowWrite: allowWrite,
		Version:    "test",
	}); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	responses := []map[string]any{}
	scanner := bufio.NewScanner(&out)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var decoded map[string]any
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("invalid JSON response %q: %v", line, err)
		}

		responses = append(responses, decoded)
	}

	return responses
}

func toolNames(response map[string]any) []string {
	result, _ := response["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	names := make([]string, 0, len(tools))

	for _, item := range tools {
		tool, _ := item.(map[string]any)
		name, _ := tool["name"].(string)
		names = append(names, name)
	}

	return names
}

func resultText(response map[string]any) (string, bool) {
	result, _ := response["result"].(map[string]any)
	content, _ := result["content"].([]any)

	if len(content) == 0 {
		return "", false
	}

	item, _ := content[0].(map[string]any)
	text, _ := item["text"].(string)
	isError, _ := result["isError"].(bool)

	return text, isError
}

func TestReadOnlyToolsAndProfileList(t *testing.T) {
	svc, _ := setupMCPFakeAPI(t)

	responses := callMCP(t, svc, false, []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_profiles","arguments":{}}}`,
	})

	if len(responses) != 3 {
		t.Fatalf("expected 3 responses (notification skipped), got %d", len(responses))
	}

	initResult := responses[0]["result"].(map[string]any)
	if initResult["protocolVersion"] != "2025-06-18" {
		t.Fatalf("unexpected protocol version: %v", initResult["protocolVersion"])
	}

	names := toolNames(responses[1])

	for _, name := range names {
		if name == "add_rule" || name == "remove_rule" || name == "set_blocklist" || name == "set_parental" || name == "clear_logs" {
			t.Fatalf("write tool %q should not be exposed without --allow-write", name)
		}
	}

	if len(names) != 8 {
		t.Fatalf("expected 8 read tools, got %v", names)
	}

	text, isError := resultText(responses[2])
	if isError || !strings.Contains(text, "Home (abc123)") {
		t.Fatalf("unexpected list_profiles output: %q %v", text, isError)
	}
}

func TestWriteToolsRequireConfirm(t *testing.T) {
	svc, patches := setupMCPFakeAPI(t)

	responses := callMCP(t, svc, true, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_rule","arguments":{"profile":"Home","type":"block","value":"ads.example.com"}}}`,
	})

	names := toolNames(responses[0])
	found := false
	for _, name := range names {
		if name == "add_rule" {
			found = true
		}
	}

	if !found {
		t.Fatalf("add_rule should be exposed with --allow-write: %v", names)
	}

	text, isError := resultText(responses[1])
	if !isError || !strings.Contains(text, "confirm=true") {
		t.Fatalf("expected confirm refusal, got %q %v", text, isError)
	}

	if len(*patches) != 0 {
		t.Fatalf("unconfirmed write reached the API: %v", *patches)
	}

	responses = callMCP(t, svc, true, []string{
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_rule","arguments":{"profile":"Home","type":"block","value":"ads.example.com","confirm":true}}}`,
	})

	text, isError = resultText(responses[0])
	if isError || !strings.Contains(text, "||ads.example.com^") {
		t.Fatalf("unexpected confirmed write output: %q %v", text, isError)
	}

	if len(*patches) != 1 || (*patches)[0]["custom_rules"] != "||ads.example.com^" {
		t.Fatalf("unexpected API patch: %v", *patches)
	}
}

func TestSetParentalToolRequiresConfirmAndMerges(t *testing.T) {
	svc, patches := setupMCPFakeAPI(t)

	responses := callMCP(t, svc, true, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"set_parental","arguments":{"profile":"Home","apps":["roblox"],"recreation_windows":[{"days":[1,5],"start":"19:00","end":"20:00"}]}}}`,
	})

	names := toolNames(responses[0])
	found := false
	for _, name := range names {
		if name == "set_parental" {
			found = true
		}
	}

	if !found {
		t.Fatalf("set_parental should be exposed with --allow-write: %v", names)
	}

	text, isError := resultText(responses[1])
	if !isError || !strings.Contains(text, "confirm=true") {
		t.Fatalf("expected confirm refusal, got %q %v", text, isError)
	}

	if len(*patches) != 0 {
		t.Fatalf("unconfirmed parental write reached the API: %v", *patches)
	}

	responses = callMCP(t, svc, true, []string{
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"set_parental","arguments":{"profile":"Home","apps":["roblox"],"recreation_windows":[{"days":[1,5],"start":"19:00","end":"20:00"}],"confirm":true}}}`,
	})

	text, isError = resultText(responses[0])
	if isError || !strings.Contains(text, "Updated parental controls") {
		t.Fatalf("unexpected confirmed parental output: %q %v", text, isError)
	}

	if len(*patches) != 1 {
		t.Fatalf("expected one API patch, got %v", *patches)
	}

	settings, ok := (*patches)[0]["parental_settings"].(map[string]any)
	if !ok {
		t.Fatalf("expected parental_settings patch, got %v", (*patches)[0])
	}

	if settings["family"] != true || settings["safesearch"] != true {
		t.Fatalf("existing parental flags were not preserved: %v", settings)
	}

	apps, _ := settings["apps"].([]any)
	if len(apps) != 1 || apps[0] != "roblox" {
		t.Fatalf("unexpected apps patch: %v", settings["apps"])
	}

	windows, _ := settings["recreation_windows"].([]any)
	if len(windows) != 1 {
		t.Fatalf("unexpected windows patch: %v", settings["recreation_windows"])
	}
}

func TestSetParentalRequiresAppsOrWindows(t *testing.T) {
	svc, patches := setupMCPFakeAPI(t)

	responses := callMCP(t, svc, true, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"set_parental","arguments":{"profile":"Home","confirm":true}}}`,
	})

	text, isError := resultText(responses[0])
	if !isError || !strings.Contains(text, "apps or recreation_windows is required") {
		t.Fatalf("expected missing field error, got %q %v", text, isError)
	}

	if len(*patches) != 0 {
		t.Fatalf("empty set_parental reached the API: %v", *patches)
	}
}

func TestUnknownMethodReturnsRPCError(t *testing.T) {
	svc, _ := setupMCPFakeAPI(t)

	responses := callMCP(t, svc, false, []string{
		`{"jsonrpc":"2.0","id":1,"method":"does/not/exist"}`,
	})

	errorValue, ok := responses[0]["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected an RPC error, got %v", responses[0])
	}

	if errorValue["code"] != float64(-32601) {
		t.Fatalf("unexpected error code: %v", errorValue["code"])
	}
}

func TestClearLogsToolRequiresConfirm(t *testing.T) {
	svc, _ := setupMCPFakeAPI(t)

	responses := callMCP(t, svc, true, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"clear_logs","arguments":{"profile":"Home"}}}`,
	})

	names := toolNames(responses[0])
	found := false
	for _, name := range names {
		if name == "clear_logs" {
			found = true
		}
	}

	if !found {
		t.Fatalf("clear_logs should be exposed with --allow-write: %v", names)
	}

	text, isError := resultText(responses[1])
	if !isError || !strings.Contains(text, "confirm=true") {
		t.Fatalf("expected confirm refusal, got %q %v", text, isError)
	}

	responses = callMCP(t, svc, true, []string{
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"clear_logs","arguments":{"profile":"Home","confirm":true}}}`,
	})

	text, isError = resultText(responses[0])
	if isError || !strings.Contains(text, "Cleared 3 query log row(s) and 2 block reason row(s)") {
		t.Fatalf("unexpected confirmed clear output: %q %v", text, isError)
	}
}
