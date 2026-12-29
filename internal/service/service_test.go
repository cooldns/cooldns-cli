package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cooldns/cooldns-cli/internal/api"
	mdns "github.com/miekg/dns"
)

func setupFakeServices(t *testing.T) (*Service, *httptest.Server) {
	t.Helper()

	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req mdns.Msg
		_ = req.Unpack(body)

		reply := new(mdns.Msg)
		reply.SetReply(&req)

		if len(req.Question) > 0 && req.Question[0].Name == "ads.example.com." {
			reply.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: "ads.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   []byte{0, 0, 0, 0},
			}}
		} else {
			reply.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   []byte{93, 184, 216, 34},
			}}
		}

		packed, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(packed)
	}))
	t.Cleanup(doh.Close)

	profile := map[string]any{
		"id":            "01PROFILE0000000000000000",
		"dns_id":        "abc123",
		"name":          "Home",
		"query_logging": true,
		"custom_rules":  "||old.example^",
		"allowlist":     "",
		"blocklist_ids": []int{1},
		"blocklists":    []any{},
		"parental_settings": map[string]any{
			"ads":                  false,
			"trackers":             false,
			"malware":              false,
			"family":               true,
			"categories":           []string{"gambling"},
			"apps":                 []string{"tiktok"},
			"recreation_windows":   []any{},
			"timezone":             "Asia/Kuala_Lumpur",
			"safesearch":           true,
			"youtube_restricted":   false,
			"allow_tracking_links": false,
		},
		"dns":          map[string]any{"doh_url": doh.URL, "dot_hostname": ""},
		"usage":        map[string]any{"queries": 0, "quota": 0, "unlimited": true},
		"region":       "sg",
		"region_label": "Singapore",
	}

	var patches []map[string]any

	mux := http.NewServeMux()
	mux.HandleFunc("/profiles", func(w http.ResponseWriter, r *http.Request) {
		writeJSONTest(w, map[string]any{"data": []any{profile}})
	})
	mux.HandleFunc("/profiles/01PROFILE0000000000000000", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			patches = append(patches, patch)

			for key, value := range patch {
				if key == "blocklist_ids" {
					raw, _ := json.Marshal(value)
					var ids []int
					_ = json.Unmarshal(raw, &ids)
					profile[key] = ids
					continue
				}

				profile[key] = value
			}
		}

		writeJSONTest(w, map[string]any{"data": profile})
	})
	mux.HandleFunc("/profiles/01PROFILE0000000000000000/logs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			writeJSONTest(w, map[string]any{
				"cleared":               true,
				"query_logs_deleted":    3,
				"block_reasons_deleted": 2,
				"cleared_at":            "2026-12-29T09:00:00+00:00",
			})
			return
		}

		search := r.URL.Query().Get("search")

		rows := []any{}
		if strings.Contains(strings.ToLower(search), "ads.example.com") {
			rows = append(rows, map[string]any{
				"id":             1,
				"domain":         "ads.example.com",
				"qtype":          "A",
				"action":         "blocked",
				"reason":         "blocklist",
				"blocklist_id":   1,
				"blocklist_name": "HaGeZi Normal",
				"client_ip":      "203.0.113.10",
				"created_at":     time.Now().UTC().Format(time.RFC3339),
			})
		}

		writeJSONTest(w, map[string]any{"data": rows, "logging_enabled": true, "retention_days": 7})
	})
	mux.HandleFunc("/blocklists", func(w http.ResponseWriter, r *http.Request) {
		writeJSONTest(w, map[string]any{"data": []any{
			map[string]any{"id": 1, "slug": "hagezi-normal", "name": "HaGeZi Normal", "category": "ads", "entries": 100},
			map[string]any{"id": 2, "slug": "hagezi-pro", "name": "HaGeZi Pro", "category": "ads", "entries": 200},
		}})
	})

	apiServer := httptest.NewServer(mux)
	t.Cleanup(apiServer.Close)

	svc := New(api.New(apiServer.URL, "test-token", "test"), "test")
	svc.PollInterval = 5 * time.Millisecond
	svc.PollTimeout = 200 * time.Millisecond

	return svc, apiServer
}

func writeJSONTest(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func TestTestDomainBlockedWithReason(t *testing.T) {
	svc, _ := setupFakeServices(t)

	result, err := svc.TestDomain(context.Background(), "Home", "ads.example.com", "A")
	if err != nil {
		t.Fatalf("TestDomain: %v", err)
	}

	if result.Action != "blocked" {
		t.Fatalf("expected blocked, got %s", result.Action)
	}

	if result.Reason != "blocklist" || result.Blocklist != "HaGeZi Normal" {
		t.Fatalf("unexpected reason: %q %q", result.Reason, result.Blocklist)
	}
}

func TestTestDomainAllowed(t *testing.T) {
	svc, _ := setupFakeServices(t)

	result, err := svc.TestDomain(context.Background(), "abc123", "example.com", "A")
	if err != nil {
		t.Fatalf("TestDomain: %v", err)
	}

	if result.Action != "allowed" {
		t.Fatalf("expected allowed, got %s", result.Action)
	}

	if len(result.Answers) != 1 || result.Answers[0] != "93.184.216.34" {
		t.Fatalf("unexpected answers: %v", result.Answers)
	}
}

func TestRulesAddAllowAndRemove(t *testing.T) {
	svc, _ := setupFakeServices(t)
	ctx := context.Background()

	added, err := svc.AddRule(ctx, "Home", "block", "new.example")
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	if !added.Changed || added.Value != "||new.example^" {
		t.Fatalf("unexpected add result: %+v", added)
	}

	profile, err := svc.GetProfile(ctx, "Home")
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}

	if profile.CustomRules != "||old.example^\n||new.example^" {
		t.Fatalf("unexpected custom rules: %q", profile.CustomRules)
	}

	duplicate, err := svc.AddRule(ctx, "Home", "block", "||new.example^")
	if err != nil {
		t.Fatalf("AddRule duplicate: %v", err)
	}

	if duplicate.Changed {
		t.Fatalf("duplicate add should not change the profile")
	}

	allowed, err := svc.AddRule(ctx, "Home", "allow", "Safe.Example.COM")
	if err != nil {
		t.Fatalf("allow: %v", err)
	}

	if !allowed.Changed || allowed.Value != "safe.example.com" {
		t.Fatalf("unexpected allow result: %+v", allowed)
	}

	removed, err := svc.RemoveRule(ctx, "Home", "||old.example^", false)
	if err != nil {
		t.Fatalf("RemoveRule: %v", err)
	}

	if !removed.Changed {
		t.Fatalf("expected removal to change the profile")
	}

	profile, _ = svc.GetProfile(ctx, "Home")
	if profile.CustomRules != "||new.example^" {
		t.Fatalf("unexpected custom rules after removal: %q", profile.CustomRules)
	}

	if _, err := svc.RemoveRule(ctx, "Home", "||missing.example^", false); err == nil {
		t.Fatalf("expected an error when the line is missing")
	}

	removedAllow, err := svc.RemoveRule(ctx, "Home", "safe.example.com", true)
	if err != nil || !removedAllow.Changed {
		t.Fatalf("remove allowlist: %+v %v", removedAllow, err)
	}

	profile, _ = svc.GetProfile(ctx, "Home")
	if profile.Allowlist != "" {
		t.Fatalf("expected an empty allowlist, got %q", profile.Allowlist)
	}
}

func TestSetBlocklistEnableAndDisable(t *testing.T) {
	svc, _ := setupFakeServices(t)
	ctx := context.Background()

	enabled, err := svc.SetBlocklist(ctx, "Home", "hagezi-pro", true)
	if err != nil {
		t.Fatalf("SetBlocklist enable: %v", err)
	}

	if !enabled.Changed || enabled.BlocklistID != 2 {
		t.Fatalf("unexpected enable result: %+v", enabled)
	}

	profile, _ := svc.GetProfile(ctx, "Home")
	if len(profile.BlocklistIDs) != 2 || profile.BlocklistIDs[0] != 1 || profile.BlocklistIDs[1] != 2 {
		t.Fatalf("unexpected ids after enable: %v", profile.BlocklistIDs)
	}

	again, err := svc.SetBlocklist(ctx, "Home", "hagezi-pro", true)
	if err != nil || again.Changed {
		t.Fatalf("enable should be idempotent: %+v %v", again, err)
	}

	disabled, err := svc.SetBlocklist(ctx, "Home", "1", false)
	if err != nil || !disabled.Changed {
		t.Fatalf("disable: %+v %v", disabled, err)
	}

	profile, _ = svc.GetProfile(ctx, "Home")
	if len(profile.BlocklistIDs) != 1 || profile.BlocklistIDs[0] != 2 {
		t.Fatalf("unexpected ids after disable: %v", profile.BlocklistIDs)
	}

	if _, err := svc.SetBlocklist(ctx, "Home", "does-not-exist", true); err == nil {
		t.Fatalf("expected an error for an unknown blocklist")
	}

	catalog, err := svc.ListBlocklists(ctx, "Home")
	if err != nil {
		t.Fatalf("ListBlocklists: %v", err)
	}

	if catalog.Profile == nil || len(catalog.Blocklists) != 2 {
		t.Fatalf("unexpected catalog: %+v", catalog)
	}

	if catalog.Blocklists[0].Enabled || !catalog.Blocklists[1].Enabled {
		t.Fatalf("enabled flags are wrong: %+v", catalog.Blocklists)
	}
}

func TestBenchmark(t *testing.T) {
	svc, _ := setupFakeServices(t)

	profile, results, err := svc.Benchmark(context.Background(), "Home", 2)
	if err != nil {
		t.Fatalf("Benchmark: %v", err)
	}

	if profile.Name != "Home" {
		t.Fatalf("unexpected profile: %s", profile.Name)
	}

	if len(results) != 1 || results[0].Protocol != "DoH" || results[0].Success != 2 {
		t.Fatalf("unexpected benchmark results: %+v", results)
	}
}

func TestClearLogs(t *testing.T) {
	svc, _ := setupFakeServices(t)

	result, err := svc.ClearLogs(context.Background(), "Home")
	if err != nil {
		t.Fatalf("ClearLogs: %v", err)
	}

	if result.QueryLogsDeleted != 3 || result.BlockReasonsDeleted != 2 {
		t.Fatalf("unexpected clear result: %+v", result)
	}

	if !strings.Contains(result.Message, "Cleared 3 query log row(s) and 2 block reason row(s)") {
		t.Fatalf("unexpected message: %q", result.Message)
	}
}
