package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/wanasma/cooldns-cli/internal/api"
	dnsx "github.com/wanasma/cooldns-cli/internal/dns"
)

type TestResult struct {
	ProfileID      string   `json:"profile_id"`
	ProfileName    string   `json:"profile_name"`
	DNSID          string   `json:"dns_id"`
	Domain         string   `json:"domain"`
	Qtype          string   `json:"qtype"`
	Action         string   `json:"action"`
	Rcode          string   `json:"rcode"`
	Answers        []string `json:"answers,omitempty"`
	LatencyMS      float64  `json:"latency_ms"`
	Reason         string   `json:"reason,omitempty"`
	Blocklist      string   `json:"blocklist,omitempty"`
	LoggingEnabled bool     `json:"logging_enabled"`
	ReasonNote     string   `json:"reason_note,omitempty"`
}

func (s *Service) TestDomain(ctx context.Context, selector, rawDomain, rawType string) (*TestResult, error) {
	profile, err := s.ResolveProfile(ctx, selector)
	if err != nil {
		return nil, err
	}

	domain, err := dnsx.NormalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}

	qtype, qname, err := dnsx.ParseType(rawType)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(profile.DNS.DohURL) == "" {
		return nil, fmt.Errorf("this profile has no DoH URL")
	}

	started := time.Now().UTC()

	result, err := dnsx.QueryDoH(ctx, profile.DNS.DohURL, domain, qtype)
	if err != nil {
		return nil, err
	}

	out := &TestResult{
		ProfileID:      profile.ID,
		ProfileName:    profile.Name,
		DNSID:          profile.DNSID,
		Domain:         domain,
		Qtype:          qname,
		Action:         result.Action,
		Rcode:          result.Rcode,
		Answers:        result.Answers,
		LatencyMS:      result.LatencyMS,
		LoggingEnabled: profile.QueryLogging,
	}

	if result.Action == "blocked" || result.Action == "nxdomain" {
		if !profile.QueryLogging {
			out.ReasonNote = "query logging is off on this profile, so the block reason is not available"
		} else if row := s.waitForLog(ctx, profile.ID, domain, qname, started); row != nil {
			if row.Action == "blocked" || row.Action == "allowed" {
				out.Action = row.Action
			}

			out.Reason = row.Reason

			if out.Reason == "" && row.Action == "blocked" {
				out.Reason = "unknown"
			}

			out.Blocklist = row.BlocklistName
		} else {
			out.ReasonNote = "the query was not in the log yet; check the Logs tab in the portal"
		}
	}

	if out.Qtype != "A" && out.Qtype != "AAAA" && out.Action == "nxdomain" {
		out.ReasonNote = "NXDOMAIN can mean blocked or nonexistent for this query type; A is the reliable test"
	}

	return out, nil
}

func (s *Service) waitForLog(ctx context.Context, profileID, domain, qtype string, started time.Time) *api.LogRow {
	interval := s.PollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}

	timeout := s.PollTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	deadline := time.Now().Add(timeout)

	for {
		response, err := s.Client.Logs(ctx, profileID, "", domain, 20)
		if err == nil {
			for _, row := range response.Data {
				if !strings.EqualFold(row.Domain, domain) || !strings.EqualFold(row.Qtype, qtype) {
					continue
				}

				if parsed, parseErr := time.Parse(time.RFC3339, row.CreatedAt); parseErr == nil {
					if parsed.Before(started.Add(-5 * time.Second)) {
						continue
					}
				}

				copied := row

				return &copied
			}
		}

		if time.Now().After(deadline) {
			return nil
		}

		remaining := time.Until(deadline)
		if remaining < interval {
			interval = remaining
		}

		if err := sleepContext(ctx, interval); err != nil {
			return nil
		}
	}
}

func ReasonLabel(code string) string {
	switch code {
	case "blocklist":
		return "Blocklist"
	case "custom_rule":
		return "Custom rules"
	case "parental":
		return "Parental controls"
	case "parental_recreation":
		return "Parental recreation"
	case "allowed":
		return "Allowed"
	case "allowlist":
		return "Allowlist"
	case "list_allow":
		return "List allowlist"
	case "custom_allow":
		return "Custom allow"
	case "tracking_link":
		return "Tracking link"
	case "unknown", "":
		return "Not recorded"
	default:
		return code
	}
}
