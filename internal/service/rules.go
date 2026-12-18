package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/wanasma/cooldns-cli/internal/api"
	dnsx "github.com/wanasma/cooldns-cli/internal/dns"
)

type RuleResult struct {
	ProfileID string `json:"profile_id"`
	DNSID     string `json:"dns_id"`
	Field     string `json:"field"`
	Value     string `json:"value"`
	Changed   bool   `json:"changed"`
	Message   string `json:"message"`
}

func (s *Service) Rules(ctx context.Context, selector string) (custom, allow string, profile *api.Profile, err error) {
	profile, err = s.GetProfile(ctx, selector)
	if err != nil {
		return "", "", nil, err
	}

	return profile.CustomRules, profile.Allowlist, profile, nil
}

func (s *Service) AddRule(ctx context.Context, selector, kind, input string) (*RuleResult, error) {
	profile, err := s.GetProfile(ctx, selector)
	if err != nil {
		return nil, err
	}

	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "block":
		rule, err := normalizeBlockRule(input)
		if err != nil {
			return nil, err
		}

		if lineExists(profile.CustomRules, rule, false) {
			return &RuleResult{
				ProfileID: profile.ID,
				DNSID:     profile.DNSID,
				Field:     "custom_rules",
				Value:     rule,
				Message:   "Rule already exists.",
			}, nil
		}

		updated := appendLine(profile.CustomRules, rule)

		if _, err := s.Client.UpdateProfile(ctx, profile.ID, map[string]any{"custom_rules": updated}); err != nil {
			return nil, err
		}

		return &RuleResult{
			ProfileID: profile.ID,
			DNSID:     profile.DNSID,
			Field:     "custom_rules",
			Value:     rule,
			Changed:   true,
			Message:   "Added rule " + rule,
		}, nil
	case "allow":
		domain, err := dnsx.NormalizeDomain(input)
		if err != nil {
			return nil, err
		}

		if lineExists(profile.Allowlist, domain, true) {
			return &RuleResult{
				ProfileID: profile.ID,
				DNSID:     profile.DNSID,
				Field:     "allowlist",
				Value:     domain,
				Message:   "Domain is already on the allowlist.",
			}, nil
		}

		updated := appendLine(profile.Allowlist, domain)

		if _, err := s.Client.UpdateProfile(ctx, profile.ID, map[string]any{"allowlist": updated}); err != nil {
			return nil, err
		}

		return &RuleResult{
			ProfileID: profile.ID,
			DNSID:     profile.DNSID,
			Field:     "allowlist",
			Value:     domain,
			Changed:   true,
			Message:   "Allowed " + domain,
		}, nil
	default:
		return nil, fmt.Errorf("unknown rule type %q; use block or allow", kind)
	}
}

func (s *Service) RemoveRule(ctx context.Context, selector, target string, allowlist bool) (*RuleResult, error) {
	profile, err := s.GetProfile(ctx, selector)
	if err != nil {
		return nil, err
	}

	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("the rule or domain to remove is required")
	}

	field := "custom_rules"
	existing := profile.CustomRules
	patchKey := "custom_rules"
	folded := false

	if allowlist {
		field = "allowlist"
		existing = profile.Allowlist
		patchKey = "allowlist"
		folded = true
	}

	updated, removed := removeLine(existing, target, folded)

	if !removed {
		if !allowlist && lineExists(profile.Allowlist, target, true) {
			return nil, fmt.Errorf("that line is in the allowlist; run the command again with --allowlist")
		}

		return nil, fmt.Errorf("%q was not found in the %s", target, field)
	}

	if _, err := s.Client.UpdateProfile(ctx, profile.ID, map[string]any{patchKey: updated}); err != nil {
		return nil, err
	}

	return &RuleResult{
		ProfileID: profile.ID,
		DNSID:     profile.DNSID,
		Field:     field,
		Value:     target,
		Changed:   true,
		Message:   "Removed " + target,
	}, nil
}

func normalizeBlockRule(input string) (string, error) {
	value := strings.TrimSpace(input)

	if value == "" {
		return "", fmt.Errorf("the rule or domain is required")
	}

	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("add one rule at a time")
	}

	if strings.HasPrefix(value, "||") || strings.HasPrefix(value, "@@") || strings.HasPrefix(value, "|") {
		return value, nil
	}

	domain, err := dnsx.NormalizeDomain(value)
	if err != nil {
		return "", err
	}

	return "||" + domain + "^", nil
}

func splitLines(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}

	normalized := strings.ReplaceAll(text, "\r\n", "\n")

	return strings.Split(normalized, "\n")
}

func lineExists(text, target string, fold bool) bool {
	for _, line := range splitLines(text) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if trimmed == target || (fold && strings.EqualFold(trimmed, target)) {
			return true
		}
	}

	return false
}

func appendLine(text, line string) string {
	trimmed := strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n")

	if strings.TrimSpace(trimmed) == "" {
		return line
	}

	return trimmed + "\n" + line
}

func removeLine(text, target string, fold bool) (string, bool) {
	lines := splitLines(text)
	kept := make([]string, 0, len(lines))
	removed := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		match := trimmed == target || (fold && strings.EqualFold(trimmed, target))
		if match && trimmed != "" {
			removed = true
			continue
		}

		kept = append(kept, line)
	}

	return strings.Join(kept, "\n"), removed
}
