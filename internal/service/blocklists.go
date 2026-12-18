package service

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/wanasma/cooldns-cli/internal/api"
)

type BlocklistStatus struct {
	api.Blocklist
	Enabled bool `json:"enabled"`
}

type BlocklistCatalog struct {
	Profile    *api.Profile      `json:"profile,omitempty"`
	Blocklists []BlocklistStatus `json:"blocklists"`
}

type BlocklistResult struct {
	ProfileID   string `json:"profile_id"`
	DNSID       string `json:"dns_id"`
	BlocklistID int    `json:"blocklist_id"`
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Changed     bool   `json:"changed"`
	Message     string `json:"message"`
}

func (s *Service) ListBlocklists(ctx context.Context, selector string) (*BlocklistCatalog, error) {
	catalog, err := s.Client.Blocklists(ctx)
	if err != nil {
		return nil, err
	}

	result := &BlocklistCatalog{}
	enabled := map[int]bool{}

	if strings.TrimSpace(selector) != "" {
		profile, err := s.GetProfile(ctx, selector)
		if err != nil {
			return nil, err
		}

		result.Profile = profile

		for _, id := range currentBlocklistIDs(profile) {
			enabled[id] = true
		}
	}

	result.Blocklists = make([]BlocklistStatus, 0, len(catalog))

	for _, item := range catalog {
		result.Blocklists = append(result.Blocklists, BlocklistStatus{
			Blocklist: item,
			Enabled:   enabled[item.ID],
		})
	}

	return result, nil
}

func (s *Service) SetBlocklist(ctx context.Context, selector, target string, wantEnabled bool) (*BlocklistResult, error) {
	profile, err := s.GetProfile(ctx, selector)
	if err != nil {
		return nil, err
	}

	catalog, err := s.Client.Blocklists(ctx)
	if err != nil {
		return nil, err
	}

	item, err := findBlocklist(catalog, target)
	if err != nil {
		return nil, err
	}

	ids := currentBlocklistIDs(profile)
	present := false

	for _, id := range ids {
		if id == item.ID {
			present = true
			break
		}
	}

	result := &BlocklistResult{
		ProfileID:   profile.ID,
		DNSID:       profile.DNSID,
		BlocklistID: item.ID,
		Slug:        item.Slug,
		Name:        item.Name,
		Enabled:     wantEnabled,
	}

	if wantEnabled && present {
		result.Message = "Blocklist is already enabled."
		return result, nil
	}

	if !wantEnabled && !present {
		result.Message = "Blocklist is already disabled."
		return result, nil
	}

	if wantEnabled {
		ids = append(ids, item.ID)
	} else {
		next := make([]int, 0, len(ids))

		for _, id := range ids {
			if id != item.ID {
				next = append(next, id)
			}
		}

		ids = next
	}

	if _, err := s.Client.UpdateProfile(ctx, profile.ID, map[string]any{"blocklist_ids": ids}); err != nil {
		return nil, err
	}

	result.Changed = true

	if wantEnabled {
		result.Message = "Enabled " + item.Name
	} else {
		result.Message = "Disabled " + item.Name
	}

	return result, nil
}

func currentBlocklistIDs(profile *api.Profile) []int {
	if len(profile.BlocklistIDs) > 0 {
		return append([]int(nil), profile.BlocklistIDs...)
	}

	ids := make([]int, 0, len(profile.Blocklists))

	for _, item := range profile.Blocklists {
		ids = append(ids, item.ID)
	}

	return ids
}

func findBlocklist(catalog []api.Blocklist, target string) (*api.Blocklist, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("a blocklist slug or id is required")
	}

	if numeric, err := strconv.Atoi(target); err == nil {
		for i := range catalog {
			if catalog[i].ID == numeric {
				return &catalog[i], nil
			}
		}
	}

	for i := range catalog {
		if strings.EqualFold(catalog[i].Slug, target) {
			return &catalog[i], nil
		}
	}

	for i := range catalog {
		if strings.EqualFold(catalog[i].Name, target) {
			return &catalog[i], nil
		}
	}

	return nil, fmt.Errorf("blocklist %q not found in the catalog; run cooldns blocklists to see the available lists", target)
}
