package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/cooldns/cooldns-cli/internal/api"
)

var parentalApps = map[string]struct{}{
	"tiktok":        {},
	"instagram":     {},
	"threads":       {},
	"facebook":      {},
	"x":             {},
	"snapchat":      {},
	"reddit":        {},
	"youtube":       {},
	"telegram":      {},
	"whatsapp":      {},
	"roblox":        {},
	"mobilelegends": {},
	"freefire":      {},
	"twitch":        {},
	"discord":       {},
	"vk":            {},
	"tinder":        {},
	"9gag":          {},
	"tumblr":        {},
}

var parentalTimePattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

type ParentalResult struct {
	ProfileID         string                 `json:"profile_id"`
	DNSID             string                 `json:"dns_id"`
	Apps              []string               `json:"apps"`
	RecreationWindows []api.RecreationWindow `json:"recreation_windows"`
	Timezone          string                 `json:"timezone"`
	Changed           bool                   `json:"changed"`
	Message           string                 `json:"message"`
}

// SetParental updates the parental controls on a profile. Passing apps or
// recreation_windows replaces that list, so the full merged settings object is
// sent back through the profile PATCH endpoint.
func (s *Service) SetParental(ctx context.Context, selector string, apps *[]string, windows *[]api.RecreationWindow) (*ParentalResult, error) {
	if apps == nil && windows == nil {
		return nil, errors.New("apps or recreation_windows is required")
	}

	profile, err := s.GetProfile(ctx, selector)
	if err != nil {
		return nil, err
	}

	current := api.ParentalSettings{}
	if profile.ParentalSettings != nil {
		current = *profile.ParentalSettings
	}

	next := current
	next.Categories = append([]string{}, current.Categories...)
	next.Apps = append([]string{}, current.Apps...)
	next.RecreationWindows = cloneWindows(current.RecreationWindows)

	if apps != nil {
		cleaned, err := validateParentalApps(*apps)
		if err != nil {
			return nil, err
		}

		next.Apps = cleaned
	}

	if windows != nil {
		cleaned, err := validateRecreationWindows(*windows)
		if err != nil {
			return nil, err
		}

		next.RecreationWindows = cleaned
	}

	changed := !equalStringSlices(current.Apps, next.Apps) ||
		!equalWindows(current.RecreationWindows, next.RecreationWindows)

	if changed {
		timezone := next.Timezone
		if timezone == "" {
			timezone = profile.Timezone
		}

		if timezone == "" {
			timezone = "UTC"
		}

		if _, err := s.Client.UpdateProfile(ctx, profile.ID, map[string]any{
			"parental_settings": parentalPatch(next, timezone),
		}); err != nil {
			return nil, err
		}
	}

	timezone := next.Timezone
	if timezone == "" {
		timezone = profile.Timezone
	}

	if timezone == "" {
		timezone = "UTC"
	}

	message := "Parental controls are already set."
	if changed {
		message = "Updated parental controls for " + profile.Name
	}

	appsResult := next.Apps
	if appsResult == nil {
		appsResult = []string{}
	}

	windowsResult := next.RecreationWindows
	if windowsResult == nil {
		windowsResult = []api.RecreationWindow{}
	}

	return &ParentalResult{
		ProfileID:         profile.ID,
		DNSID:             profile.DNSID,
		Apps:              appsResult,
		RecreationWindows: windowsResult,
		Timezone:          timezone,
		Changed:           changed,
		Message:           message,
	}, nil
}

func parentalPatch(settings api.ParentalSettings, timezone string) map[string]any {
	categories := settings.Categories
	if categories == nil {
		categories = []string{}
	}

	apps := settings.Apps
	if apps == nil {
		apps = []string{}
	}

	windows := settings.RecreationWindows
	if windows == nil {
		windows = []api.RecreationWindow{}
	}

	return map[string]any{
		"ads":                  settings.Ads,
		"trackers":             settings.Trackers,
		"malware":              settings.Malware,
		"family":               settings.Family,
		"categories":           categories,
		"apps":                 apps,
		"recreation_windows":   windows,
		"timezone":             timezone,
		"safesearch":           settings.SafeSearch,
		"youtube_restricted":   settings.YouTubeRestricted,
		"allow_tracking_links": settings.AllowTrackingLinks,
	}
}

func validateParentalApps(items []string) ([]string, error) {
	if len(items) > 50 {
		return nil, errors.New("apps can have at most 50 entries")
	}

	seen := map[string]struct{}{}
	result := make([]string, 0, len(items))

	for _, raw := range items {
		slug := strings.TrimSpace(raw)

		if slug == "" {
			return nil, errors.New("app slug is required")
		}

		if _, ok := parentalApps[slug]; !ok {
			return nil, fmt.Errorf("unknown app %q", slug)
		}

		if _, ok := seen[slug]; ok {
			continue
		}

		seen[slug] = struct{}{}
		result = append(result, slug)
	}

	return result, nil
}

func validateRecreationWindows(items []api.RecreationWindow) ([]api.RecreationWindow, error) {
	if len(items) > 14 {
		return nil, errors.New("recreation_windows can have at most 14 entries")
	}

	result := make([]api.RecreationWindow, 0, len(items))

	for index, item := range items {
		if len(item.Days) == 0 {
			return nil, fmt.Errorf("recreation_windows.%d.days must not be empty", index)
		}

		seen := map[int]struct{}{}
		days := make([]int, 0, len(item.Days))

		for _, day := range item.Days {
			if day < 1 || day > 7 {
				return nil, fmt.Errorf("recreation_windows.%d.days must use 1 (Monday) to 7 (Sunday)", index)
			}

			if _, ok := seen[day]; ok {
				continue
			}

			seen[day] = struct{}{}
			days = append(days, day)
		}

		sort.Ints(days)

		if !parentalTimePattern.MatchString(item.Start) {
			return nil, fmt.Errorf("recreation_windows.%d.start must use 24 hour HH:MM", index)
		}

		if !parentalTimePattern.MatchString(item.End) {
			return nil, fmt.Errorf("recreation_windows.%d.end must use 24 hour HH:MM", index)
		}

		result = append(result, api.RecreationWindow{
			Days:  days,
			Start: item.Start,
			End:   item.End,
		})
	}

	return result, nil
}

func cloneWindows(items []api.RecreationWindow) []api.RecreationWindow {
	if items == nil {
		return nil
	}

	cloned := make([]api.RecreationWindow, 0, len(items))

	for _, item := range items {
		cloned = append(cloned, api.RecreationWindow{
			Days:  append([]int{}, item.Days...),
			Start: item.Start,
			End:   item.End,
		})
	}

	return cloned
}

func equalStringSlices(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}

	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}

	return true
}

func equalWindows(left, right []api.RecreationWindow) bool {
	if len(left) != len(right) {
		return false
	}

	for index := range left {
		if left[index].Start != right[index].Start || left[index].End != right[index].End {
			return false
		}

		if len(left[index].Days) != len(right[index].Days) {
			return false
		}

		for dayIndex := range left[index].Days {
			if left[index].Days[dayIndex] != right[index].Days[dayIndex] {
				return false
			}
		}
	}

	return true
}
