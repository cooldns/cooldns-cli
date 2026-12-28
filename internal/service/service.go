package service

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/cooldns/cooldns-cli/internal/api"
	dnsx "github.com/cooldns/cooldns-cli/internal/dns"
)

const DefaultPortalURL = "https://app.cooldns.one"

type Service struct {
	Client       *api.Client
	Version      string
	PollInterval time.Duration
	PollTimeout  time.Duration
	PortalURL    string
}

func FriendlyError(err error) string {
	var apiErr *api.APIError

	if errors.As(err, &apiErr) {
		lower := strings.ToLower(apiErr.Message)

		switch {
		case apiErr.Status == 401:
			return "Your sign-in expired. Run cooldns login again or set a fresh token."
		case apiErr.Status == 403 && (strings.Contains(lower, "not available for this account") || strings.Contains(lower, "not enabled for this account")):
			return "CLI access is not available for this account."
		case apiErr.Status == 403 && strings.Contains(lower, "read-only"):
			return "This token is read-only. Create a read and write token in My account."
		}

		return apiErr.Error()
	}

	return err.Error()
}

func New(client *api.Client, version string) *Service {
	portal := strings.TrimSpace(os.Getenv("COOLDNS_PORTAL_URL"))
	if portal == "" {
		portal = DefaultPortalURL
	}

	return &Service{
		Client:       client,
		Version:      version,
		PollInterval: 2 * time.Second,
		PollTimeout:  15 * time.Second,
		PortalURL:    strings.TrimRight(portal, "/"),
	}
}

func (s *Service) ResolveProfile(ctx context.Context, selector string) (*api.Profile, error) {
	profiles, err := s.Client.Profiles(ctx)
	if err != nil {
		return nil, err
	}

	return pickProfile(profiles, selector)
}

func pickProfile(profiles []api.Profile, selector string) (*api.Profile, error) {
	selector = strings.TrimSpace(selector)

	if selector == "" {
		switch len(profiles) {
		case 0:
			return nil, fmt.Errorf("this account has no profiles")
		case 1:
			return &profiles[0], nil
		default:
			return nil, fmt.Errorf("choose a profile with --profile or COOLDNS_PROFILE (available: %s)", profileSummary(profiles))
		}
	}

	for i := range profiles {
		profile := &profiles[i]

		if profile.ID == selector || strings.EqualFold(profile.DNSID, selector) {
			return profile, nil
		}
	}

	var matches []*api.Profile

	for i := range profiles {
		if strings.EqualFold(profiles[i].Name, selector) {
			matches = append(matches, &profiles[i])
		}
	}

	if len(matches) == 1 {
		return matches[0], nil
	}

	if len(matches) > 1 {
		return nil, fmt.Errorf("more than one profile is named %q; use the profile id or dns id instead", selector)
	}

	return nil, fmt.Errorf("profile %q not found (available: %s)", selector, profileSummary(profiles))
}

func profileSummary(profiles []api.Profile) string {
	parts := make([]string, 0, len(profiles))

	for _, profile := range profiles {
		parts = append(parts, fmt.Sprintf("%s [%s]", profile.Name, profile.DNSID))
	}

	return strings.Join(parts, ", ")
}

func (s *Service) GetProfile(ctx context.Context, selector string) (*api.Profile, error) {
	profile, err := s.ResolveProfile(ctx, selector)
	if err != nil {
		return nil, err
	}

	return s.Client.Profile(ctx, profile.ID)
}

type SetupInfo struct {
	ProfileID       string `json:"profile_id"`
	DNSID           string `json:"dns_id"`
	Name            string `json:"name"`
	Region          string `json:"region"`
	ResolverIP      string `json:"resolver_ip"`
	DoHURL          string `json:"doh_url"`
	DoTHostname     string `json:"dot_hostname"`
	MobileConfigURL string `json:"mobileconfig_url"`
	PortalURL       string `json:"portal_url"`
}

func (s *Service) Setup(ctx context.Context, selector string) (*SetupInfo, error) {
	profile, err := s.ResolveProfile(ctx, selector)
	if err != nil {
		return nil, err
	}

	return &SetupInfo{
		ProfileID:       profile.ID,
		DNSID:           profile.DNSID,
		Name:            profile.Name,
		Region:          profile.Region,
		ResolverIP:      profile.DNS.PlainIP,
		DoHURL:          profile.DNS.DohURL,
		DoTHostname:     profile.DNS.DotHostname,
		MobileConfigURL: s.Client.BaseURL + "/dns/" + profile.ID + "/profile.mobileconfig",
		PortalURL:       s.PortalURL + "/profiles/" + profile.DNSID + "/setup",
	}, nil
}

type BenchmarkStats struct {
	Protocol string  `json:"protocol"`
	Count    int     `json:"count"`
	Success  int     `json:"success"`
	MinMS    float64 `json:"min_ms"`
	AvgMS    float64 `json:"avg_ms"`
	P50MS    float64 `json:"p50_ms"`
	P95MS    float64 `json:"p95_ms"`
	Error    string  `json:"error,omitempty"`
}

func (s *Service) Benchmark(ctx context.Context, selector string, count int) (*api.Profile, []BenchmarkStats, error) {
	profile, err := s.ResolveProfile(ctx, selector)
	if err != nil {
		return nil, nil, err
	}

	if count < 1 {
		count = 1
	}

	if count > 50 {
		count = 50
	}

	const domain = "example.com"

	results := []BenchmarkStats{}

	if strings.TrimSpace(profile.DNS.DohURL) != "" {
		stats := BenchmarkStats{Protocol: "DoH", Count: count}
		durations := make([]float64, 0, count)

		for i := 0; i < count; i++ {
			result, err := dnsx.QueryDoH(ctx, profile.DNS.DohURL, domain, dnsx.TypeA)
			if err != nil {
				if stats.Error == "" {
					stats.Error = err.Error()
				}
			} else {
				durations = append(durations, result.LatencyMS)
				stats.Success++
			}

			if i < count-1 {
				if err := sleepContext(ctx, 100*time.Millisecond); err != nil {
					break
				}
			}
		}

		summarize(&stats, durations)
		results = append(results, stats)
	}

	if strings.TrimSpace(profile.DNS.DotHostname) != "" {
		stats := BenchmarkStats{Protocol: "DoT", Count: count}
		durations := make([]float64, 0, count)

		for i := 0; i < count; i++ {
			result, err := dnsx.QueryDoT(ctx, profile.DNS.DotHostname, domain, dnsx.TypeA)
			if err != nil {
				if stats.Error == "" {
					stats.Error = err.Error()
				}
			} else {
				durations = append(durations, result.LatencyMS)
				stats.Success++
			}

			if i < count-1 {
				if err := sleepContext(ctx, 100*time.Millisecond); err != nil {
					break
				}
			}
		}

		summarize(&stats, durations)
		results = append(results, stats)
	}

	return profile, results, nil
}

func summarize(stats *BenchmarkStats, durations []float64) {
	if len(durations) == 0 {
		return
	}

	sort.Float64s(durations)

	var total float64
	for _, duration := range durations {
		total += duration
	}

	stats.MinMS = round2(durations[0])
	stats.AvgMS = round2(total / float64(len(durations)))
	stats.P50MS = round2(percentile(durations, 0.50))
	stats.P95MS = round2(percentile(durations, 0.95))
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}

	index := int(math.Ceil(p*float64(len(sorted)))) - 1

	if index < 0 {
		index = 0
	}

	if index >= len(sorted) {
		index = len(sorted) - 1
	}

	return sorted[index]
}

func round2(value float64) float64 {
	return math.Round(value*100) / 100
}

func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
