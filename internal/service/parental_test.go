package service

import (
	"context"
	"testing"

	"github.com/cooldns/cooldns-cli/internal/api"
)

func TestSetParentalMergesExistingSettings(t *testing.T) {
	svc, _ := setupFakeServices(t)
	ctx := context.Background()

	apps := []string{"roblox", "roblox"}
	windows := []api.RecreationWindow{
		{Days: []int{5, 1, 5}, Start: "19:00", End: "20:00"},
	}

	result, err := svc.SetParental(ctx, "Home", &apps, &windows)
	if err != nil {
		t.Fatalf("SetParental: %v", err)
	}

	if !result.Changed {
		t.Fatalf("expected changed result: %+v", result)
	}

	if result.Timezone != "Asia/Kuala_Lumpur" {
		t.Fatalf("unexpected timezone: %q", result.Timezone)
	}

	if len(result.Apps) != 1 || result.Apps[0] != "roblox" {
		t.Fatalf("unexpected apps: %v", result.Apps)
	}

	if len(result.RecreationWindows) != 1 {
		t.Fatalf("unexpected windows: %+v", result.RecreationWindows)
	}

	window := result.RecreationWindows[0]
	if len(window.Days) != 2 || window.Days[0] != 1 || window.Days[1] != 5 {
		t.Fatalf("unexpected window days: %v", window.Days)
	}

	profile, err := svc.GetProfile(ctx, "Home")
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}

	if profile.ParentalSettings == nil {
		t.Fatalf("expected parental settings in profile response")
	}

	if !profile.ParentalSettings.Family || !profile.ParentalSettings.SafeSearch {
		t.Fatalf("existing parental flags were not preserved: %+v", profile.ParentalSettings)
	}

	if len(profile.ParentalSettings.Categories) != 1 || profile.ParentalSettings.Categories[0] != "gambling" {
		t.Fatalf("existing categories were not preserved: %v", profile.ParentalSettings.Categories)
	}

	unchanged, err := svc.SetParental(ctx, "Home", &apps, &windows)
	if err != nil {
		t.Fatalf("second SetParental: %v", err)
	}

	if unchanged.Changed {
		t.Fatalf("expected unchanged result, got %+v", unchanged)
	}

	if unchanged.Message != "Parental controls are already set." {
		t.Fatalf("unexpected unchanged message: %q", unchanged.Message)
	}
}

func TestSetParentalValidation(t *testing.T) {
	svc, _ := setupFakeServices(t)
	ctx := context.Background()

	if _, err := svc.SetParental(ctx, "Home", nil, nil); err == nil {
		t.Fatalf("expected error when neither apps nor windows is given")
	}

	unknown := []string{"unknownapp"}
	if _, err := svc.SetParental(ctx, "Home", &unknown, nil); err == nil {
		t.Fatalf("expected error for unknown app")
	}

	badDay := []api.RecreationWindow{{Days: []int{0}, Start: "19:00", End: "20:00"}}
	if _, err := svc.SetParental(ctx, "Home", nil, &badDay); err == nil {
		t.Fatalf("expected error for invalid day")
	}

	badTime := []api.RecreationWindow{{Days: []int{1}, Start: "7pm", End: "20:00"}}
	if _, err := svc.SetParental(ctx, "Home", nil, &badTime); err == nil {
		t.Fatalf("expected error for invalid time")
	}

	manyWindows := make([]api.RecreationWindow, 15)
	for index := range manyWindows {
		manyWindows[index] = api.RecreationWindow{Days: []int{1}, Start: "19:00", End: "20:00"}
	}

	if _, err := svc.SetParental(ctx, "Home", nil, &manyWindows); err == nil {
		t.Fatalf("expected error for too many windows")
	}
}

func TestFriendlyErrorForAccountGate(t *testing.T) {
	cases := []string{
		"CLI access is not available for this account.",
		"CLI access is not enabled for this account yet.",
	}

	for _, message := range cases {
		got := FriendlyError(&api.APIError{Status: 403, Message: message})
		if got != "CLI access is not available for this account." {
			t.Fatalf("FriendlyError(%q) = %q", message, got)
		}
	}
}
