package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cooldns/cooldns-cli/internal/api"
)

func TestDeviceLoginPollsUntilApproved(t *testing.T) {
	var polls int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/auth/device/start":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)

			if body["client_name"] == "" {
				t.Errorf("client_name missing")
			}

			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "device-123",
				"user_code":        "ABCD-EFGH",
				"verification_url": "https://app.example/device?code=ABCD-EFGH",
				"expires_in":       600,
				"interval":         1,
			})
		case "/auth/device/token":
			if atomic.AddInt32(&polls, 1) == 1 {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{
					"error":   "authorization_pending",
					"message": "Waiting for approval.",
				})
				return
			}

			json.NewEncoder(w).Encode(map[string]any{
				"token": "issued-token",
				"user":  map[string]any{"email": "owner@example.com"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := api.New(server.URL, "", "test")
	result, err := DeviceLogin(context.Background(), client, Options{
		NoBrowser:    true,
		ClientName:   "laptop",
		PollInterval: time.Millisecond,
		PollTimeout:  2 * time.Second,
		Out:          io.Discard,
	})
	if err != nil {
		t.Fatalf("DeviceLogin: %v", err)
	}

	if result.Token != "issued-token" {
		t.Fatalf("unexpected token %q", result.Token)
	}

	if atomic.LoadInt32(&polls) < 2 {
		t.Fatalf("expected at least two polls, got %d", polls)
	}
}

func TestDeviceLoginDenied(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/auth/device/start":
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "device-123",
				"user_code":        "ABCD-EFGH",
				"verification_url": "https://app.example/device?code=ABCD-EFGH",
				"expires_in":       600,
				"interval":         1,
			})
		case "/auth/device/token":
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{
				"error":   "access_denied",
				"message": "This sign-in request was denied.",
			})
		}
	}))
	defer server.Close()

	client := api.New(server.URL, "", "test")
	_, err := DeviceLogin(context.Background(), client, Options{
		NoBrowser:    true,
		PollInterval: time.Millisecond,
		PollTimeout:  2 * time.Second,
		Out:          io.Discard,
	})
	if err == nil {
		t.Fatalf("expected an error when denied")
	}
}
