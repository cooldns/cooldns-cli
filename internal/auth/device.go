package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/cooldns/cooldns-cli/internal/api"
)

type Options struct {
	NoBrowser    bool
	ClientName   string
	PollInterval time.Duration
	PollTimeout  time.Duration
	Out          io.Writer
	OpenBrowser  func(url string) error
}

func DeviceLogin(ctx context.Context, client *api.Client, opts Options) (*api.DeviceTokenResponse, error) {
	if opts.ClientName == "" {
		opts.ClientName = DefaultClientName()
	}

	if opts.Out == nil {
		opts.Out = io.Discard
	}

	start, err := client.DeviceStart(ctx, opts.ClientName)
	if err != nil {
		return nil, err
	}

	fmt.Fprintf(opts.Out, "Open this link to approve the sign-in:\n  %s\n\n", start.VerificationURL)
	fmt.Fprintf(opts.Out, "Code: %s\n\n", start.UserCode)

	if !opts.NoBrowser {
		opener := opts.OpenBrowser
		if opener == nil {
			opener = OpenBrowser
		}

		_ = opener(start.VerificationURL)
	}

	fmt.Fprintln(opts.Out, "Waiting for approval...")

	interval := opts.PollInterval
	if interval <= 0 {
		interval = time.Duration(start.Interval) * time.Second
		if interval <= 0 {
			interval = 5 * time.Second
		}
	}

	timeout := opts.PollTimeout
	if timeout <= 0 {
		timeout = time.Duration(start.ExpiresIn) * time.Second
		if timeout <= 0 {
			timeout = 10 * time.Minute
		}
	}

	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for {
		result, err := client.DeviceToken(pollCtx, start.DeviceCode)
		if err == nil {
			return result, nil
		}

		var apiErr *api.APIError

		if errors.As(err, &apiErr) && apiErr.Status == 400 {
			switch apiErr.Code {
			case "authorization_pending":
				// Keep polling.
			case "access_denied":
				return nil, fmt.Errorf("the sign-in request was denied")
			case "expired_token":
				return nil, fmt.Errorf("the sign-in request expired. Run cooldns login again")
			default:
				return nil, err
			}
		} else {
			return nil, err
		}

		select {
		case <-pollCtx.Done():
			return nil, fmt.Errorf("timed out waiting for approval. Run cooldns login again")
		case <-time.After(interval):
		}
	}
}

func DefaultClientName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "cooldns CLI (" + runtime.GOOS + ")"
	}

	return host + " (" + runtime.GOOS + ")"
}

func OpenBrowser(target string) error {
	var cmd *exec.Cmd

	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}

	return cmd.Start()
}
