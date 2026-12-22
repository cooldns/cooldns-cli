//go:build !windows

package systemdns

import "context"

func RunWindowsProxyGuard(ctx context.Context, statePath, listenAddr string, logf func(string, ...any)) {
}
