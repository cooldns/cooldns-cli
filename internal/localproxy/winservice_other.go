//go:build !windows

package localproxy

import (
	"context"
	"errors"
)

func IsWindowsService() bool {
	return false
}

func RunWindowsService(name string, run func(context.Context) error) error {
	return errors.New("running as a Windows service is only supported on Windows")
}
