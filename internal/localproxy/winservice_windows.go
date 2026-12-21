//go:build windows

package localproxy

import (
	"context"
	"time"

	"golang.org/x/sys/windows/svc"
)

func IsWindowsService() bool {
	isService, err := svc.IsWindowsService()
	return err == nil && isService
}

func RunWindowsService(name string, run func(context.Context) error) error {
	return svc.Run(name, &serviceHandler{run: run})
}

type serviceHandler struct {
	run func(context.Context) error
}

func (h *serviceHandler) Execute(args []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown

	statuses <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- h.run(ctx)
	}()

	statuses <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-errCh:
			if err != nil {
				return false, 1
			}

			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- svc.Status{State: svc.Running, Accepts: accepted}
			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{State: svc.StopPending}
				cancel()

				select {
				case <-errCh:
				case <-time.After(5 * time.Second):
				}

				return false, 0
			}
		}
	}
}
