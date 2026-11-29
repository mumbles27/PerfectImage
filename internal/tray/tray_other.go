//go:build !windows

package tray

import (
	"context"
	"errors"
)

// Run is only implemented on Windows; on Linux the service is managed with
// systemctl.
func Run(context.Context, Options) error {
	return errors.New("the tray icon is only available on Windows; use systemctl status perfectimage")
}
