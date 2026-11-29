// Package tray is the Windows notification-area (system tray) icon for
// PerfectImage. The service itself runs in session 0, where it cannot show
// an icon, so "perfectimage tray" runs in each user's session (setup
// registers it to start at sign-in). It shows the service status (green:
// running, amber: starting or not answering, red: stopped), opens the web
// console, and starts, stops or restarts the service through a UAC prompt.
package tray

// ServiceName is the Windows service the tray watches (app.ServiceName).
const ServiceName = "PerfectImage"

// DefaultURL is the console URL when none is given.
const DefaultURL = "https://localhost:8443/"

// Options configure the tray.
type Options struct {
	// URL is the web console, opened from the menu and probed at
	// <URL>/healthz.
	URL string
	// Version is shown in the menu.
	Version string
	// WaitForExit makes a new instance wait for an old one to exit (used
	// when the tray restarts itself after an upgrade).
	WaitForExit bool
}

// Args returns the command-line flags that reproduce o (without
// WaitForExit).
func (o Options) Args() []string {
	if o.URL == "" {
		return nil
	}
	return []string{"--url", o.URL}
}
