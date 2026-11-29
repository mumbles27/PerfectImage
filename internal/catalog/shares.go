package catalog

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

// ShareAccess is a file share as install scripts need it. It comes from
// Settings > File shares (internal/shares) through SetShareResolver.
type ShareAccess struct {
	Name string
	// UNC is \\server\share or \\server\share\folder.
	UNC string
	// Username is DOMAIN\user, user@domain or user. Empty: Windows guests
	// connect as themselves (the computer account when domain-joined) and
	// Linux guests use guest access.
	Username string
	Password string
}

// ShareResolver returns a share by name.
type ShareResolver func(name string) (ShareAccess, error)

// ErrUnknownShare is returned (wrapped) for smb methods that name a share
// that is not configured.
var ErrUnknownShare = errors.New("catalog: unknown file share")

var (
	shareMu       sync.RWMutex
	shareResolver ShareResolver
)

// SetShareResolver installs the file share lookup used when apps with smb
// methods are resolved (the integration plugin wires internal/shares).
func SetShareResolver(r ShareResolver) {
	shareMu.Lock()
	defer shareMu.Unlock()
	shareResolver = r
}

func lookupShare(name string) (ShareAccess, error) {
	shareMu.RLock()
	r := shareResolver
	shareMu.RUnlock()
	if r == nil {
		return ShareAccess{}, fmt.Errorf("%w %q: no file shares are configured", ErrUnknownShare, name)
	}
	return r(name)
}

// ShareInfo is a share as the app form lists it (no credentials).
type ShareInfo struct {
	Name string
	UNC  string
}

var shareLister func() []ShareInfo

// SetShareLister installs the function that lists the configured shares
// for the app form's share picker.
func SetShareLister(f func() []ShareInfo) {
	shareMu.Lock()
	defer shareMu.Unlock()
	shareLister = f
}

func listShares() []ShareInfo {
	shareMu.RLock()
	f := shareLister
	shareMu.RUnlock()
	if f == nil {
		return nil
	}
	return f()
}

// ShareEnv returns the environment variable names that carry a share's
// user name and password to the install script.
func ShareEnv(share string) (user, password string) {
	key := strings.ToUpper(strings.ReplaceAll(share, "-", "_"))
	return "PI_SHARE_" + key + "_USER", "PI_SHARE_" + key + "_PASSWORD"
}

// linuxUNC turns \\server\share\dir into //server/share/dir for mount.cifs.
func linuxUNC(unc string) string { return strings.ReplaceAll(unc, `\`, "/") }
