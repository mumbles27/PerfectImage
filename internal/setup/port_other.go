//go:build !windows

package setup

import (
	"os/exec"
	"regexp"
	"slices"
	"strconv"
)

var ssUserRE = regexp.MustCompile(`\("([^"]+)",pid=`)

// portUsers names the programs other than PerfectImage that listen on TCP
// port. A port this process can listen on is free; otherwise ss(8) names
// the holders when it is installed.
func portUsers(port int) []string {
	if canListen(port) {
		return nil
	}
	out, err := exec.Command("ss", "-Hltnp", "sport = :"+strconv.Itoa(port)).Output()
	if err != nil || len(out) == 0 {
		if exec.Command("systemctl", "is-active", "--quiet", "perfectimage").Run() == nil {
			return nil // most likely our own service, during an upgrade
		}
		return []string{"another program"}
	}
	var names []string
	ours := false
	for _, m := range ssUserRE.FindAllStringSubmatch(string(out), -1) {
		if isPerfectImage(m[1]) {
			ours = true
		} else if !slices.Contains(names, m[1]) {
			names = append(names, m[1])
		}
	}
	if len(names) == 0 && !ours {
		names = []string{"another program"}
	}
	return names
}
