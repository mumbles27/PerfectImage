package setup

import (
	"encoding/binary"
	"fmt"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER

// portUsers names the processes other than PerfectImage that listen on TCP
// port on any IPv4 or IPv6 address. Windows lets a program bind 0.0.0.0 or
// [::] while another holds the same port on one address (127.0.0.1, say),
// and connections to that address then reach the other program, so a
// successful bind does not prove the port is free.
func portUsers(port int) []string {
	var pids []uint32
	// MIB_TCPROW_OWNER_PID: state, local addr, local port, remote addr,
	// remote port, pid (6 DWORDs); MIB_TCP6ROW_OWNER_PID: local addr[16],
	// scope, local port, remote addr[16], scope, remote port, state, pid.
	for _, t := range []struct {
		af                  uint32
		size, portAt, pidAt int
	}{{windows.AF_INET, 24, 8, 20}, {windows.AF_INET6, 56, 20, 52}} {
		buf, err := tcpListeners(t.af)
		if err != nil || len(buf) < 4 {
			continue
		}
		n := int(binary.LittleEndian.Uint32(buf))
		for i := 0; i < n; i++ {
			row := 4 + i*t.size
			if row+t.size > len(buf) {
				break
			}
			// The port is in network byte order in the low 16 bits.
			p := binary.BigEndian.Uint16(buf[row+t.portAt:])
			pid := binary.LittleEndian.Uint32(buf[row+t.pidAt:])
			if int(p) == port && !slices.Contains(pids, pid) {
				pids = append(pids, pid)
			}
		}
	}
	if len(pids) == 0 {
		return nil
	}
	names := processNames()
	var out []string
	for _, pid := range pids {
		name, ok := names[pid]
		switch {
		case ok && isPerfectImage(name):
			continue
		case pid == 4:
			name = "Windows (HTTP.sys)"
		case !ok:
			name = fmt.Sprintf("process %d", pid)
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

func tcpListeners(af uint32) ([]byte, error) {
	size := uint32(16 << 10)
	for range 4 {
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), tcpTableOwnerPIDListener, 0)
		switch windows.Errno(r) {
		case 0:
			return buf[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10
			continue
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

// processNames maps process IDs to executable names.
func processNames() map[uint32]string {
	out := map[uint32]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out[e.ProcessID] = windows.UTF16ToString(e.ExeFile[:])
	}
	return out
}
