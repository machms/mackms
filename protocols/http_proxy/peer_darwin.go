package http_proxy

import (
	"net"
	"syscall"
)

// The daemon has already verified the signature and live identity of this PID.
// A directory with mode 0700 alone would not prevent same-user socket swaps.
func workerPeer(conn *net.UnixConn, expected int) bool {
	const solLocal, localPeerPID = 0, 2 // <sys/un.h>
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		pid, e := syscall.GetsockoptInt(int(fd), solLocal, localPeerPID)
		ok = e == nil && pid == expected
	})
	return err == nil && ok
}
