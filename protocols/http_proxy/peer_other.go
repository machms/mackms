//go:build !darwin

package http_proxy

import "net"

// Only macOS has a signed daemon. Other platforms run the in-process fixtures.
func workerPeer(*net.UnixConn, int) bool { return false }
