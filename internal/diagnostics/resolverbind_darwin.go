package diagnostics

import (
	"net"
	"syscall"
)

// Bind only to an identified VPN tunnel interface, never to a physical
// interface to route around VPN policy. If binding fails, DialContext fails.
func resolverDialer(bound string) (net.Dialer, bool) {
	d := net.Dialer{}
	if bound == "" {
		return d, true
	}
	iface, err := net.InterfaceByName(bound)
	if err != nil || iface.Index <= 0 || !tunnelInterface(iface.Name) {
		return d, false
	}
	d.Control = func(network, address string, raw syscall.RawConn) error {
		current, err := net.InterfaceByName(bound)
		if err != nil || current.Index != iface.Index || current.Flags&net.FlagUp == 0 {
			return syscall.ENXIO
		}
		var socketError error
		if err := raw.Control(func(fd uintptr) {
			socketError = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, iface.Index)
		}); err != nil {
			return err
		}
		return socketError
	}
	return d, true
}
