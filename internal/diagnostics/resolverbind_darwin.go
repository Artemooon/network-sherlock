package diagnostics

import (
	"net"
	"syscall"
)

// Resolver and named-site checks may bind only to a tunnel. An empty
// interface preserves the ordinary system route.
func resolverDialer(bound string) (net.Dialer, bool) {
	d := net.Dialer{}
	if bound == "" {
		return d, true
	}
	if !tunnelInterface(bound) {
		return d, false
	}
	return interfaceIPv4Dialer(bound)
}

func physicalTCPDialer(bound string) (net.Dialer, bool) {
	if !lanInterface(bound) {
		return net.Dialer{}, false
	}
	return interfaceIPv4Dialer(bound)
}

// IP_BOUND_IF applies to this socket only. A binding error stops the dial.
func interfaceIPv4Dialer(bound string) (net.Dialer, bool) {
	d := net.Dialer{}
	iface, err := net.InterfaceByName(bound)
	if err != nil || iface.Index <= 0 {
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
