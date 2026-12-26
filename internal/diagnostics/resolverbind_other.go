//go:build !darwin

package diagnostics

import "net"

// No live DNS comparison on an unsupported platform.
func resolverDialer(string) (net.Dialer, bool) { return net.Dialer{}, false }

func physicalTCPDialer(string) (net.Dialer, bool) { return net.Dialer{}, false }
