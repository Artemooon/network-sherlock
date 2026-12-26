package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

type DirectTCPComparison struct {
	Interface string
	Status    string
	Probes    []Probe
}

// Only compare paths at the start of a measured IPv4 interruption or when
// the user reports an outage. A manual incident already had its opportunity.
func (c *Capture) wantsDirectTCP(s Sample, marked bool) bool {
	if c.hasOpenIPv4Incident() || c.Active != nil && c.Active.Kind == "reported" {
		return false
	}
	return marked || strongIPv4Failure(s)
}

func compareDirectTCP(ctx context.Context, run runner, window vpnWindow, service vpnService, uplink Underlay) *DirectTCPComparison {
	skip := func(reason string) *DirectTCPComparison {
		return &DirectTCPComparison{Status: "Not tested · " + reason}
	}
	tunnel := window.after.lookup(probeHost(ipv4Checks[0])).Interface
	if !tunnelInterface(tunnel) || !matchedProbeInterface(window, tunnel) {
		return skip("both ordinary IPv4 routes must consistently select the same tunnel")
	}
	if service.status == "connecting" || service.status == "disconnecting" {
		return skip("VPN service was changing")
	}
	address, err := netip.ParseAddr(uplink.IPv4)
	gateway, gatewayErr := netip.ParseAddr(uplink.Gateway)
	if uplink.DefaultState != "configured candidate" || !lanInterface(uplink.Interface) ||
		uplink.Link != "active" || err != nil || !address.Is4() ||
		!address.IsGlobalUnicast() || gatewayErr != nil || !gateway.Is4() || gateway == address {
		return skip("no unambiguous active Wi-Fi or Ethernet IPv4 path")
	}
	dialer, ok := physicalTCPDialer(uplink.Interface)
	if !ok || dialer.Control == nil {
		return skip("physical interface socket binding unavailable")
	}

	ctx, cancel := context.WithTimeout(ctx, 2300*time.Millisecond)
	defer cancel()
	before := observeDirectTCPPath(ctx, run, uplink)
	if reason := before.issue(window.after, tunnel, uplink, address, gateway); reason != "" {
		return skip(reason)
	}
	if service.status != "unknown" && before.serviceStatus != service.status {
		return skip("VPN service state changed before the comparison")
	}
	if ctx.Err() != nil {
		return skip("sample ended before the comparison")
	}

	probes := make([]Probe, len(ipv4Checks))
	var group sync.WaitGroup
	for i, target := range ipv4Checks {
		group.Go(func() {
			p := Probe{Target: target, Result: "not tested · sample ended"}
			defer func() { probes[i] = p }()
			dialCtx, stop := context.WithTimeout(ctx, 1100*time.Millisecond)
			defer stop()
			if dialCtx.Err() != nil {
				return
			}
			start := time.Now()
			conn, err := dialer.DialContext(dialCtx, "tcp4", target)
			p.Millis = time.Since(start).Milliseconds()
			p.Result = tcpError(ctx, err)
			if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
				p.Result = "blocked · permission or policy"
			}
			if conn != nil {
				_ = conn.Close()
			}
		})
	}
	group.Wait()

	after := observeDirectTCPPath(ctx, run, uplink)
	if reason := after.issue(before.routes, tunnel, uplink, address, gateway); reason != "" {
		return &DirectTCPComparison{Status: "Inconclusive · " + reason}
	}
	if before.serviceState != after.serviceState || ctx.Err() != nil {
		return &DirectTCPComparison{Status: "Inconclusive · VPN service state changed or the sample ended"}
	}
	return &DirectTCPComparison{
		Interface: uplink.Interface,
		Status:    "Interface-scoped IPv4 TCP · VPN and network policies still apply",
		Probes:    probes,
	}
}

type directTCPPath struct {
	routes        routeSnapshot
	uplink        Underlay
	serviceStatus string
	serviceState  string
	transitioning bool
	scopedOK      bool
}

func observeDirectTCPPath(ctx context.Context, run runner, uplink Underlay) directTCPPath {
	var path directTCPPath
	var table []route
	var tableOK bool
	scopes := make([]bool, len(ipv4Checks))
	var checks sync.WaitGroup
	checks.Go(func() { path.routes = observeRoutes(ctx, run, false) })
	checks.Go(func() {
		command := run(ctx, "/usr/sbin/netstat", "-rnW", "-f", "inet")
		if command.ok && strings.TrimSpace(command.stderr) == "" {
			table, tableOK = parseRoutes(command.output, "IPv4")
		}
	})
	checks.Go(func() {
		command := run(ctx, "/usr/sbin/scutil", "--nc", "list")
		if !command.ok || strings.TrimSpace(command.stderr) != "" || strings.TrimSpace(command.output) == "" {
			return
		}
		path.serviceStatus = parseVPNServices(command.output)
		path.serviceState = fingerprint(command.output)
		for _, line := range lines(command.output) {
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
			// The summary can say "connected" even while another service
			// is changing. Do not permit that transition during a comparison.
			if strings.HasPrefix(line, "(Connecting)") || strings.HasPrefix(line, "(Disconnecting)") {
				path.transitioning = true
			}
		}
	})
	for i, target := range ipv4Checks {
		checks.Go(func() { scopes[i] = scopedDirectRoute(ctx, run, target, uplink) })
	}
	checks.Wait()
	path.uplink = physicalIPv4(Sample{Links: path.routes.links, LinksKnown: path.routes.known},
		table, tableOK, path.routes.addresses, nil)
	path.scopedOK = !slices.Contains(scopes, false)
	return path
}

func (p directTCPPath) issue(previous routeSnapshot, tunnel string, uplink Underlay, address, gateway netip.Addr) string {
	if p.uplink.DefaultState != "configured candidate" || p.uplink.Link != "active" ||
		p.uplink.Interface != uplink.Interface || p.uplink.IPv4 != uplink.IPv4 || p.uplink.Gateway != uplink.Gateway {
		return "physical IPv4 default changed, is ambiguous or could not be observed"
	}
	if p.serviceState == "" || p.transitioning {
		return "VPN service state changed or could not be read"
	}
	if !stableDirectTCPPath(previous, p.routes, tunnel, uplink.Interface, address, gateway) {
		return "physical address or ordinary tunnel route changed or could not be rechecked"
	}
	if !p.scopedOK {
		return "both test destinations need a matching scoped route"
	}
	return ""
}

func stableDirectTCPPath(a, b routeSnapshot, tunnel, uplink string, address, gateway netip.Addr) bool {
	// Require the same single usable IPv4 address and subnet throughout.
	get := func(snapshot routeSnapshot) (interfaceAddress, bool) {
		if linkState(Sample{Links: snapshot.links, LinksKnown: snapshot.known}, uplink) != "active" {
			return interfaceAddress{}, false
		}
		var found interfaceAddress
		for _, item := range snapshot.addresses[uplink] {
			if item.ip.Is4() && item.ip.IsGlobalUnicast() {
				if found.ip.IsValid() && found != item {
					return interfaceAddress{}, false
				}
				found = item
			}
		}
		return found, found.ip == address && found.prefix.Contains(gateway)
	}
	x, xOK := get(a)
	y, yOK := get(b)
	return xOK && yOK && x == y && matchedProbeInterface(vpnWindow{before: a, after: b}, tunnel)
}

func scopedDirectRoute(ctx context.Context, run runner, target string, uplink Underlay) bool {
	if ctx.Err() != nil {
		return false
	}
	host := probeHost(target)
	command := run(ctx, "/sbin/route", "-n", "get", "-inet", "-ifscope", uplink.Interface, host)
	route := parseLookup(command.output, "IPv4", host)
	return ctx.Err() == nil && command.ok && strings.TrimSpace(command.stderr) == "" &&
		route.Status == "selected" && route.Interface == uplink.Interface && route.Gateway == uplink.Gateway
}

func directTCPRows(c *DirectTCPComparison) []Row {
	if c == nil {
		return nil
	}
	status := c.Status
	if c.Interface != "" {
		status += " · " + c.Interface
	}
	rows := []Row{{"Outside-VPN TCP comparison", status}}
	for _, p := range c.Probes {
		value := p.Result
		if p.Result == "success" {
			value = fmt.Sprintf("handshake reached · %d ms", p.Millis)
		}
		rows = append(rows, Row{"Outside-VPN TCP · " + p.Target, value})
	}
	return rows
}

func outsideTCPReached(s Sample) bool {
	if s.DirectTCP != nil {
		for _, p := range s.DirectTCP.Probes {
			if p.Result == "success" {
				return true
			}
		}
	}
	return false
}

func directTCPSummary(s Sample) string {
	if !strongIPv4Failure(s) || s.DirectTCP == nil {
		return ""
	}
	if outsideTCPReached(s) {
		return "An interface-scoped TCP check reached a destination while both ordinary checks failed. This suggests a difference between the sampled paths or policies."
	}
	for _, p := range s.DirectTCP.Probes {
		if classifiedFailure(p.Result) {
			return "Neither comparison produced a successful TCP handshake. VPN policy, local network and upstream causes remain unresolved."
		}
	}
	return ""
}
