package diagnostics

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Fixed, separately disclosed, independently operated domain names. One
// IPv4 address, one TCP and TLS handshake at most per site and incident.
var siteTargets = []string{"github.com", "www.google.com", "www.wikipedia.org"}

type SiteCheck struct {
	Domain  string
	DNS     string
	Address string
	Route   string
	TCP     string
	TLS     string
}

// Restrict site connections to normal public unicast IPv4 addresses. DNS may
// return local or special-use addresses; never connect to them as a site test.
func publicSiteIPv4(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() {
		return false
	}
	// IANA special-use / non-public IPv4 networks, including CGNAT,
	// protocol assignments, documentation and benchmarking space.
	n := binary.BigEndian.Uint32(a.AsSlice())
	prefixes := []struct {
		prefix uint32
		bits   uint
	}{
		{0x00000000, 8}, {0x64400000, 10}, {0xa9fe0000, 16}, {0xc0000000, 24},
		{0xc0000200, 24}, {0xc0586300, 24}, {0xc6120000, 15}, {0xc6336400, 24},
		{0xcb007100, 24}, {0xe0000000, 4}, {0xf0000000, 4},
	}
	for _, p := range prefixes {
		if n>>(32-p.bits) == p.prefix>>(32-p.bits) {
			return false
		}
	}
	return true
}

func matchedProbeInterface(window vpnWindow, iface string) bool {
	for _, endpoint := range ipv4Checks {
		host := probeHost(endpoint)
		a, b := window.before.lookup(host), window.after.lookup(host)
		if a != b || b.Status != "selected" || b.Interface != iface ||
			!window.before.hasInterface(iface) || !window.after.hasInterface(iface) {
			return false
		}
		if tunnelInterface(iface) && !sameTunnelPath(window.before, window.after, host) {
			return false
		}
	}
	return true
}

func collectSites(ctx context.Context, run runner, window vpnWindow, service vpnService) []SiteCheck {
	ctx, cancel := context.WithTimeout(ctx, 2300*time.Millisecond)
	defer cancel()
	out := make([]SiteCheck, len(siteTargets))
	var wg sync.WaitGroup
	for i, domain := range siteTargets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = compareSite(ctx, run, domain, window, service)
		}()
	}
	wg.Wait()
	return out
}

func compareSite(ctx context.Context, run runner, domain string, window vpnWindow, service vpnService) SiteCheck {
	o := SiteCheck{Domain: domain, DNS: "unavailable", Route: "skipped", TCP: "skipped", TLS: "skipped"}
	if ctx.Err() != nil {
		return o
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 900*time.Millisecond)
	command := run(dnsCtx, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", domain)
	cancel()
	o.DNS = resolveResult(command)
	if o.DNS != "success" {
		return o
	}
	// Use exactly the first eligible address returned by the macOS lookup.
	for _, line := range lines(command.output) {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "ip_address" {
			continue
		}
		if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil && publicSiteIPv4(address) {
			o.Address = address.String()
			break
		}
	}
	if o.Address == "" {
		o.DNS = "resolved; no eligible public IPv4 address"
		return o
	}
	o.DNS = "resolved (cache possible)"
	routeCtx, stop := context.WithTimeout(ctx, 400*time.Millisecond)
	route := run(routeCtx, "/sbin/route", "-n", "get", "-inet", o.Address)
	stop()
	lookup := parseLookup(route.output+"\n"+route.stderr, "IPv4", o.Address)
	o.Route = lookup.Status
	if lookup.Interface != "" {
		o.Route += " · " + lookup.Interface
	}
	if !route.ok || lookup.Status != "selected" || !matchedProbeInterface(window, lookup.Interface) {
		o.TCP = "skipped — route/scope not matched"
		return o
	}
	bound := ""
	if tunnelInterface(lookup.Interface) {
		bound = lookup.Interface
	} else if !lanInterface(lookup.Interface) || service.status != "none" && service.status != "disconnected" {
		o.TCP = "skipped — VPN/route scope uncertain"
		return o
	}
	dialer, ok := resolverDialer(bound)
	if !ok || ctx.Err() != nil {
		o.TCP = "unavailable"
		return o
	}
	tcpCtx, tcpCancel := context.WithTimeout(ctx, 1*time.Second)
	conn, err := dialer.DialContext(tcpCtx, "tcp4", net.JoinHostPort(o.Address, "443"))
	o.TCP = tcpError(ctx, err)
	tcpCancel()
	if err != nil {
		return o
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil || ctx.Err() != nil {
		o.TLS = "unavailable"
		return o
	}
	// System root validation and normal hostname verification. No HTTP,
	// credentials, redirects, application requests or certificate logging.
	tlsConn := tls.Client(conn, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		var certError *tls.CertificateVerificationError
		switch {
		case errors.As(err, &certError):
			o.TLS = "certificate validation failed"
		case ctx.Err() == context.Canceled:
			o.TLS = "canceled"
		case ctx.Err() == context.DeadlineExceeded:
			o.TLS = "timed out / sample budget elapsed"
		default:
			o.TLS = "handshake failed"
		}
		return o
	}
	o.TLS = "handshake and certificate validation succeeded"
	return o
}

func siteRows(sites []SiteCheck) []Row {
	var rows []Row
	for _, s := range sites {
		route := s.Route
		if s.Address != "" {
			route = s.Address + " · " + route
		}
		rows = append(rows, Row{s.Domain, "System DNS: " + s.DNS + " · L3 route: " + route + " · TCP:443: " + s.TCP + " · TLS: " + s.TLS + " · HTTP not tested"})
	}
	return rows
}

func siteSummary(sites []SiteCheck) string {
	if len(sites) == 0 {
		return ""
	}
	var reached, tlsOK, failed int
	for _, s := range sites {
		if s.TCP == "success" {
			reached++
		}
		if s.TLS == "handshake and certificate validation succeeded" {
			tlsOK++
		}
		if s.DNS == "failed" || s.DNS == "timed out" || classifiedFailure(s.TCP) ||
			s.TLS == "certificate validation failed" || s.TLS == "handshake failed" {
			failed++
		}
	}
	switch {
	case reached > 0 && failed > 0:
		return "Named-site results are mixed. Some TCP paths reached while another stage failed; inspect each site's DNS, route, TCP and TLS results."
	case tlsOK > 0:
		return "At least one named site completed TLS and certificate validation. That is positive evidence for its tested path, not HTTP/browser success."
	case reached > 0:
		return "At least one named-site TCP handshake reached. TLS/HTTP and browser behavior are separate."
	case failed >= 2:
		return "Several named sites had measured stage failures. A shared resolver or network path may explain them; operator independence does not mean path independence."
	case failed == 1:
		return "A named site had a measured stage failure in this sample; other paths were not established by that result."
	default:
		return "Named-site comparison was unavailable or skipped; no site failure is established by an absent measurement."
	}
}
