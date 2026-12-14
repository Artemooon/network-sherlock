package diagnostics

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type ResolverObservation struct {
	Address        string
	Scope          string
	Route          string
	Direct         string
	scopeInterface string
	lookup         routeLookup
	eligible       bool
}

func observeResolver(ctx context.Context, run runner, resolvers []resolver, known, lookupRoute bool) ResolverObservation {
	o := ResolverObservation{Address: "unavailable", Scope: "unavailable", Route: "unavailable", Direct: "off"}
	if !known {
		return o
	}
	var defaults []resolver
	var supplementalMatch bool
	for _, r := range resolvers {
		if r.Group != "Standard" {
			continue
		}
		domain := ""
		for _, f := range r.Details {
			if name, value, _ := strings.Cut(f, " "); name == "domain" {
				domain = strings.ToLower(strings.TrimSuffix(value, "."))
			}
		}
		if domain == "" {
			defaults = append(defaults, r)
		} else if dnsName == domain || strings.HasSuffix(dnsName, "."+domain) {
			supplementalMatch = true
		}
	}
	if len(defaults) == 0 {
		o.Address = "no default resolver identified"
		return o
	}
	o.Scope = "Default configuration; no interface specified"
	var scoped bool
	for _, f := range defaults[0].Details {
		key, value, _ := strings.Cut(f, " ")
		switch key {
		case "nameserver[0]":
			if ip, err := netip.ParseAddr(value); err == nil {
				o.Address = ip.String()
			}
		case "if_index":
			fields := strings.Fields(value)
			if len(fields) == 2 && strings.HasPrefix(fields[1], "(") && strings.HasSuffix(fields[1], ")") &&
				interfacePattern.MatchString(strings.Trim(fields[1], "()")) {
				o.scopeInterface = strings.Trim(fields[1], "()")
				o.Scope = "Configured interface " + o.scopeInterface
			} else {
				o.Scope = "Configured interface scope unavailable"
			}
		case "flags":
			scoped = strings.Contains(value, "Scoped")
		}
	}
	if len(defaults) > 1 {
		o.Scope += " · multiple default candidates"
	}
	if scoped && o.scopeInterface == "" {
		o.Scope = "Configured scoped interface unavailable"
	}
	if !lookupRoute {
		o.Route = "not sampled"
		return o
	}
	ip, err := netip.ParseAddr(o.Address)
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
		return o
	}
	family, flag := "IPv4", "-inet"
	if ip.Is6() {
		family, flag = "IPv6", "-inet6"
	}
	routeCtx, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	command := run(routeCtx, "/sbin/route", "-n", "get", flag, ip.String())
	raw := command.stderr
	if command.ok {
		raw = command.output + "\n" + raw
	}
	o.lookup = parseLookup(raw, family, ip.String())
	o.Route = o.lookup.Status
	if o.lookup.Interface != "" {
		o.Route += " · " + o.lookup.Interface
	}
	o.eligible = command.ok && len(defaults) == 1 && !supplementalMatch && (!scoped || o.scopeInterface != "") &&
		!strings.Contains(o.Scope, "unavailable") && o.lookup.Status == "selected" &&
		(o.scopeInterface == "" || o.scopeInterface == o.lookup.Interface) && ip.Is4() &&
		ip.IsGlobalUnicast() && !ip.IsLoopback()
	return o
}

func resolverRows(o *ResolverObservation) []Row {
	if o == nil {
		return nil
	}
	return []Row{{"First configured default DNS", o.Address}, {"Configured DNS scope", o.Scope},
		{"Kernel route to that resolver", o.Route}, {"Direct DNS A · " + dnsName, o.Direct}}
}

// Permit one fixed DNS question only if the same intended route is clear.
// Tunnel use is accepted only when both IPv4 endpoint routes bracketing the
// sample matched the resolver's tunnel. No direct physical fallback on a VPN.
func compareResolver(ctx context.Context, run runner, o ResolverObservation, window vpnWindow, service vpnService) string {
	if !o.eligible {
		return "skipped — resolver or scoped route not unambiguous (IPv4 only)"
	}
	iface := o.lookup.Interface
	tunnel := tunnelInterface(iface)
	for _, endpoint := range ipv4Checks {
		host := probeHost(endpoint)
		a, b := window.before.lookup(host), window.after.lookup(host)
		if a != b || b.Status != "selected" || b.Interface != iface ||
			!window.before.hasInterface(iface) || !window.after.hasInterface(iface) {
			return "skipped — resolver and sampled IPv4 route not matched"
		}
		if tunnel && !sameTunnelPath(window.before, window.after, host) {
			return "skipped — tunnel changed or unavailable"
		}
	}
	if !tunnel && (!lanInterface(iface) || (service.status != "none" && service.status != "disconnected") ||
		o.scopeInterface != "" && o.scopeInterface != iface) {
		return "skipped — VPN or intended network scope uncertain"
	}
	// Check the configured default and its ordinary route again immediately
	// before sending, with bounded numeric lookup; no third-party fallback.
	checkCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	command := run(checkCtx, "/usr/sbin/scutil", "--dns")
	if !command.ok || strings.TrimSpace(command.stderr) != "" {
		return "skipped — resolver reread unavailable"
	}
	resolvers, known := parseResolvers(command.output)
	now := observeResolver(checkCtx, run, resolvers, known, true)
	if !now.eligible || now.Address != o.Address || now.Scope != o.Scope || now.lookup != o.lookup {
		return "skipped — resolver or route changed"
	}
	if checkCtx.Err() != nil {
		return "unavailable — sample budget elapsed"
	}
	// Only a tunnel uses an interface-bound DNS socket. On a non-VPN
	// physical network ordinary routing continues to respect any new policy.
	bound := ""
	if tunnel {
		bound = iface
	}
	return queryConfiguredDNS(checkCtx, o.Address, bound)
}

func dnsQuestion() ([]byte, error) {
	question := make([]byte, 12)
	if _, err := rand.Read(question[:2]); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(question[2:], 0x0100) // standard recursive query
	binary.BigEndian.PutUint16(question[4:], 1)
	for _, label := range strings.Split(dnsName, ".") {
		question = append(question, byte(len(label)))
		question = append(question, label...)
	}
	return append(question, 0, 0, 1, 0, 1), nil // A / IN
}

func dnsReply(question, response []byte) string {
	if len(response) < len(question) || len(response) > 512 ||
		!bytes.Equal(question[:2], response[:2]) || !bytes.Equal(question[12:], response[12:len(question)]) ||
		binary.BigEndian.Uint16(response[4:6]) != 1 {
		return "unavailable — unmatched response"
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	if flags&0x8000 == 0 || flags&0x7800 != 0 {
		return "unavailable — invalid response"
	}
	if flags&0x0200 != 0 {
		return "truncated response (no retry)"
	}
	switch flags & 0xf {
	case 0:
		return fmt.Sprintf("NOERROR response · %d answer records reported", binary.BigEndian.Uint16(response[6:8]))
	case 2:
		return "SERVFAIL response"
	case 3:
		return "NXDOMAIN response"
	case 5:
		return "REFUSED response"
	default:
		return fmt.Sprintf("DNS response · RCODE %d", flags&0xf)
	}
}

func queryConfiguredDNS(ctx context.Context, address, bound string) string {
	dialer, ok := resolverDialer(bound)
	if !ok {
		return "unavailable — required socket binding unsupported"
	}
	question, err := dnsQuestion()
	if err != nil || ctx.Err() != nil {
		return "unavailable"
	}
	conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(address, "53"))
	if err != nil {
		return "unavailable — socket or route not available"
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil || ctx.Err() != nil {
		return "unavailable"
	}
	if n, err := conn.Write(question); err != nil || n != len(question) {
		return "unavailable — query not sent"
	}
	var response [513]byte
	n, err := conn.Read(response[:])
	if ctx.Err() == context.Canceled {
		return "canceled"
	}
	if err != nil {
		if nerr, ok := err.(net.Error); ok && nerr.Timeout() || ctx.Err() == context.DeadlineExceeded {
			return "timed out — no validated reply before deadline"
		}
		return "unavailable — no validated reply"
	}
	return dnsReply(question, response[:n])
}

func (capture *Capture) wantsDNSComparison(s Sample) bool {
	if strongIPv4Failure(s) {
		return !capture.hasOpenIPv4Incident()
	}
	if (s.DNSResult != "failed" && s.DNSResult != "timed out") || !successfulDirect(s) {
		return false
	}
	open := append(slices.Clone(capture.OtherOpen), Incident{})
	if capture.Active != nil {
		open[len(open)-1] = *capture.Active
	}
	return !slices.ContainsFunc(open, func(i Incident) bool { return i.Kind == "dns" })
}
