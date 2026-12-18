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

	"golang.org/x/net/dns/dnsmessage"
)

type ResolverObservation struct {
	Address        string
	Scope          string
	Route          string
	Direct         string
	UDPResponded   bool `json:",omitempty"`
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
func compareResolver(ctx context.Context, run runner, o ResolverObservation, window vpnWindow, service vpnService) (string, bool) {
	if !o.eligible {
		return "skipped — resolver or scoped route not unambiguous (IPv4 only)", false
	}
	iface := o.lookup.Interface
	if !matchedProbeInterface(window, iface) {
		return "skipped — resolver does not match both selected IPv4 routes", false
	}

	// Check the configured default and its ordinary route again immediately
	// before sending, with bounded numeric lookup; no third-party fallback.
	checkCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	command := run(checkCtx, "/usr/sbin/scutil", "--dns")
	if !command.ok || strings.TrimSpace(command.stderr) != "" {
		return "skipped — resolver reread unavailable", false
	}
	resolvers, known := parseResolvers(command.output)
	now := observeResolver(checkCtx, run, resolvers, known, true)
	if !now.eligible || now.Address != o.Address || now.Scope != o.Scope || now.lookup != o.lookup {
		return "skipped — resolver or route changed", false
	}
	if tunnelInterface(iface) {
		verified, reason := selectedUDPTunnel(checkCtx, run, window, service)
		if verified != iface {
			return "skipped — " + reason, false
		}
		return queryConfiguredDNS(checkCtx, o.Address, iface, false)
	}
	if !plainResolverPath(checkCtx, run, window, service, iface) {
		return "skipped — ordinary resolver path could not be verified", false
	}
	// Preserve the ordinary system-selected route. Binding to a physical
	// interface could pin the query outside a VPN that starts concurrently.
	return queryConfiguredDNS(checkCtx, o.Address, "", true)
}

func plainResolverPath(ctx context.Context, run runner, window vpnWindow, service vpnService, iface string) bool {
	if !lanInterface(iface) || (service.status != "none" && service.status != "disconnected") ||
		!matchedProbeInterface(window, iface) {
		return false
	}
	plain := func(snapshot routeSnapshot) bool {
		if !snapshot.known {
			return false
		}
		active := false
		for _, link := range snapshot.links {
			if tunnelInterface(link.Name) && link.State != "inactive" {
				return false
			}
			if link.Name == iface && link.State == "active" {
				active = true
			}
		}
		return active
	}
	if !plain(window.before) || !plain(window.after) {
		return false
	}
	fresh := observeRoutes(ctx, run, false)
	if !plain(fresh) || !matchedProbeInterface(vpnWindow{before: window.after, after: fresh}, iface) {
		return false
	}
	command := run(ctx, "/usr/sbin/scutil", "--nc", "list")
	return command.ok && strings.TrimSpace(command.stderr) == "" &&
		observedVPNService(command.output).status == service.status && ctx.Err() == nil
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

func dnsReply(question, response []byte) (string, bool) {
	if len(question) < 12 || len(response) < len(question) || len(response) > 512 ||
		!bytes.Equal(question[:2], response[:2]) || !bytes.Equal(question[12:], response[12:len(question)]) ||
		binary.BigEndian.Uint16(response[4:6]) != 1 {
		return "unavailable — unmatched response", false
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	if flags&0x8000 == 0 || flags&0x7800 != 0 {
		return "unavailable — invalid response", false
	}
	if flags&0x0200 != 0 {
		return "truncated UDP response · resolution unchecked", true
	}
	if !validDNSSections(response, len(question)) {
		return "unavailable — malformed DNS response", false
	}
	switch flags & 0xf {
	case 0:
		return "NOERROR response · resolution unchecked", true
	case 2:
		return "SERVFAIL response", true
	case 3:
		return "NXDOMAIN response", true
	case 5:
		return "REFUSED response", true
	default:
		return fmt.Sprintf("DNS response · RCODE %d", flags&0xf), true
	}
}

// Check exact wire framing before decoding declared sections. The DNS
// decoder interprets compressed names and typed bodies. The framing check
// also rejects bodies that overrun their own RDLENGTH or trailing bytes.
func validDNSSections(response []byte, offset int) bool {
	total := 0
	for i := 6; i < 12; i += 2 {
		total += int(binary.BigEndian.Uint16(response[i : i+2]))
	}
	if total > (len(response)-offset)/11 {
		return false
	}
	for range total {
		header := dnsNameEnd(response, offset)
		if header < 0 || header+10 > len(response) {
			return false
		}
		kind := dnsmessage.Type(binary.BigEndian.Uint16(response[header:]))
		length := int(binary.BigEndian.Uint16(response[header+8:]))
		start := header + 10
		offset = start + length
		if offset > len(response) || !validDNSBody(kind, response[start:offset]) {
			return false
		}
	}
	var message dnsmessage.Message
	return offset == len(response) && message.Unpack(response) == nil
}

// Find where a name ends on the wire. The full decoder checks where
// compression pointers lead. This helper never follows pointers.
func dnsNameEnd(data []byte, start int) int {
	for start >= 0 && start < len(data) {
		size := int(data[start])
		start++
		switch {
		case size == 0:
			return start
		case size&0xc0 == 0xc0 && start < len(data):
			return start + 1
		case size <= 63:
			start += size
		default:
			return -1
		}
	}
	return -1
}

func validDNSBody(kind dnsmessage.Type, data []byte) bool {
	switch kind {
	case dnsmessage.TypeA:
		return len(data) == 4
	case dnsmessage.TypeAAAA:
		return len(data) == 16
	case dnsmessage.TypeNS, dnsmessage.TypeCNAME, dnsmessage.TypePTR:
		return dnsNameEnd(data, 0) == len(data)
	case dnsmessage.TypeMX:
		return dnsNameEnd(data, 2) == len(data)
	case dnsmessage.TypeSRV:
		return dnsNameEnd(data, 6) == len(data)
	case dnsmessage.TypeSOA:
		first := dnsNameEnd(data, 0)
		second := dnsNameEnd(data, first)
		return second >= 0 && second+20 == len(data)
	default:
		return true
	}
}

func queryConfiguredDNS(ctx context.Context, address, bound string, plainVerified bool) (string, bool) {
	if !tunnelInterface(bound) && !(bound == "" && plainVerified) {
		return "skipped — tunnel binding required", false
	}
	dialer, ok := resolverDialer(bound)
	if !ok || (bound != "" && dialer.Control == nil) {
		return "unavailable — required socket binding unsupported", false
	}
	question, err := dnsQuestion()
	if err != nil || ctx.Err() != nil {
		return "unavailable", false
	}
	conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(address, "53"))
	if err != nil {
		return "unavailable — socket or route not available", false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil || ctx.Err() != nil {
		return "unavailable", false
	}
	if n, err := conn.Write(question); err != nil || n != len(question) {
		return "unavailable — query not sent", false
	}
	var response [513]byte
	n, err := conn.Read(response[:])
	if ctx.Err() == context.Canceled {
		return "canceled", false
	}
	if err != nil {
		if nerr, ok := err.(net.Error); ok && nerr.Timeout() || ctx.Err() == context.DeadlineExceeded {
			return "timed out — no validated reply before deadline", false
		}
		return "unavailable — no validated reply", false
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
