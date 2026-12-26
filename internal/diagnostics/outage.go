package diagnostics

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	timeoutResult      = "timed out"
	unreachableNetwork = "network unreachable"
	networkDown        = "network down"
	unreachableHost    = "host unreachable"
	refusedResult      = "connection refused"
)

var ipv4Checks = []string{"1.1.1.1:443", "8.8.8.8:443"}

// Only a completed connection attempt with a recognizable network result
// enters the strong-failure decision. Local resource errors, cancellation and
// absent results cannot establish an outage.
func classifiedFailure(result string) bool {
	switch result {
	case timeoutResult, unreachableNetwork, unreachableHost, refusedResult, networkDown:
		return true
	default:
		return false
	}
}

func measuredFailure(result string) bool {
	return result == "failed" || classifiedFailure(result)
}

func tcpError(parent context.Context, err error) string {
	switch {
	case err == nil:
		return "success"
	case parent.Err() == context.Canceled || errors.Is(err, context.Canceled):
		return "canceled"
	case parent.Err() != nil:
		return "unavailable"
	case errors.Is(err, syscall.ENETDOWN):
		return networkDown
	case errors.Is(err, syscall.ENETUNREACH):
		return unreachableNetwork
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EHOSTDOWN):
		return unreachableHost
	case errors.Is(err, syscall.ECONNREFUSED):
		return refusedResult
	}
	var networkError net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) ||
		(errors.As(err, &networkError) && networkError.Timeout()) {
		return timeoutResult
	}
	return "unavailable"
}

func strongIPv4Failure(s Sample) bool {
	for _, endpoint := range ipv4Checks {
		if !slices.ContainsFunc(s.Probes, func(p Probe) bool {
			return p.Target == endpoint && classifiedFailure(p.Result)
		}) {
			return false
		}
	}
	return true
}

// Observations from the routing table and ifconfig, NOT proof that the VPN
// used this interface or that the router forwarded any packets.
type Underlay struct {
	Interface    string
	Link         string
	IPv4         string
	Gateway      string
	DefaultState string
	Neighbor     string
	GatewayCheck string
}

func physicalIPv4(s Sample, table []route, known bool, addresses map[string][]interfaceAddress, prior *Sample) Underlay {
	u := Underlay{DefaultState: "unavailable", Link: "unknown", IPv4: "unavailable", Neighbor: "not sampled", GatewayCheck: "off"}
	var candidates []route
	if known {
		u.DefaultState = "no physical default observed"
		for _, r := range table {
			if !isDefault(r.Destination) || !lanInterface(r.Interface) ||
				!strings.Contains(r.Flags, "U") || !strings.Contains(r.Flags, "G") || strings.ContainsAny(r.Flags, "BR") {
				continue
			}
			addr, err := netip.ParseAddr(r.Gateway)
			if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() && !addr.IsLinkLocalUnicast() {
				continue
			}
			// Keep one record per interface/gateway, irrespective of scoped flags.
			if !slices.ContainsFunc(candidates, func(old route) bool { return old.Interface == r.Interface && old.Gateway == r.Gateway }) {
				candidates = append(candidates, r)
			}
		}
		var active []route
		for _, r := range candidates {
			if linkState(s, r.Interface) == "active" {
				active = append(active, r)
			}
		}
		if len(active) != 0 {
			candidates = active
		}
		switch len(candidates) {
		case 0:
		case 1:
			u.Interface, u.Gateway, u.DefaultState = candidates[0].Interface, candidates[0].Gateway, "configured candidate"
		default:
			u.DefaultState = "multiple physical defaults; ambiguous"
		}
	}
	// When the previous physical default disappears, check the previous
	// interface's actual current status. Do not carry its old gateway forward.
	if u.Interface == "" && len(candidates) == 0 && prior != nil && prior.Underlay != nil {
		u.Interface = prior.Underlay.Interface
	}
	if u.Interface == "" {
		return u
	}
	u.Link = linkState(s, u.Interface)
	if s.LinksKnown && u.Link != "missing" {
		var ips []string
		for _, a := range addresses[u.Interface] {
			if a.ip.Is4() {
				ips = append(ips, a.ip.String())
			}
		}
		slices.Sort(ips)
		ips = slices.Compact(ips)
		u.IPv4 = "none observed"
		if len(ips) > 0 {
			u.IPv4 = strings.Join(ips[:min(3, len(ips))], ", ")
			if len(ips) > 3 {
				u.IPv4 += " (more)"
			}
		}
	}
	return u
}

// Read cached IPv4 mappings only on the identified gateway's interface.
// Never retain raw link-layer identifiers, nor infer reachability from cache.
func sampleGatewayNeighbor(ctx context.Context, run runner, u Underlay) string {
	if u.DefaultState != "configured candidate" || u.Gateway == "" || ctx.Err() != nil {
		return "unavailable"
	}
	ctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	command := run(ctx, "/usr/sbin/arp", "-an", "-i", u.Interface)
	cache, ok := parseARP(command.output)
	if !command.ok || !ok || strings.TrimSpace(command.stderr) != "" {
		return "unavailable"
	}
	if slices.ContainsFunc(cache, func(n neighbor) bool {
		return n.Interface == u.Interface && n.Address == u.Gateway
	}) {
		return "cached mapping observed"
	}
	return "no completed cached mapping observed"
}

// Guard a single optional local ICMP check. Only an identified, active LAN
// candidate and a private/link-local, on-link IPv4 gateway can be tested.
// Darwin ping -b binds the socket; never retry without that binding. Verify
// the ordinary route is also selected on that interface before sending.
func checkLocalGateway(ctx context.Context, run runner, u Underlay, addresses map[string][]interfaceAddress) string {
	if u.DefaultState != "configured candidate" || u.Link != "active" || !lanInterface(u.Interface) || ctx.Err() != nil {
		return "unavailable"
	}
	gateway, err := netip.ParseAddr(u.Gateway)
	if err != nil || !gateway.Is4() || (!gateway.IsPrivate() && !gateway.IsLinkLocalUnicast()) {
		return "unavailable"
	}
	onLink := false
	for _, addr := range addresses[u.Interface] {
		if !addr.ip.Is4() || !addr.prefix.Contains(gateway) || addr.ip == gateway || addr.prefix.Bits() >= 31 {
			continue
		}
		// Never echo to a subnet's network or broadcast address.
		network := addr.prefix.Masked().Addr().As4()
		raw := gateway.As4()
		isNetwork, isBroadcast := true, true
		for bit := addr.prefix.Bits(); bit < 32; bit++ {
			mask := byte(1 << (7 - bit%8))
			isNetwork = isNetwork && raw[bit/8]&mask == network[bit/8]&mask
			isBroadcast = isBroadcast && raw[bit/8]&mask != 0
		}
		if !isNetwork && !isBroadcast {
			onLink = true
		}
	}
	if !onLink {
		return "unavailable"
	}
	checkCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	command := run(checkCtx, "/sbin/route", "-n", "get", "-inet", gateway.String())
	lookup := parseLookup(command.output, "IPv4", gateway.String())
	if !command.ok || strings.TrimSpace(command.stderr) != "" || lookup.Status != "selected" ||
		lookup.Interface != u.Interface || checkCtx.Err() != nil {
		return "unavailable"
	}
	// A routed gateway-of-gateway is not a direct local comparison.
	for _, line := range lines(command.output) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		if key == "flags" && slices.Contains(strings.Split(strings.Trim(strings.TrimSpace(value), "<>"), ","), "GATEWAY") {
			return "unavailable"
		}
	}
	if next, err := netip.ParseAddr(lookup.Gateway); err == nil && next != gateway {
		return "unavailable"
	}
	reply := run(checkCtx, "/sbin/ping", "-n", "-b", u.Interface, "-c", "1", "-W", "650", "-t", "1", "-m", "1", gateway.String())
	if reply.ok && strings.TrimSpace(reply.stderr) == "" && strings.Contains(reply.output, "1 packets transmitted, 1 packets received") &&
		strings.Contains(reply.output, "bytes from "+gateway.String()+": icmp_seq=") {
		return "replied"
	}
	if strings.Contains(reply.output, "1 packets transmitted, 0 packets received") {
		return "no echo reply (inconclusive)"
	}
	return "unavailable"
}

func physicalChanges(before, after *Sample) []string {
	if before == nil || after == nil || before.Underlay == nil || after.Underlay == nil {
		return nil
	}
	a, b := before.Underlay, after.Underlay
	var out []string
	if a.Interface != "" && a.Interface == b.Interface {
		if a.Link == "active" && (b.Link == "inactive" || b.Link == "missing") {
			out = append(out, "Physical interface "+a.Interface+" changed from active to "+b.Link+".")
		} else if a.Link == "inactive" && b.Link == "active" {
			out = append(out, "Physical interface "+a.Interface+" became active.")
		}
		if a.IPv4 != "unavailable" && b.IPv4 != "unavailable" && a.IPv4 != b.IPv4 {
			out = append(out, "Configured IPv4 address on "+a.Interface+" changed.")
		}
	}
	if a.DefaultState == "configured candidate" {
		if b.DefaultState == "no physical default observed" {
			out = append(out, "Previously observed physical IPv4 default disappeared.")
		} else if b.DefaultState == "configured candidate" && (a.Gateway != b.Gateway || a.Interface != b.Interface) {
			out = append(out, "Physical IPv4 gateway or interface changed.")
		}
	}
	return out
}

type IncidentObservation struct {
	At   time.Time `json:"at"`
	Rows []Row     `json:"rows"`
	Note string    `json:"note"`
}

func newIPv4Incident() *Incident {
	return &Incident{
		Kind: "upstream", DualIPv4: true,
		Title:           "IPv4 TCP failed at both test destinations",
		RequiredTargets: slices.Clone(ipv4Checks),
	}
}

func (capture *Capture) hasOpenIPv4Incident() bool {
	return capture.Active != nil && capture.Active.DualIPv4 ||
		slices.ContainsFunc(capture.OtherOpen, func(i Incident) bool { return i.DualIPv4 })
}

func outageRows(s Sample) []Row {
	rows := sampleEvidence(s)
	if s.Underlay != nil {
		u := s.Underlay
		if u.Interface != "" {
			rows = append(rows, Row{"L2 physical candidate / previous interface", u.Interface + " · " + u.Link}, Row{"L3 configured local IPv4", u.IPv4})
		}
		gateway := u.DefaultState
		if u.Gateway != "" {
			gateway += " · " + u.Gateway
		}
		rows = append(rows, Row{"L3 physical IPv4 default", gateway}, Row{"L2 gateway neighbor cache", u.Neighbor}, Row{"L3 local gateway echo", u.GatewayCheck})
	}
	service := s.VPN
	if service == "none" {
		service = "No service listed"
	}
	peer := s.PeerEvidence
	if peer == "" {
		peer = "Unavailable"
	}
	if s.VPNIPv4 != "" {
		rows = append(rows, Row{"Bracketed IPv4 VPN route + TCP", s.VPNIPv4})
	}
	if s.VPNIPv6 != "" {
		rows = append(rows, Row{"Bracketed IPv6 VPN route + TCP", s.VPNIPv6})
	}
	return append(rows, Row{"macOS VPN service", service}, Row{"VPN peer inspection", peer})
}

func positiveEvidence(s Sample) bool {
	if outsideTCPReached(s) || successfulDirect(s) || s.Underlay != nil && s.Underlay.GatewayCheck == "replied" {
		return true
	}
	if s.Resolver != nil && s.Resolver.UDPResponded {
		return true
	}
	return slices.ContainsFunc(s.Sites, func(site SiteCheck) bool { return site.TCP == "success" }) ||
		slices.ContainsFunc(s.HTTP3, func(check HTTP3Check) bool { return check.State == "Responded" })
}

func positivePoint(s Sample) string {
	if probeResult(s, ipv4Checks[0]) == "success" && probeResult(s, ipv4Checks[1]) == "success" {
		return "Both IPv4 TCP destinations reached. DNS and VPN evidence are separate."
	}
	if outsideTCPReached(s) {
		return "An outside-VPN interface-scoped TCP handshake reached a test destination."
	}
	if summary := siteSummary(s.Sites); strings.Contains(summary, "positive evidence") || strings.Contains(summary, "TCP handshake reached") || strings.Contains(summary, "Some TCP paths reached") {
		return summary
	}
	if slices.ContainsFunc(s.HTTP3, func(check HTTP3Check) bool { return check.State == "Responded" }) {
		return "An HTTP/3 destination replied over UDP."
	}
	if s.Resolver != nil && s.Resolver.UDPResponded {
		return "The configured resolver replied over UDP. See DNS details for the response code."
	}
	if s.Underlay != nil && s.Underlay.GatewayCheck == "replied" {
		return "Positive local response: the gateway answered ICMP during this sample (LAN only)."
	}
	if successfulDirect(s) {
		return "At least one TCP target reached; see address family and destination in the sample."
	}
	return "No successful TCP or local gateway echo response was recorded. Link, route and cached neighbor observations are not reachability."
}

func verifiedIPv4(s *Sample) bool {
	return s != nil && s.DNSResult == "success" &&
		probeResult(*s, ipv4Checks[0]) == "success" && probeResult(*s, ipv4Checks[1]) == "success"
}

func (i *Incident) initializeIPv4(prior, baseline *Sample, s Sample) {
	i.First = outageRows(s)
	i.LastAt, i.LastFailureAt, i.FailureSamples = &s.At, &s.At, 1
	i.LastPositive = s.At.Local().Format("15:04:05") + " · " + positivePoint(s)
	if prior != nil {
		i.Before = outageRows(*prior)
		i.BeforeAt = &prior.At
		i.BeforeLabel = "Prior observed sample"
		if verifiedIPv4(prior) {
			i.BeforeLabel = "Prior working IPv4 sample"
		}
		if !positiveEvidence(s) && positiveEvidence(*prior) {
			i.LastPositive = prior.At.Local().Format("15:04:05") + " · " + positivePoint(*prior) + " (Prior sample; no successful response recorded in first failed sample.)"
		}
	}
	if verifiedIPv4(baseline) && (prior == nil || !prior.At.Equal(baseline.At)) {
		i.WorkingBeforeAt, i.WorkingBefore = &baseline.At, outageRows(*baseline)
		if !positiveEvidence(s) && (prior == nil || !positiveEvidence(*prior)) {
			i.LastPositive = baseline.At.Local().Format("15:04:05") + " · Both IPv4 TCP destinations reached in an earlier working sample. No successful response in the first failed sample."
		}
	}
	local := physicalChanges(prior, &s)
	if len(local) > 0 {
		i.Title = "Physical network changed; IPv4 TCP failed"
		i.Evidence = append(i.Evidence, local...)
	}
	tunnel := true
	for _, endpoint := range ipv4Checks {
		p := pathFor(s, probeHost(endpoint))
		tunnel = tunnel && p.Status == "selected" && tunnelInterface(p.Interface)
	}
	i.Evidence = append(i.Evidence, "Both fixed literal IPv4 destinations failed to complete TCP. See their error classes below; an IPv6 no-route is not part of this decision.")
	if slices.ContainsFunc(s.Probes, func(p Probe) bool { return p.Result == refusedResult }) {
		i.Evidence = append(i.Evidence, "A refusal is a rejected TCP connection, not proof that packets could not reach the network.")
	}
	if tunnel {
		i.Evidence = append(i.Evidence, "Both IPv4 route lookups selected tunnel-like interfaces; this does not prove the packet path.")
	}
	if s.DNSResult == "timed out" || s.DNSResult == "failed" {
		i.Evidence = append(i.Evidence, "System name lookup also "+s.DNSResult+". DNS alone cannot explain failures to literal IP addresses.")
	}
	if prior == nil {
		i.Evidence = append(i.Evidence, "Monitoring began without a prior sample. True onset is unknown.")
	} else {
		i.Evidence = append(i.Evidence, changes(prior, s)...)
	}
	i.Causes = "The local network, VPN path or policy, router or upstream provider may explain this. The remote VPN and provider are not independently verified. No evidence of a hack is established by these observations."
	if s.Underlay != nil && s.Underlay.GatewayCheck == "replied" {
		i.Causes = "The local gateway replied during this sample. That narrows the problem beyond a complete loss of local LAN response, but does not prove router forwarding, VPN egress or provider health. No evidence of a hack is established by these observations."
	}
	i.TryNext = "Open the traceback for local link, gateway response, tunnel routes and TCP/DNS side by side. Keep watching for recovery. An unanswered gateway echo is inconclusive; enable the optional local gateway check before a future watch if it was off. The optional outside-VPN TCP comparison can help distinguish sampled paths. 5G carrier and signal remain unverified."
}

func observationSignature(s Sample) string {
	var values []string
	for _, path := range s.Paths {
		values = append(values, path.Target, path.Status, path.Interface, path.Fingerprint, s.NextHops[path.Target])
	}
	for _, p := range s.Probes {
		values = append(values, p.Target, p.Result)
	}
	values = append(values, s.DNSResult, s.DNSConfig, s.Defaults[0], s.Defaults[1], s.VPN, s.PeerEvidence, s.VPNIPv4, s.VPNIPv6)
	if o := s.Resolver; o != nil {
		values = append(values, o.Address, o.Scope, o.Route, o.Direct)
	}
	if u := s.Underlay; u != nil {
		values = append(values, u.Interface, u.Link, u.IPv4, u.Gateway, u.DefaultState, u.Neighbor, u.GatewayCheck)
	}
	return strings.Join(values, "\x00")
}

func (i *Incident) updateIPv4(previous *Sample, s Sample) {
	i.LastAt = &s.At
	if strongIPv4Failure(s) {
		i.FailureSamples++
		i.LastFailureAt = &s.At
	}
	// Preserve the most recent sampled positive point, including a partial
	// restoration, rather than erasing it on a later unavailable observation.
	if positiveEvidence(s) {
		i.LastPositive = s.At.Local().Format("15:04:05") + " · " + positivePoint(s)
	}
	if previous == nil || observationSignature(*previous) == observationSignature(s) {
		return
	}
	local := physicalChanges(previous, &s)
	if len(local) > 0 && i.Title != "Physical network changed; IPv4 TCP failed" && i.Title != "IPv4 TCP failed; physical network changed during capture" {
		i.Title = "IPv4 TCP failed; physical network changed during capture"
		i.Evidence = append([]string{"During capture at " + s.At.Local().Format("15:04:05") + ": " + strings.Join(local, " ")}, i.Evidence...)
	}
	notes := append(local, changes(previous, s)...)
	note := strings.Join(notes, " ")
	if note == "" {
		note = "Observed check or availability changed."
	}
	i.During = append(i.During, IncidentObservation{s.At, outageRows(s), note})
	if len(i.During) > 6 {
		i.During = lastN(i.During, 6)
		i.OmittedChanges++
	}
}
