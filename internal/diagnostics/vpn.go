package diagnostics

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

type routeSnapshot struct {
	lookups   []routeLookup
	links     []Link
	known     bool
	addresses map[string][]interfaceAddress
	localMACs map[string]string
}

type probeCollector func(context.Context, runner) ([]Probe, string, Section)

type vpnWindow struct {
	before, after    routeSnapshot
	probes           []Probe
	dns              string
	probeSection     Section
	wgReadings       map[string]wireGuardReading
	inspectRequested bool
}

func observeRoutes(ctx context.Context, run runner, full bool) routeSnapshot {
	snapshot := routeSnapshot{lookups: make([]routeLookup, len(routeTargets))}
	// Keep route lookup and link observations bounded inside each side of
	// the TCP sample. These numeric lookups do not send packets.
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		command := run(ctx, "/sbin/ifconfig", "-a")
		if command.ok && strings.TrimSpace(command.stderr) == "" {
			snapshot.links, snapshot.known = parseLinks(command.output)
			snapshot.addresses = interfaceAddresses(command.output)
			if full {
				snapshot.localMACs = interfaceMACs(command.output)
			}
		}
	}()
	for i, target := range routeTargets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			command := run(ctx, "/sbin/route", "-n", "get", target.flag, target.host)
			raw := command.stderr
			if command.ok {
				raw = command.output + "\n" + raw
			}
			snapshot.lookups[i] = parseLookup(raw, target.family, target.host)
		}()
	}
	wg.Wait()
	return snapshot
}

func observeVPNWindow(ctx context.Context, run runner, full, probe bool, tool string, measure probeCollector) vpnWindow {
	before := observeRoutes(ctx, run, full)
	window := vpnWindow{before: before, after: before, dns: "off"}
	if probe {
		if ctx.Err() == nil {
			window.probes, window.dns, window.probeSection = measure(ctx, run)
		} else {
			window.dns = "unavailable"
			window.probeSection = section("probes", "Connectivity tests", "unavailable", "Sample ended before external checks could begin.", nil)
		}
	}
	hasTunnel := slices.ContainsFunc(before.lookups, func(lookup routeLookup) bool {
		return lookup.Status == "selected" && tunnelInterface(lookup.Interface)
	})
	if tool != "" && hasTunnel && ctx.Err() == nil {
		window.wgReadings = readWireGuard(ctx, run, tool, before.lookups)
	}
	if probe || (tool != "" && hasTunnel) {
		// If the sample is canceled, this observation returns unavailable
		// rather than reusing the pre-probe snapshot as verification.
		window.after = observeRoutes(ctx, run, full)
	}
	return window
}

func (snapshot routeSnapshot) lookup(target string) routeLookup {
	for _, lookup := range snapshot.lookups {
		if lookup.Target == target {
			return lookup
		}
	}
	return routeLookup{Status: "unavailable"}
}

func (snapshot routeSnapshot) hasInterface(name string) bool {
	return snapshot.known && slices.ContainsFunc(snapshot.links, func(link Link) bool {
		return link.Name == name && link.State != "inactive"
	})
}

func sameTunnelPath(before, after routeSnapshot, target string) bool {
	a, b := before.lookup(target), after.lookup(target)
	if a != b || b.Status != "selected" || !tunnelInterface(b.Interface) ||
		!before.hasInterface(b.Interface) || !after.hasInterface(b.Interface) {
		return false
	}
	// Include local interface addresses in the comparison, without exposing
	// them in VPN evidence. This detects a reconnect which reused a name.
	old, current := before.addresses[b.Interface], after.addresses[b.Interface]
	if len(old) != len(current) {
		return false
	}
	for _, address := range old {
		if !slices.Contains(current, address) {
			return false
		}
	}
	return true
}

// Service status and normalized provider labels are independent of the route.
// The display name is user-configurable; it does not identify a protocol.
type vpnService struct {
	status    string
	providers []string
}

func observedVPNService(raw string) vpnService {
	result := vpnService{status: parseVPNServices(raw)}
	for _, line := range lines(raw) {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "(Connected)" {
			continue
		}
		// scutil's trailing [type:subtype] metadata is separate from the
		// configurable quoted service name and localized display name.
		// Apple's configd nc_print_VPN_service defines this format;
		// WireGuard's official MOBILECONFIG.md documents com.wireguard.macos.
		// Never infer a NordVPN (or any other) provider from a name.
		if f[len(f)-1] == "[VPN:com.wireguard.macos]" {
			const label = "WireGuard app bundle identifier reported"
			if !slices.Contains(result.providers, label) {
				result.providers = append(result.providers, label)
			}
		}
	}
	return result
}

type vpnTarget struct {
	family, host       string
	route, tcp, detail string
	protocol, peer     string
	iface              string
	endpoint           string
	handshakeAge       *int64
}

func assessVPNTarget(window vpnWindow, family, host string, probe bool) vpnTarget {
	result := vpnTarget{family: family, host: host, route: "unknown"}
	before, after := window.before.lookup(host), window.after.lookup(host)
	result.iface = after.Interface
	tcp := probeResult(Sample{Probes: window.probes}, net.JoinHostPort(host, "443"))
	if !probe {
		tcp = "off"
	}
	result.tcp = tcp
	switch {
	case probe && before != after:
		result.route, result.detail = "changed", "Route observations changed or became unavailable during the TCP sample"
	case after.Status == "no route":
		result.route, result.detail = "no-route", "No selected route"
	case after.Status == "blocked by route":
		result.route, result.detail = "blocked", "Route rejects or discards traffic"
	case after.Status != "selected":
		result.detail = "Route lookup unavailable"
	case !tunnelInterface(after.Interface):
		result.route = "other"
		result.detail = "Interface " + after.Interface + " selected; tunnel not identified"
		if lanInterface(after.Interface) {
			result.route, result.detail = "non-tunnel", "Non-tunnel interface "+after.Interface+" selected"
		}
	case !sameTunnelPath(window.before, window.after, host):
		result.route, result.detail = "changed", "Tunnel route or interface changed or could not be matched around the sample"
	default:
		result.route, result.detail = "tunnel", "Tunnel-like interface "+after.Interface+" selected"
	}

	if tcp == "success" {
		result.detail += " · TCP reached destination"
	} else if tcp == "failed" {
		result.detail += " · TCP check failed"
	} else if tcp == "off" {
		result.detail += " · External check off"
	} else {
		result.detail += " · TCP unavailable"
	}
	if result.route == "tunnel" {
		result.protocol, result.peer = "Unknown", "Peer inspection not enabled for this sample"
		if window.inspectRequested {
			result.peer = "Peer telemetry unavailable"
		}
		if wireguard := window.wgReadings[host]; wireguard.protocol {
			result.protocol, result.peer = "WireGuard exposed on this interface", wireguard.peer
			result.endpoint, result.handshakeAge = wireguard.endpoint, wireguard.handshakeAge
		}
	} else if result.route == "changed" {
		result.protocol, result.peer = "Unverified during route change", "Unverified during route change"
	}
	return result
}

type vpnFamily struct {
	family, summary, state string
}

func summarizeVPNFamily(family string, targets []vpnTarget) vpnFamily {
	result := vpnFamily{family, "Route evidence unavailable", "neutral"}
	var count, tunnel, reached, failed, nonTunnel, noRoute, blocked, changed int
	for _, target := range targets {
		if target.family != family {
			continue
		}
		count++
		switch target.route {
		case "tunnel":
			tunnel++
			if target.tcp == "success" {
				reached++
			}
			if target.tcp == "failed" {
				failed++
			}
		case "non-tunnel":
			nonTunnel++
		case "no-route":
			noRoute++
		case "blocked":
			blocked++
		case "changed":
			changed++
		}
	}
	switch {
	case count > 0 && reached == count:
		result.summary, result.state = "Tunnel route + TCP reached", "good"
	case count > 0 && failed == count:
		result.summary, result.state = "TCP failed with tunnel route selected", "bad"
	case count > 0 && noRoute == count:
		result.summary = "No route"
	case count > 0 && nonTunnel == count:
		result.summary = "Non-tunnel route selected"
	case count > 0 && blocked == count:
		result.summary = "Route blocked"
	case tunnel > 0 && nonTunnel > 0:
		result.summary = "Mixed tunnel and non-tunnel routes"
	case changed > 0:
		result.summary = "Route changed or could not be matched"
	case reached > 0 || failed > 0:
		result.summary = fmt.Sprintf("%d/%d tunnel targets reached; %d failed", reached, count, failed)
	case tunnel > 0:
		result.summary = "Tunnel route selected; TCP unverified"
	case noRoute > 0 || blocked > 0 || nonTunnel > 0:
		result.summary = "Mixed route results"
	}
	return result
}

// Historical evidence deliberately contains only coarse, nonidentifying
// peer observations. Raw endpoint and handshake age are for the current
// display only, never the serialized Capture.
type vpnHistory struct {
	ipv4, ipv6, peer string
}

func assessVPN(window vpnWindow, service vpnService, probe bool) (Card, Section, vpnHistory) {
	var targets []vpnTarget
	for _, target := range routeTargets {
		targets = append(targets, assessVPNTarget(window, target.family, target.host, probe))
	}
	families := []vpnFamily{summarizeVPNFamily("IPv4", targets), summarizeVPNFamily("IPv6", targets)}
	history := vpnHistory{ipv4: families[0].summary, ipv6: families[1].summary, peer: "Off; remote state unavailable"}
	if window.inspectRequested {
		history.peer = "Enabled; matching peer unavailable"
	}
	var historical []string
	var working, failing []string
	var interfaces, identified []string
	var peers []Row
	for _, family := range families {
		switch family.state {
		case "good":
			working = append(working, family.family)
		case "bad":
			failing = append(failing, family.family)
		}
	}
	for _, target := range targets {
		if target.route == "tunnel" {
			if !slices.Contains(interfaces, target.iface) {
				interfaces = append(interfaces, target.iface)
			}
		} else if target.route == "changed" && tunnelInterface(target.iface) {
			label := target.iface + " (stability unverified)"
			if !slices.Contains(interfaces, label) {
				interfaces = append(interfaces, label)
			}
		}
		if target.protocol == "WireGuard exposed on this interface" && !slices.Contains(identified, target.iface) {
			identified = append(identified, target.iface)
		}
		if target.handshakeAge != nil {
			age := fmt.Sprintf("%d s before observation", *target.handshakeAge)
			if *target.handshakeAge > recentHandshakeSeconds {
				age += " (older than 3 min)"
			}
			value := "Last handshake " + age
			if target.endpoint != "" {
				value = "Reported endpoint " + target.endpoint + " · Last handshake " + age
			}
			row := Row{"Reported WireGuard peer · " + target.iface, value}
			if !slices.Contains(peers, row) {
				peers = append(peers, row)
			}
			// No raw endpoint, exact timestamp or peer public key persists.
			entry := target.iface + " — " + target.peer
			if !slices.Contains(historical, entry) {
				historical = append(historical, entry)
			}
		}
	}
	if len(historical) > 0 {
		history.peer = strings.Join(historical, "; ")
	}
	serviceText := map[string]string{
		"connected": "Connected service reported", "connecting": "Connecting service reported",
		"disconnecting": "Disconnecting service reported", "disconnected": "Configured service disconnected",
		"none": "No VPN service listed", "unknown": "Unavailable",
	}[service.status]
	if serviceText == "" {
		serviceText = "Unavailable"
	}
	provider := "Not identified from macOS service metadata"
	if len(service.providers) > 0 {
		provider = strings.Join(service.providers, "; ")
	}
	interfaceText := "No stable tunnel route observed for the sampled paths"
	if len(interfaces) > 0 {
		interfaceText = strings.Join(interfaces, ", ")
	}
	protocol := "Not identified"
	if len(identified) > 0 {
		protocol = "WireGuard exposed on " + strings.Join(identified, ", ")
	}
	rows := []Row{
		{"macOS VPN service", serviceText},
		{"Provider", provider},
		{"Selected tunnel interface(s)", interfaceText},
		{"Observed protocol", protocol},
	}
	hasEndpoint := slices.ContainsFunc(targets, func(t vpnTarget) bool { return t.endpoint != "" })
	if !hasEndpoint {
		rows = append(rows, Row{"Server", "VPN server not exposed by this client; see provider panel"})
	}
	rows = append(rows, peers...)
	if window.inspectRequested {
		rows = append(rows, Row{"WireGuard inspection", "Opted in for this sample"})
	}
	card := Card{"vpn", "neutral", "Tunnel not verified", "Selected routes do not establish VPN service or end-to-end tunnel health."}
	switch {
	case len(failing) > 0:
		card.State, card.Title = "bad", strings.Join(failing, "/")+" tunnel-selected TCP failed"
		card.Detail = "Matched tunnel route; ordinary TCP failed. VPN vs. uplink not isolated."
	case len(working) > 0:
		card.State, card.Title = "good", strings.Join(working, "/")+" tunnel-selected TCP reached"
		card.Detail = "Matched route and successful TCP; actual packet path unverified."
	case slices.ContainsFunc(targets, func(t vpnTarget) bool { return t.route == "tunnel" }):
		card.Title, card.Detail = "Tunnel route seen", "No complete matched-family TCP verification."
	case service.status == "connected":
		card.Title, card.Detail = "Service connected", "macOS reports a service; tunnel reachability is not verified."
	case service.status == "disconnected":
		card.Title, card.Detail = "Disconnected", "macOS reports configured services disconnected."
	}
	for _, family := range families {
		// The title already names its primary family result. Preserve
		// useful evidence from the other family instead of masking it.
		if len(failing) > 0 && family.state == "bad" ||
			len(failing) == 0 && len(working) > 0 && family.state == "good" {
			continue
		}
		var clause string
		switch family.summary {
		case "Tunnel route + TCP reached":
			clause = "tunnel-selected TCP reached"
		case "TCP failed with tunnel route selected":
			clause = "tunnel-selected TCP failed"
		case "Non-tunnel route selected":
			clause = "non-tunnel route selected"
		case "Mixed tunnel and non-tunnel routes", "Mixed route results":
			clause = "mixed routes"
		case "Route changed or could not be matched":
			clause = "route changed/unverified"
		case "Route blocked":
			clause = "route blocked"
		default:
			if strings.Contains(family.summary, "tunnel targets reached") {
				clause = family.summary
			}
		}
		if clause != "" {
			card.Detail += " · " + family.family + " " + clause
		}
	}

	return card, section("vpn", "VPN status", "observed",
		"Service metadata is independent of selected test routes. Reported peer endpoints and handshake ages refer to the matched peer within this sample only; neither is the VPN exit IP nor proof of current connection or traffic path.", rows), history
}

// Combine the three route and TCP observations into one row per test
// destination. The raw targets appear in one live Probe evidence disclosure.
func routeDetail(status, iface, hop string) string {
	if status == "" {
		status = "unavailable"
	}
	if iface != "" {
		status += " · " + iface
	}
	if hop != "" {
		status += " · next hop " + hop
	}
	return status
}

func combinedProbeEvidence(sample Sample, window vpnWindow, routes Section, probe bool) Section {
	var rows []Row
	for _, path := range sample.Paths {
		before, after := window.before.lookup(path.Target), window.after.lookup(path.Target)
		final := routeDetail(path.Status, path.Interface, sample.NextHops[path.Target])
		value := final
		if probe && before != after {
			prefix := "Route changed"
			if before.Status == "unavailable" || after.Status == "unavailable" {
				prefix = "Route observation incomplete/different"
			}
			value = prefix + ": before " + routeDetail(before.Status, before.Interface, sanitizedNextHop(before.Gateway)) +
				" → after " + final + " · TCP packet route not established"
		} else if tunnelInterface(path.Interface) && path.Status == "selected" {
			if !probe {
				value += " · tunnel-like interface"
			} else if sameTunnelPath(window.before, window.after, path.Target) {
				value += " · matched tunnel route"
			} else {
				value += " · tunnel route/interface changed or unverified"
			}
		}
		if !probe {
			value += " · TCP not checked"
		} else {
			found := false
			for _, p := range sample.Probes {
				if p.Target == net.JoinHostPort(path.Target, "443") {
					value += " · TCP " + p.Result
					if p.Result == "success" || measuredFailure(p.Result) {
						value += fmt.Sprintf(" · %d ms", p.Millis)
					}
					found = true
					break
				}
			}
			if !found {
				value += " · TCP unavailable"
			}
		}
		rows = append(rows, Row{path.Family + " test destination " + path.Target, value})
	}
	for _, row := range routes.Rows {
		if !strings.Contains(row.Label, " route to ") {
			rows = append(rows, row)
		}
	}
	dnsRow := false
	for _, row := range window.probeSection.Rows {
		if strings.HasPrefix(row.Label, "System lookup") {
			if sample.DNSResult == "unavailable" || sample.DNSResult == "off" {
				row.Value = sample.DNSResult
			}
			rows = append(rows, row)
			dnsRow = true
		}
	}
	if !dnsRow {
		rows = append(rows, Row{"System lookup · " + dnsName, sample.DNSResult})
	}
	return section("probe-evidence", "Route, TCP and system DNS", "observed",
		"These IPs are fixed test destinations, not VPN servers. TCP times measure connection establishment, not app traffic. Ordinary TCP sockets are unbound; route observations do not prove the packet path. A missing IPv6 route is separate from IPv4 reachability.", rows)
}
