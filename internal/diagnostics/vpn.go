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
		if len(f) < 4 || f[0] != "(Connected)" || f[2] != "VPN" {
			continue
		}
		var label string
		switch {
		case f[3] == "(com.wireguard.macos)" || f[len(f)-1] == "[VPN:com.wireguard.macos]":
			label = "WireGuard app service identifier reported"
		case strings.Contains(line, "\"NordVPN\""):
			label = "Service named NordVPN reported"
		}
		if label != "" && !slices.Contains(result.providers, label) {
			result.providers = append(result.providers, label)
		}
	}
	return result
}

type vpnTarget struct {
	family, host       string
	route, tcp, detail string
	protocol, peer     string
}

func assessVPNTarget(window vpnWindow, family, host string, probe bool) vpnTarget {
	result := vpnTarget{family: family, host: host, route: "unknown"}
	before, after := window.before.lookup(host), window.after.lookup(host)
	tcp := probeResult(Sample{Probes: window.probes}, net.JoinHostPort(host, "443"))
	if !probe {
		tcp = "off"
	}
	result.tcp = tcp
	switch {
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

	if probe && before != after && result.route != "changed" {
		result.detail += " · Route changed during the sample"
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

func assessVPN(window vpnWindow, service vpnService, probe bool) (Card, Section) {
	var targets []vpnTarget
	for _, target := range routeTargets {
		targets = append(targets, assessVPNTarget(window, target.family, target.host, probe))
	}
	families := []vpnFamily{summarizeVPNFamily("IPv4", targets), summarizeVPNFamily("IPv6", targets)}
	var summaries []string
	var working, failing []string
	var rows []Row
	for _, family := range families {
		rows = append(rows, Row{family.family, family.summary})
		summaries = append(summaries, family.family+": "+strings.ToLower(family.summary))
		switch family.state {
		case "good":
			working = append(working, family.family)
		case "bad":
			failing = append(failing, family.family)
		}
	}

	serviceText := map[string]string{
		"connected": "Connected service reported", "connecting": "Connecting service reported",
		"disconnecting": "Disconnecting service reported", "disconnected": "Configured service disconnected",
		"none": "No VPN service listed", "unknown": "Unknown",
	}[service.status]
	if serviceText == "" {
		serviceText = "Unknown"
	}
	rows = append(rows, Row{"macOS VPN service", serviceText})
	if window.inspectRequested {
		rows = append(rows, Row{"WireGuard inspection", "Opted in for this sample"})
	} else {
		rows = append(rows, Row{"WireGuard inspection", "Off for this sample"})
	}
	if len(service.providers) > 0 {
		rows = append(rows, Row{"Provider metadata", strings.Join(service.providers, "; ")})
	}
	for _, target := range targets {
		label := target.family + " · " + target.host
		rows = append(rows, Row{label, target.detail})
		if target.protocol != "" {
			rows = append(rows, Row{label + " · Protocol", target.protocol}, Row{label + " · Peer", target.peer})
		}
	}
	card := Card{"vpn", "neutral", "Tunnel status", strings.Join(summaries, " · ")}
	switch {
	case len(failing) > 0:
		card.State, card.Title = "bad", strings.Join(failing, "/")+" TCP failed with tunnel route selected"
	case len(working) > 0:
		card.State, card.Title = "good", strings.Join(working, "/")+" tunnel route + TCP reached"
		card.Detail += " · Probe socket unbound"
	case slices.ContainsFunc(targets, func(t vpnTarget) bool { return t.route == "tunnel" }):
		card.Title = "Tunnel route seen"
	case service.status == "connected":
		card.Title = "Service connected"
	case service.status == "disconnected":
		card.Title = "Disconnected"
	}
	return card, section("vpn", "VPN verification", "observed",
		"Local route observations bracket ordinary TCP checks. The sockets are unbound, and the actual packet path and app-specific policies are unverified. Provider metadata describes a service independently of the route. WireGuard authentication ages refer to the observation during this sample. NordLynx remains unknown when its telemetry is unavailable.", rows)
}
