package diagnostics

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const dnsName = "one.one.one.one"

var routeTargets = []struct {
	family, flag, host string
}{
	{"IPv4", "-inet", "1.1.1.1"},
	{"IPv4", "-inet", "8.8.8.8"},
	{"IPv6", "-inet6", "2606:4700:4700::1111"},
}

type commandResult struct {
	output       string
	stderr       string
	ok           bool
	noOutputExit bool
	timedOut     bool
}

type runner func(context.Context, string, ...string) commandResult

type limitedOutput struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedOutput) Write(data []byte) (int, error) {
	keep := min(b.limit-b.Len(), len(data))
	b.overflow = b.overflow || keep < len(data)
	_, _ = b.Buffer.Write(data[:keep])
	return len(data), nil
}

func run(parent context.Context, path string, args ...string) commandResult {
	limit := 3 * time.Second
	if path == "/usr/bin/nettop" {
		limit = 4500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	cmd.WaitDelay = 250 * time.Millisecond
	stdout := limitedOutput{limit: 768 << 10}
	stderr := limitedOutput{limit: 12 << 10}
	// Hide bytes.Buffer.ReadFrom so os/exec writes through the cap.
	cmd.Stdout = struct{ io.Writer }{&stdout}
	cmd.Stderr = struct{ io.Writer }{&stderr}
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded && cmd.Process != nil {
		return commandResult{timedOut: true}
	}
	if ctx.Err() != nil || stdout.overflow || stderr.overflow {
		return commandResult{}
	}
	codeOne := false
	if exit, ok := err.(*exec.ExitError); ok {
		codeOne = exit.ExitCode() == 1 && stderr.Len() == 0 && stdout.Len() == 0
	}
	return commandResult{output: stdout.String(), stderr: stderr.String(), ok: err == nil, noOutputExit: codeOne}
}

func Collect(ctx context.Context, full, probe, inspectWG, gatewayCheck, directDNS, sites, directTCP bool, capture *Capture, marked bool) Report {
	var tool string
	if inspectWG && ctx.Err() == nil {
		tool = trustedWireGuardTool()
	}
	return collectWithVPN(ctx, run, full, probe, capture, marked, inspectWG, tool, collectProbes, gatewayCheck, directDNS, sites, directTCP)
}

func collect(ctx context.Context, run runner, full, probe bool, capture *Capture, marked bool) Report {
	return collectWithVPN(ctx, run, full, probe, capture, marked, false, "", collectProbes, false, false, false, false)
}

func collectWithVPN(ctx context.Context, run runner, full, probe bool, capture *Capture, marked, inspectWG bool, tool string, measure probeCollector, gatewayCheck, directDNS, sites, directTCP bool) Report {
	now := time.Now().UTC().Truncate(time.Second)
	report := Report{Version: SchemaVersion, Mode: "live", At: now, Findings: []Finding{}}
	sample := Sample{At: now, DNSResult: "off", VPN: "unknown"}
	var table [2][]route
	var tableOK [2]bool
	var window vpnWindow
	service := vpnService{status: "unknown"}
	var resolvers []resolver
	var resolversOK bool
	var traffic TrafficReport
	var neighborCache [2][]neighbor
	var neighborOK [2]bool

	task := func(wg *sync.WaitGroup, f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	var wg sync.WaitGroup
	task(&wg, func() {
		window = observeVPNWindow(ctx, run, full, probe, tool, measure)
		window.inspectRequested = inspectWG
	})
	for i, family := range []string{"IPv4", "IPv6"} {
		task(&wg, func() {
			command := run(ctx, "/usr/sbin/netstat", "-rnW", "-f", []string{"inet", "inet6"}[i])
			if command.ok && strings.TrimSpace(command.stderr) == "" {
				table[i], tableOK[i] = parseRoutes(command.output, family)
			}
		})
	}
	task(&wg, func() {
		command := run(ctx, "/usr/sbin/scutil", "--dns")
		if command.ok {
			resolvers, resolversOK = parseResolvers(command.output)
		}
	})
	task(&wg, func() {
		command := run(ctx, "/usr/sbin/scutil", "--nc", "list")
		if command.ok && strings.TrimSpace(command.stderr) == "" {
			service = observedVPNService(command.output)
		}
	})
	if full {
		task(&wg, func() { traffic = readProcessTraffic(ctx, run) })
		task(&wg, func() { neighborCache, neighborOK = readNeighbors(ctx, run) })
	}
	wg.Wait()

	sample.Probes, sample.DNSResult, sample.VPN = window.probes, window.dns, service.status
	sample.Links, sample.LinksKnown = window.after.links, window.after.known
	lookups, addresses := window.after.lookups, window.after.addresses
	report.Sections = append(report.Sections, routesSection(&sample, table, tableOK, lookups))
	report.Sections = append(report.Sections, resolverSection(&sample, resolvers, resolversOK))
	var resolverWork sync.WaitGroup
	var siteResults []SiteCheck
	var http3Results []HTTP3Check
	var directTCPResult *DirectTCPComparison
	if capture != nil {
		sample.SiteStatus = "Off"
		if sites {
			sample.SiteStatus = "Not sampled — incident only"
		}
		if probe && sites && (capture.wantsDNSComparison(sample) || marked) {
			sample.SiteStatus = "Sampled; each checked stage listed separately"
			task(&resolverWork, func() { siteResults = collectSites(ctx, run, window, service) })
			task(&resolverWork, func() { http3Results = collectHTTP3(ctx, run, window, service) })
		}
		resolver := observeResolver(ctx, run, resolvers, resolversOK, probe)
		if probe && directDNS {
			resolver.Direct = "not sampled — incident-only comparison"
			if capture.wantsDNSComparison(sample) || marked {
				candidate := resolver
				task(&resolverWork, func() { resolver.Direct, resolver.UDPResponded = compareResolver(ctx, run, candidate, window, service) })
			}
		}
		sample.Resolver = &resolver
		report.Sections[1].Note = "Configured resolver and numeric kernel route, not the resolver actually used by apps. Direct query bypasses the Mac's resolver cache only; recursive cache may still answer."
	}
	sample.SelfAssigned = selfAssignedIPv4(sample, addresses)
	if sample.SelfAssigned {
		report.Sections = append(report.Sections, section("ipv4-address", "IPv4 address assignment", "observed",
			"An active LAN interface has a link-local IPv4 address and no usable sampled IPv4 route. Check local address assignment.", nil))
	}
	vpnCard, vpnSection, vpnHistory := assessVPN(window, service, probe)
	// Reuse already-collected route and interface data on every watch
	// sample, but inspect the gateway cache only during an IPv4 incident.
	if capture != nil {
		underlay := physicalIPv4(sample, table[0], tableOK[0], addresses, capture.Last)
		if probe && directTCP && capture.wantsDirectTCP(sample, marked) {
			uplink := underlay
			task(&resolverWork, func() { directTCPResult = compareDirectTCP(ctx, run, window, service, uplink) })
		}
		strong, open := strongIPv4Failure(sample), capture.hasOpenIPv4Incident()
		if strong || open {
			var local sync.WaitGroup
			gatewayCandidate := underlay
			task(&local, func() { underlay.Neighbor = sampleGatewayNeighbor(ctx, run, gatewayCandidate) })
			if gatewayCheck {
				underlay.GatewayCheck = "not sampled"
				restored := probeResult(sample, ipv4Checks[0]) == "success" && probeResult(sample, ipv4Checks[1]) == "success"
				if strong && !open || restored && open {
					task(&local, func() { underlay.GatewayCheck = checkLocalGateway(ctx, run, gatewayCandidate, addresses) })
				}
			}
			local.Wait()
		} else if gatewayCheck {
			underlay.GatewayCheck = "not sampled"
		}
		sample.Underlay = &underlay
		sample.VPNIPv4, sample.VPNIPv6, sample.PeerEvidence = vpnHistory.ipv4, vpnHistory.ipv6, vpnHistory.peer
	}

	resolverWork.Wait()
	sample.Sites, sample.HTTP3 = siteResults, http3Results
	sample.DirectTCP = directTCPResult
	if sample.Resolver != nil {
		report.Sections[1].Rows = resolverRows(sample.Resolver)
	}
	report.Cards = dashboard(sample, sample.VPN)
	report.TCPMeasured = hasMeasuredTCP(sample)
	report.UDP, report.UDPState = udpSummary(sample), udpState(sample)
	report.Cards[0], report.VPNVerification = vpnCard, &vpnSection
	combined := combinedProbeEvidence(sample, window, report.Sections[0], probe)
	combined.Rows = append(combined.Rows, udpRows(sample)...)
	combined.Rows = append(combined.Rows, directTCPRows(sample.DirectTCP)...)
	report.ProbeEvidence = &combined
	if probe {
		report.Sections = append(report.Sections, window.probeSection)
	} else {
		report.Sections = append(report.Sections, section("probes", "Connectivity tests", "off", "External probes are off. Link and route information alone cannot measure internet access or latency.", nil))
	}
	if len(sample.Sites) != 0 {
		report.Sections = append(report.Sections, section("sites", "Named-site comparison", "observed",
			"One public IPv4 address per fixed site. System DNS may be cached; route lookup, TCP and validated TLS are separate. No HTTP request; app and provider paths can differ.", siteRows(sample.Sites)))
	}
	if full {
		devices, state := nearbyDevices(activeLAN(table, lookups, sample, addresses, window.after.localMACs), neighborCache, neighborOK, now)
		report.NeighborState = &state
		report.Traffic = &traffic
		report.Sections = append(report.Sections, devices)
	}
	if capture != nil {
		report.Findings = append(report.Findings, capture.Advance(sample, marked))
		report.Capture = capture
	} else if working(sample) {
		if probe {
			report.Findings = append(report.Findings, Finding{"good", "Connectivity checks passed", "At least one direct TCP target and the macOS name lookup worked."})
		} else {
			report.Findings = append(report.Findings, Finding{"info", "Local network path available", "Use Start Watching to compare a working sample with the moment connectivity disappears."})
		}
	} else {
		report.Findings = append(report.Findings, Finding{"warning", "Connectivity could not be verified", "Review the sample below. A single snapshot provides limited evidence about an intermittent outage."})
	}
	return report
}

func parseLinks(raw string) ([]Link, bool) {
	var result []Link
	for _, line := range lines(raw) {
		if strings.HasPrefix(strings.TrimSpace(line), "status:") && len(result) > 0 {
			state := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "status:"))
			if state == "active" || state == "inactive" {
				result[len(result)-1].State = state
			}
			continue
		}
		name, rest, ok := strings.Cut(line, ":")
		if !ok || !interfacePattern.MatchString(name) || !strings.Contains(rest, "flags=") {
			continue
		}
		state := "unknown"
		if _, flags, ok := strings.Cut(rest, "<"); ok {
			list, _, _ := strings.Cut(flags, ">")
			if !slices.Contains(strings.Split(list, ","), "UP") {
				state = "inactive"
			}
		}
		result = append(result, Link{name, state})
	}
	return result, len(result) > 0
}

func isDefault(destination string) bool {
	return destination == "default" || destination == "0.0.0.0/0" || destination == "::/0"
}

// Preserve numeric IPv4/IPv6 addresses and kernel link indexes as shown by
// a route lookup. Never retain raw MAC addresses or unrecognized text.
func sanitizedNextHop(raw string) string {
	if raw == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		zone := addr.Zone()
		if zone == "" || interfacePattern.MatchString(zone) {
			return addr.String()
		}
		if _, err := strconv.ParseUint(zone, 10, 32); err == nil {
			return addr.String()
		}
		return "numeric address with unverified scope (withheld)"
	}
	if index, ok := strings.CutPrefix(raw, "link#"); ok {
		if n, err := strconv.ParseUint(index, 10, 32); err == nil {
			return "link#" + strconv.FormatUint(n, 10)
		}
	}
	if _, err := net.ParseMAC(raw); err == nil {
		return "link-layer identifier withheld"
	}
	return "unrecognized next hop (withheld)"
}

func routesSection(sample *Sample, table [2][]route, tableOK [2]bool, lookups []routeLookup) Section {
	var rows []Row
	for _, lookup := range lookups {
		status := lookup.Status
		if status == "selected" && linkState(*sample, lookup.Interface) == "inactive" {
			status = "interface down"
		}
		value := status
		if lookup.Interface != "" {
			value += " · " + lookup.Interface
			if tunnelInterface(lookup.Interface) {
				value += " (tunnel-like)"
			}
		}
		if hop := sanitizedNextHop(lookup.Gateway); hop != "" {
			value += " · next hop " + hop
			if sample.NextHops == nil {
				sample.NextHops = make(map[string]string)
			}
			sample.NextHops[lookup.Target] = hop
		}
		rows = append(rows, Row{lookup.Family + " route to " + lookup.Target, value})
		sample.Paths = append(sample.Paths, Path{lookup.Family, lookup.Target, lookup.Interface,
			fingerprint(lookup.Interface + " " + lookup.Gateway), status})
	}
	status := "available"
	for i, family := range []string{"IPv4", "IPv6"} {
		if !tableOK[i] {
			rows = append(rows, Row{family + " route table", "Unavailable"})
			status = "partial"
			continue
		}
		var defaults []string
		usableDefault := false
		for _, entry := range table[i] {
			if !isDefault(entry.Destination) || !strings.Contains(entry.Flags, "U") || strings.ContainsAny(entry.Flags, "BR") {
				continue
			}
			usableDefault = true
			matches := slices.ContainsFunc(lookups, func(lookup routeLookup) bool {
				return lookup.Status == "selected" && lookup.Family == family &&
					lookup.Interface == entry.Interface && lookup.Gateway == entry.Gateway
			})
			if matches || !strings.Contains(entry.Flags, "I") {
				defaults = append(defaults, entry.Interface+" "+entry.Gateway)
			}
		}
		if !usableDefault {
			rows = append(rows, Row{family + " default", "No usable default in the route table"})
		}
		slices.Sort(defaults)
		sample.Defaults[i] = fingerprint(strings.Join(defaults, "\n"))
	}
	for _, lookup := range lookups {
		if lookup.Status == "unavailable" {
			status = "partial"
		}
	}
	return section("routes", "Current routes and gateways", status,
		"Kernel route lookups for the test destinations. Apps can use different routes.", rows)
}

func resolverSection(sample *Sample, resolvers []resolver, ok bool) Section {
	if !ok {
		return section("dns", "System resolver configuration", "unavailable", "The macOS DNS configuration could not be read.", nil)
	}
	var signatures []string
	for _, resolver := range resolvers {
		var stable []string
		for _, field := range resolver.Details {
			if !strings.HasPrefix(field, "reach ") {
				stable = append(stable, field)
			}
		}
		slices.Sort(stable)
		signatures = append(signatures, resolver.Group+" "+strings.Join(stable, "\n"))
	}
	slices.Sort(signatures)
	sample.DNSConfig = fingerprint(strings.Join(signatures, "\n"))
	var configured []Row
	for _, resolver := range resolvers {
		if resolver.Group != "Standard" {
			continue
		}
		var servers []string
		for _, field := range resolver.Details {
			name, value, _ := strings.Cut(field, " ")
			if strings.HasPrefix(name, "nameserver[") {
				servers = append(servers, value)
			}
		}
		if len(servers) > 0 {
			configured = append(configured, Row{"Default configuration", strings.Join(servers, ", ")})
		}
		break
	}
	return section("dns", "Configured DNS", "available",
		"macOS lists this as its default resolver configuration. Scoped or app-specific DNS may differ.", configured)
}

func fingerprint(value string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
}

func probeHost(target string) string {
	host, _, _ := net.SplitHostPort(target)
	return host
}

func collectProbes(ctx context.Context, run runner) ([]Probe, string, Section) {
	probeCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	targets := []string{"1.1.1.1:443", "8.8.8.8:443", "[2606:4700:4700::1111]:443"}
	output := make([]Probe, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			if probeCtx.Err() != nil {
				output[i] = Probe{target, "unavailable", 0}
				return
			}
			dialer := net.Dialer{}
			conn, err := dialer.DialContext(probeCtx, "tcp", target)
			result := tcpError(ctx, err)
			if err == nil {
				_ = conn.Close()
			}
			output[i] = Probe{target, result, time.Since(start).Milliseconds()}
		}()
	}
	dnsStart := time.Now()
	dns := run(probeCtx, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", dnsName)
	dnsMillis := time.Since(dnsStart).Milliseconds()
	dnsResult := resolveResult(dns)
	wg.Wait()
	rows := rowsFor(output, func(p Probe) Row {
		return Row{"TCP " + p.Target, fmt.Sprintf("%s · %d ms", p.Result, p.Millis)}
	})
	rows = append(rows, Row{"System lookup · " + dnsName, fmt.Sprintf("%s · %d ms", dnsResult, dnsMillis)})
	status := "available"
	if dnsResult == "unavailable" || slices.ContainsFunc(output, func(p Probe) bool { return p.Result == "unavailable" || p.Result == "canceled" }) {
		status = "partial"
	}
	return output, dnsResult, section("probes", "Connectivity tests", status,
		"TCP timing measures a connection handshake. The system lookup can use cache, and its resolver traffic follows macOS settings.", rows)
}

func resolveResult(dns commandResult) string {
	if dns.timedOut {
		return "timed out"
	}
	if !dns.ok {
		return "unavailable"
	}
	for _, line := range lines(dns.output) {
		field, value, ok := strings.Cut(line, ":")
		if ok && (strings.TrimSpace(field) == "ip_address" || strings.TrimSpace(field) == "ipv6_address") {
			if _, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
				return "success"
			}
		}
	}
	if strings.TrimSpace(dns.output) == "" && strings.TrimSpace(dns.stderr) == "" {
		return "failed"
	}
	return "unavailable"
}
