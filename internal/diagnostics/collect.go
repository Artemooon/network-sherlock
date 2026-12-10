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
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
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

func Collect(ctx context.Context, full, probe bool, capture *Capture, marked bool) Report {
	return collect(ctx, run, full, probe, capture, marked)
}

func collect(ctx context.Context, run runner, full, probe bool, capture *Capture, marked bool) Report {
	now := time.Now().UTC().Truncate(time.Second)
	report := Report{Version: SchemaVersion, Mode: "live", At: now, Findings: []Finding{}}
	sample := Sample{At: now, DNSResult: "off"}
	var table [2][]route
	var tableOK [2]bool
	var lookups = make([]routeLookup, len(routeTargets))
	var resolvers []resolver
	var resolversOK bool
	var inventory []Section
	var probeSection Section

	task := func(wg *sync.WaitGroup, f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	var wg sync.WaitGroup
	task(&wg, func() {
		command := run(ctx, "/sbin/ifconfig", "-a")
		if command.ok {
			sample.Links, sample.LinksKnown = parseLinks(command.output)
		}
	})
	for i, family := range []string{"IPv4", "IPv6"} {
		task(&wg, func() {
			command := run(ctx, "/usr/sbin/netstat", "-rnW", "-f", []string{"inet", "inet6"}[i])
			if command.ok {
				table[i], tableOK[i] = parseRoutes(command.output, family)
			}
		})
	}
	for i, target := range routeTargets {
		task(&wg, func() {
			command := run(ctx, "/sbin/route", "-n", "get", target.flag, target.host)
			if command.ok {
				lookups[i] = parseLookup(command.output, target.family, target.host)
			} else {
				lookups[i] = parseLookup(command.stderr, target.family, target.host)
			}
		})
	}
	task(&wg, func() {
		command := run(ctx, "/usr/sbin/scutil", "--dns")
		if command.ok {
			resolvers, resolversOK = parseResolvers(command.output)
		}
	})
	if full {
		task(&wg, func() { inventory = collectInventory(ctx, run) })
	}
	if probe {
		task(&wg, func() {
			probes, dns, section := collectProbes(ctx, run)
			sample.Probes, sample.DNSResult, probeSection = probes, dns, section
		})
	}
	wg.Wait()

	report.Sections = append(report.Sections, routesSection(&sample, table, tableOK, lookups))
	report.Sections = append(report.Sections, linksSection(sample), resolverSection(&sample, resolvers, resolversOK))
	if probe {
		report.Sections = append(report.Sections, probeSection)
	} else {
		report.Sections = append(report.Sections, section("probes", "Connectivity tests", "off", "External probes are off. Link and route information alone cannot measure internet access or latency.", nil))
	}
	report.Sections = append(report.Sections, inventory...)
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

func linksSection(sample Sample) Section {
	if !sample.LinksKnown {
		return section("links", "Interfaces and tunnels", "unavailable", "macOS interface status could not be read.", nil)
	}
	return section("links", "Interfaces and tunnels", "available",
		"macOS and VPN apps can create tunnel-like interfaces. An interface name alone gives no traffic or VPN attribution.",
		rowsFor(sample.Links, func(link Link) Row {
			value := link.State
			if tunnelInterface(link.Name) {
				value += " · tunnel-like"
			}
			return Row{link.Name, value}
		}))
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
		if lookup.Gateway != "" {
			value += " via " + lookup.Gateway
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
		for _, entry := range table[i] {
			if entry.Destination != "default" && entry.Destination != "0.0.0.0/0" && entry.Destination != "::/0" {
				continue
			}
			defaults = append(defaults, entry.Interface+" "+entry.Gateway)
			if len(rows) < maxRows {
				rows = append(rows, Row{family + " default", entry.Interface + " via " + entry.Gateway + " · " + entry.Flags})
			}
		}
		if len(defaults) == 0 {
			rows = append(rows, Row{family + " default", "No default entry"})
		}
		slices.Sort(defaults)
		sample.Defaults[i] = fingerprint(strings.Join(defaults, "\n"))
	}
	for _, entries := range table {
		for _, entry := range entries {
			if len(rows) >= maxRows {
				break
			}
			rows = append(rows, Row{entry.Family + " " + entry.Destination, entry.Interface + " via " + entry.Gateway + " · " + entry.Flags})
		}
	}
	for _, lookup := range lookups {
		if lookup.Status == "unavailable" {
			status = "partial"
		}
	}
	return section("routes", "Default gateways and effective routes", status,
		"Numeric route lookups read the local table without sending packets. Results apply to these destinations. Split tunnels can intentionally use different interfaces.", rows)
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
	return section("dns", "System resolver configuration", "available",
		"Resolver settings describe configuration. Each app can resolve names differently and the settings do not establish DNS traffic paths.",
		rowsFor(resolvers, func(r resolver) Row { return Row{r.Group + " · resolver " + r.Number, strings.Join(r.Details, "\n")} }))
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
			dialer := net.Dialer{}
			conn, err := dialer.DialContext(probeCtx, "tcp", target)
			result := "failed"
			if err == nil {
				_ = conn.Close()
				result = "success"
			}
			output[i] = Probe{target, result, time.Since(start).Milliseconds()}
		}()
	}
	dnsStart := time.Now()
	dns := run(probeCtx, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", dnsName)
	dnsMillis := time.Since(dnsStart).Milliseconds()
	dnsResult := "unavailable"
	if dns.timedOut {
		dnsResult = "timed out"
	}
	if dns.ok {
		dnsResult = "failed"
		for _, line := range lines(dns.output) {
			field, value, ok := strings.Cut(line, ":")
			if ok && (strings.TrimSpace(field) == "ip_address" || strings.TrimSpace(field) == "ipv6_address") {
				if _, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
					dnsResult = "success"
				}
			}
		}
	}
	wg.Wait()
	rows := rowsFor(output, func(p Probe) Row {
		return Row{"TCP " + p.Target, fmt.Sprintf("%s · %d ms", p.Result, p.Millis)}
	})
	rows = append(rows, Row{"System lookup · " + dnsName, fmt.Sprintf("%s · %d ms", dnsResult, dnsMillis)})
	status := "available"
	if dnsResult == "unavailable" {
		status = "partial"
	}
	return output, dnsResult, section("probes", "Connectivity tests", status,
		"TCP timing measures a connection handshake. The system lookup can use cache, and its resolver traffic follows macOS settings.", rows)
}

func collectInventory(ctx context.Context, run runner) []Section {
	var wg sync.WaitGroup
	var output [3]commandResult
	commands := [][]string{
		{"/usr/sbin/lsof", "-nP", "-i", "-FpcftPnT", "-Ts"},
		{"/usr/sbin/arp", "-an"},
		{"/usr/sbin/ndp", "-an"},
	}
	for i, command := range commands {
		wg.Add(1)
		go func() {
			defer wg.Done()
			output[i] = run(ctx, command[0], command[1:]...)
		}()
	}
	wg.Wait()
	sockets, socketsOK := parseSockets(output[0].output)
	socketStatus := "available"
	socketNote := "Sockets visible to this user at sample time. Wildcard binds cover local addresses of that family; remote reachability is untested. UDP entries show bindings."
	if (!output[0].ok && !output[0].noOutputExit) || !socketsOK {
		socketStatus = "unavailable"
		socketNote = "macOS socket listings were unavailable or incomplete."
		sockets = nil
	}
	var connections, listeners []socket
	for _, item := range sockets {
		if item.Bind == "" {
			connections = append(connections, item)
		} else {
			listeners = append(listeners, item)
		}
	}
	arp, arpOK := parseARP(output[1].output)
	ndp, ndpOK := parseNDP(output[2].output)
	neighborStatus := "available"
	neighborNote := "Read-only ARP and NDP cache observations. Entries can appear or expire as devices communicate."
	if !output[1].ok || !arpOK {
		arp = nil
		neighborStatus = "partial"
		neighborNote += " IPv4 cache unavailable."
	}
	if !output[2].ok || !ndpOK {
		ndp = nil
		neighborStatus = "partial"
		neighborNote += " IPv6 cache unavailable."
	}
	if (!output[1].ok || !arpOK) && (!output[2].ok || !ndpOK) {
		neighborStatus = "unavailable"
	}
	return []Section{
		section("listeners", "Listeners and UDP binds", socketStatus, socketNote, rowsFor(listeners, socketRow)),
		section("connections", "Connections by process", socketStatus, socketNote, rowsFor(connections, socketRow)),
		section("neighbors", "Passive neighbor cache", neighborStatus, neighborNote, rowsFor(append(arp, ndp...), func(n neighbor) Row {
			return Row{n.Family + " " + n.Address, n.Link + " · " + n.Interface}
		})),
	}
}
