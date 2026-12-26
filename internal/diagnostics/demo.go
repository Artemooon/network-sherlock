package diagnostics

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
)

//go:embed testdata/demo.json
var demoJSON []byte

//go:embed testdata/nettop.csv
var demoActivity string

func Demo(capture *Capture) (Report, error) {
	return demo(capture, false)
}

func DemoVPN(capture *Capture) (Report, error) {
	return demo(capture, true)
}

func demo(capture *Capture, extendedVPN bool) (Report, error) {
	var fixture struct {
		Sequence []string
		Samples  map[string]Sample
	}
	if err := json.Unmarshal(demoJSON, &fixture); err != nil {
		return Report{}, err
	}
	sequence := fixture.Sequence
	if extendedVPN {
		sequence = append([]string{"offline-start", "offline-unavailable", "offline-change", "offline-recovery", "progressive-partial", "progressive-outage", "progressive-recovery", "tunnel-observed", "wireguard-observed", "route-transition"}, sequence...)
	}
	i := 0
	if capture != nil {
		i = capture.Count
	}
	if i < 0 || i >= len(sequence) {
		return Report{}, fmt.Errorf("demo replay has ended")
	}
	stage := sequence[i]
	sample, ok := fixture.Samples[stage]
	if stage == "tunnel-observed" || stage == "wireguard-observed" || stage == "route-transition" || strings.HasPrefix(stage, "offline-") || strings.HasPrefix(stage, "progressive-") {
		sample, ok = fixture.Samples["working"]
		sample = syntheticTunnelSample(sample)
	}
	if !ok {
		return Report{}, fmt.Errorf("unknown demo sample")
	}
	if strings.HasPrefix(stage, "offline-") {
		sample = syntheticOfflineSample(sample, stage)
		if stage == "offline-start" {
			sample.DirectTCP = &DirectTCPComparison{Interface: "en0", Status: "Synthetic interface-scoped TCP comparison",
				Probes: []Probe{{Target: ipv4Checks[0], Result: "success", Millis: 28},
					{Target: ipv4Checks[1], Result: timeoutResult}}}
		}
	}
	if strings.HasPrefix(stage, "progressive-") {
		sample = syntheticProgressiveSample(sample, stage)
	}
	if stage == "route-transition" {
		// Distinct final states for the three fixed test targets; the
		// before observation below starts with a tunnel for each.
		sample.Paths[0].Interface = "en0"
		sample.Paths[0].Fingerprint = "demo-physical"
		sample.NextHops[routeTargets[0].host] = "192.0.2.1"
		sample.Paths[1].Interface, sample.Paths[1].Status, sample.Paths[1].Fingerprint = "", "no route", "demo-no-route"
		delete(sample.NextHops, routeTargets[1].host)
		sample.Probes[1].Result, sample.Probes[1].Millis = unreachableNetwork, 1
		sample.Paths[2].Interface, sample.Paths[2].Status, sample.Paths[2].Fingerprint = "utun7", "blocked by route", "demo-blocked"
		sample.Probes[2].Result, sample.Probes[2].Millis = unreachableNetwork, 1
	}
	if extendedVPN && stage == "dns-failure" {
		sample.Sites = []SiteCheck{
			{Domain: "github.com", DNS: "timed out", Route: "skipped", TCP: "skipped", TLS: "skipped"},
			{Domain: "www.google.com", DNS: "resolved (cache possible)", Address: "192.0.2.40", Route: "selected · en0", TCP: "success", TLS: "handshake and certificate validation succeeded"},
			{Domain: "www.wikipedia.org", DNS: "resolved (cache possible)", Address: "192.0.2.41", Route: "selected · en0", TCP: "success", TLS: "handshake and certificate validation succeeded"},
		}
	}
	sample.At = time.Now().UTC().Truncate(time.Second)
	if capture != nil && capture.Last != nil && !sample.At.After(capture.Last.At) {
		sample.At = capture.Last.At.Add(time.Second)
	}
	window := syntheticVPNWindow(sample)
	if stage == "route-transition" {
		window.before.lookups = slices.Clone(window.after.lookups)
		for i := range window.before.lookups {
			window.before.lookups[i].Status = "selected"
			window.before.lookups[i].Interface = "utun7"
			window.before.lookups[i].Gateway = "link#17"
		}
	}
	if stage == "wireguard-observed" {
		window.inspectRequested = true
		// Synthetic peer material; in a live reading all public identifiers
		// remain local to the WireGuard collector.
		peer := base64.StdEncoding.EncodeToString([]byte("12345678901234567890123456789012"))
		allowed, allowedOK := parseAllowedIPs(peer + "\t0.0.0.0/0")
		handshakes, handshakeOK := parseHandshakes(fmt.Sprintf("%s\t%d", peer, sample.At.Unix()-30))
		endpoints, endpointsOK := parsePeerEndpoints(peer + "\t192.0.2.99:51820")
		if allowedOK && handshakeOK {
			window.wgReadings = make(map[string]wireGuardReading)
			for _, route := range window.before.lookups {
				if route.Status == "selected" && tunnelInterface(route.Interface) {
					window.wgReadings[route.Target] = matchedWireGuardPeer(netip.MustParseAddr(route.Target), allowed, handshakes, endpoints, endpointsOK, sample.At.Unix())
				}
			}
		}
	}
	service := vpnService{status: sample.VPN}
	if stage == "tunnel-observed" {
		// A user-configurable name alone does not verify the provider.
		service = observedVPNService("Available network connection services in the current set (*=enabled):\n* (Connected) SYNTH VPN \"NordVPN\" [VPN:org.example.otherclient]")
		sample.VPN = service.status
		// A separately selected physical IPv6 route, with a successful
		// IPv4 tunnel result, demonstrates the compact family clause.
		sample.Paths[2].Status, sample.Paths[2].Interface, sample.Paths[2].Fingerprint = "selected", "en0", "demo-v6-physical"
		sample.NextHops[routeTargets[2].host] = "fe80::1%en0"
		sample.Probes[2].Result, sample.Probes[2].Millis = "success", 32
		window = syntheticVPNWindow(sample)
	}
	if stage == "wireguard-observed" {
		service = observedVPNService("Available network connection services in the current set (*=enabled):\n* (Connected) SYNTH VPN (com.wireguard.macos) \"Example WireGuard\" [VPN:com.wireguard.macos]")
		sample.VPN = service.status
	}
	vpnCard, vpnSection, vpnHistory := assessVPN(window, service, true)
	if extendedVPN {
		sample.VPNIPv4, sample.VPNIPv6, sample.PeerEvidence = vpnHistory.ipv4, vpnHistory.ipv6, vpnHistory.peer
	}
	report := Report{Version: SchemaVersion, Mode: "demo", At: sample.At, DemoComplete: i == len(sequence)-1,
		Cards: dashboard(sample, sample.VPN), TCPMeasured: hasMeasuredTCP(sample)}
	if extendedVPN {
		report.Cards[0], report.VPNVerification = vpnCard, &vpnSection
	}
	probes := rowsFor(sample.Probes, func(p Probe) Row {
		return Row{p.Target, fmt.Sprintf("%s · %d ms", p.Result, p.Millis)}
	})
	probes = append(probes, Row{"System lookup · " + dnsName, sample.DNSResult})
	report.Sections = []Section{
		section("routes", "Current routes and gateways", "available", "Simulated kernel route lookups.", sampleEvidence(sample)[:len(sample.Paths)]),
		section("dns", "Configured DNS", "available", "Simulated default resolver settings.", []Row{{"Default configuration", "192.0.2.53"}}),
		section("probes", "Connectivity tests", "available", "Simulated results. Replay sends no traffic.", probes),
	}
	if extendedVPN {
		window.probeSection = report.Sections[2]
		combined := combinedProbeEvidence(sample, window, report.Sections[0], true)
		combined.Rows = append(combined.Rows, udpRows(sample)...)
		combined.Rows = append(combined.Rows, directTCPRows(sample.DirectTCP)...)
		report.ProbeEvidence = &combined
		report.UDP, report.UDPState = udpSummary(sample), udpState(sample)
		traffic := syntheticTraffic(stage)
		report.Traffic = &traffic
	}
	if sample.Resolver != nil {
		report.Sections[1].Rows = resolverRows(sample.Resolver)
	}
	if len(sample.Sites) > 0 {
		report.Sections = append(report.Sections, section("sites", "Named-site comparison", "observed", "Synthetic DNS/route/TCP/TLS observations; no external traffic.", siteRows(sample.Sites)))
	}
	if !extendedVPN {
		activity, ok := parseNetTop(demoActivity)
		report.Sections = append(report.Sections, activitySections(activity, ok)...)
	}
	path := lanPath{"IPv4", "en0", netip.MustParseAddr("192.0.2.1"), netip.MustParsePrefix("192.0.2.0/24"), "02:00:5e:00:53:10"}
	gateway := neighbor{"IPv4", "192.0.2.1", "02:00:5e:00:53:01", "en0"}
	peer := neighbor{"IPv4", "192.0.2.33", "02:00:5e:00:53:02", "en0"}
	_, previous := nearbyDevices([]lanPath{path}, [2][]neighbor{{gateway, peer}}, [2]bool{true, true}, sample.At.Add(-time.Minute))
	if stage == "dns-failure" || (i > 0 && sequence[i-1] == "dns-failure") {
		gateway.Link = "02:00:5e:00:53:03"
	}
	devices, state := nearbyDevices([]lanPath{path}, [2][]neighbor{{gateway, peer}}, [2]bool{true, true}, sample.At)
	report.Sections = append(report.Sections, devices)
	report.NeighborState = &state
	NoteGatewayChange(&report, previous)
	if capture == nil {
		capture = &Capture{}
	}
	report.Capture = capture
	report.Findings = []Finding{capture.Advance(sample, false)}
	return report, nil
}

// A demo sample deliberately has identical before/after route observations.
func syntheticVPNWindow(sample Sample) vpnWindow {
	snapshot := routeSnapshot{links: sample.Links, known: sample.LinksKnown}
	for _, path := range sample.Paths {
		snapshot.lookups = append(snapshot.lookups, routeLookup{
			Family: path.Family, Target: path.Target, Interface: path.Interface, Status: path.Status, Gateway: sample.NextHops[path.Target],
		})
	}
	return vpnWindow{before: snapshot, after: snapshot, probes: sample.Probes, dns: sample.DNSResult}
}

// An illustrative third-party tunnel with two successful IPv4 destinations
// and no IPv6 route. The interface name and readings are synthetic.
func syntheticTunnelSample(sample Sample) Sample {
	sample.Links = []Link{{"en0", "active"}, {"utun7", "unknown"}}
	sample.VPN = "unknown"
	sample.NextHops = make(map[string]string)
	for i, path := range sample.Paths {
		if path.Family == "IPv4" {
			sample.Paths[i].Interface = "utun7"
			sample.Paths[i].Fingerprint = "demo-tunnel-link17"
			sample.NextHops[path.Target] = sanitizedNextHop("link#17")
		} else {
			sample.Paths[i].Status = "no route"
			sample.Paths[i].Interface = ""
			sample.Paths[i].Fingerprint = "demo-no-route"
		}
	}
	for i, probe := range sample.Probes {
		if !netip.MustParseAddr(probeHost(probe.Target)).Is4() {
			sample.Probes[i].Result = "failed"
			sample.Probes[i].Millis = 2
		}
	}
	return sample
}

// The extended GUI replay starts offline, loses collector visibility during
// the interruption, observes a local change, and recovers. All values and
// gateway echo results are synthetic; no extra commands or traffic.
func syntheticOfflineSample(sample Sample, stage string) Sample {
	sample.VPN = "none"
	sample.PeerEvidence = "Off; remote state unavailable (synthetic)"
	sample.Resolver = &ResolverObservation{Address: "192.0.2.53", Scope: "Configured interface utun7", Route: "selected · utun7", Direct: "not sampled"}
	if stage == "offline-start" {
		// Construct an illustrative matched SERVFAIL response using the
		// real bounded DNS reply decoder. No packet is sent or received.
		if question, err := dnsQuestion(); err == nil {
			reply := slices.Clone(question)
			reply[2], reply[3] = 0x81, 0x82
			sample.Resolver.Direct, sample.Resolver.UDPResponded = dnsReply(question, reply)
		}
		sample.Sites = []SiteCheck{
			{Domain: "github.com", DNS: "timed out", Route: "skipped", TCP: "skipped", TLS: "skipped"},
			{Domain: "www.google.com", DNS: "resolved (cache possible)", Address: "192.0.2.40", Route: "selected · utun7", TCP: timeoutResult, TLS: "skipped"},
			{Domain: "www.wikipedia.org", DNS: "timed out", Route: "skipped", TCP: "skipped", TLS: "skipped"},
		}
	}
	sample.Underlay = &Underlay{
		Interface: "en0", Link: "active", IPv4: "192.0.2.24",
		Gateway: "192.0.2.1", DefaultState: "configured candidate",
		Neighbor: "cached mapping observed", GatewayCheck: "replied",
	}
	if stage == "offline-recovery" {
		return sample
	}
	sample.DNSResult = "timed out"
	for i, p := range sample.Probes {
		if slices.Contains(ipv4Checks, p.Target) {
			sample.Probes[i].Result, sample.Probes[i].Millis = timeoutResult, 2500
		} else {
			sample.Probes[i].Result = unreachableNetwork
		}
	}
	switch stage {
	case "offline-unavailable":
		for i := range sample.Probes {
			sample.Probes[i].Result, sample.Probes[i].Millis = "unavailable", 0
		}
		sample.DNSResult = "unavailable"
		sample.Underlay.Neighbor, sample.Underlay.GatewayCheck = "unavailable", "not sampled"
	case "offline-change":
		sample.Underlay.Link, sample.Underlay.IPv4, sample.Underlay.Gateway = "inactive", "none observed", ""
		sample.Underlay.DefaultState = "no physical default observed"
		sample.Underlay.Neighbor, sample.Underlay.GatewayCheck = "unavailable", "not sampled"
		sample.Links[0].State = "inactive"
		sample.DNSConfig = "fake-resolver-changed"
	}
	return sample
}

// Replay partial IPv4 reachability after the previous real synthetic
// recovery, then both targets fail while the same tunnel's next hop
// changes, then recover. Earlier exact evidence must survive.
func syntheticProgressiveSample(sample Sample, stage string) Sample {
	sample = syntheticOfflineSample(sample, "offline-recovery")
	sample.Underlay.GatewayCheck = "not sampled"
	for i, probe := range sample.Probes {
		if slices.Contains(ipv4Checks, probe.Target) {
			if stage == "progressive-outage" || stage == "progressive-partial" && probe.Target == ipv4Checks[0] {
				sample.Probes[i].Result, sample.Probes[i].Millis = timeoutResult, 2500
				if stage == "progressive-outage" {
					// Exercise the real OS-error classifier without opening a socket.
					sample.Probes[i].Result, sample.Probes[i].Millis = tcpError(context.Background(), syscall.ENETDOWN), 1
				}
			}
		}
	}
	if stage == "progressive-outage" || stage == "progressive-recovery" {
		for i, path := range sample.Paths {
			if path.Family == "IPv4" {
				sample.Paths[i].Fingerprint = "demo-tunnel-link18"
				sample.NextHops[path.Target] = sanitizedNextHop("link#18")
			}
		}
	}
	if stage == "progressive-outage" {
		sample.HTTP3 = []HTTP3Check{
			{Host: http3Targets[0], State: "Responded", Detail: "HTTP/3 status 200"},
			{Host: http3Targets[1], State: "Timed out", Detail: "QUIC handshake"},
		}
		sample.DNSResult = "timed out"
	}
	return sample
}

// Explicit process-summary fixture, not a flow subtotal or extrapolation.
// The second interval includes real zero and absent metrics separately.
func syntheticTraffic(stage string) TrafficReport {
	const all = "time,,bytes_in,bytes_out,\n" +
		"15:04:05,Example Browser.101,900000,100000,\n" +
		"time,,bytes_in,bytes_out,\n" +
		"15:04:06,Example Browser.101,4096,512,\n" +
		"15:04:06,kernel_task.0,128,64,\n" +
		"15:04:06,Unidentified owner,9999,9999,\n" +
		"15:04:06,Example Sync.102,2048,128,\n" +
		"15:04:06,Example UDP.103,0,8192,\n" +
		"15:04:06,Example Idle.104,0,0,\n"
	const tcp = "time,,bytes_in,bytes_out,re-tx,\n" +
		"15:04:05,Example Browser.101,900000,100000,10000,\n" +
		"time,,bytes_in,bytes_out,re-tx,\n" +
		"15:04:06,Example Browser.101,4096,512,24,\n" +
		"15:04:06,kernel_task.0,128,64,0,\n" +
		"15:04:06,Unidentified owner,9999,9999,9999,\n" +
		"15:04:06,Example Sync.102,2048,128,0,\n" +
		"15:04:06,Example Idle.104,0,0,0,\n"
	a, b := commandResult{output: all, ok: true}, commandResult{output: tcp, ok: true}
	switch stage {
	case "offline-unavailable":
		// The TCP mode returns bytes but not the requested re-tx column.
		// All-protocol bytes remain readable; no retry metrics are created.
		b = commandResult{output: "time,,bytes_in,bytes_out,\n15:04:05,Example Browser.101,900000,100000,\ntime,,bytes_in,bytes_out,\n15:04:06,Example Browser.101,4096,512,\n", ok: true}
	case "offline-change":
		// No usable sample: one missing interval, not zero retransmissions.
		a, b = commandResult{output: "time,,bytes_in,bytes_out,\n15:04:05,Example Browser.101,900000,100000,\n", ok: true}, commandResult{}
	case "offline-recovery":
		// Same byte observations; every measured TCP retry counter is zero.
		b.output = strings.ReplaceAll(tcp, ",512,24,", ",512,0,")
	case "progressive-partial":
		// A malformed process-mode output contains a nested flow.
		// Preserve the independent all-protocol sample, with TCP re-tx unavailable.
		b.output = strings.Replace(tcp, "Unidentified owner", "tcp4 192.0.2.3:50100<->1.1.1.1:443", 1)
	case "progressive-outage":
		// A malformed row width could shift counters; reject that TCP sample.
		b.output = strings.Replace(tcp, "Unidentified owner,9999,9999,9999,", "Unidentified owner,9999,9999,9999,9999,9999,", 1)
	}
	return combineProcessSummaries(a, b)
}
