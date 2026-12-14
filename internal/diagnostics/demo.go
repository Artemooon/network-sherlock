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
		sequence = append([]string{"offline-start", "offline-unavailable", "offline-change", "offline-recovery", "progressive-partial", "progressive-outage", "progressive-recovery", "tunnel-observed", "wireguard-observed"}, sequence...)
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
	if stage == "tunnel-observed" || stage == "wireguard-observed" || strings.HasPrefix(stage, "offline-") || strings.HasPrefix(stage, "progressive-") {
		sample, ok = fixture.Samples["working"]
		sample = syntheticTunnelSample(sample)
	}
	if !ok {
		return Report{}, fmt.Errorf("unknown demo sample")
	}
	if strings.HasPrefix(stage, "offline-") {
		sample = syntheticOfflineSample(sample, stage)
	}
	if strings.HasPrefix(stage, "progressive-") {
		sample = syntheticProgressiveSample(sample, stage)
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
	if stage == "wireguard-observed" {
		window.inspectRequested = true
		// Synthetic peer material; in a live reading all public identifiers
		// remain local to the WireGuard collector.
		peer := base64.StdEncoding.EncodeToString([]byte("12345678901234567890123456789012"))
		allowed, allowedOK := parseAllowedIPs(peer + "\t0.0.0.0/0")
		handshakes, handshakeOK := parseHandshakes(fmt.Sprintf("%s\t%d", peer, sample.At.Unix()-30))
		if allowedOK && handshakeOK {
			window.wgReadings = make(map[string]wireGuardReading)
			for _, route := range window.before.lookups {
				if route.Status == "selected" && tunnelInterface(route.Interface) {
					window.wgReadings[route.Target] = wireGuardReading{true, peerHandshakeEvidence(netip.MustParseAddr(route.Target), allowed, handshakes, sample.At.Unix())}
				}
			}
		}
	}
	vpnCard, vpnSection := assessVPN(window, vpnService{status: sample.VPN}, true)
	if strings.HasPrefix(stage, "offline-") || strings.HasPrefix(stage, "progressive-") {
		for _, row := range vpnSection.Rows {
			switch row.Label {
			case "IPv4":
				sample.VPNIPv4 = row.Value
			case "IPv6":
				sample.VPNIPv6 = row.Value
			}
		}
	}
	report := Report{Version: SchemaVersion, Mode: "demo", At: sample.At, DemoComplete: i == len(sequence)-1,
		Cards: dashboard(sample, sample.VPN)}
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
	activity, ok := parseNetTop(demoActivity)
	if sample.Resolver != nil {
		report.Sections[1].Rows = resolverRows(sample.Resolver)
	}
	if len(sample.Sites) > 0 {
		report.Sections = append(report.Sections, section("sites", "Named-site comparison", "observed", "Synthetic DNS/route/TCP/TLS observations; no external traffic.", siteRows(sample.Sites)))
	}
	report.Sections = append(report.Sections, activitySections(activity, ok)...)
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
			sample.Resolver.Direct = dnsReply(question, reply)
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
		sample.DNSResult = "timed out"
	}
	return sample
}
