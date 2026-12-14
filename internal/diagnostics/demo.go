package diagnostics

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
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
		sequence = append([]string{"tunnel-observed", "wireguard-observed"}, sequence...)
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
	if stage == "tunnel-observed" || stage == "wireguard-observed" {
		sample, ok = fixture.Samples["working"]
		sample = syntheticTunnelSample(sample)
	}
	if !ok {
		return Report{}, fmt.Errorf("unknown demo sample")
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
			Family: path.Family, Target: path.Target, Interface: path.Interface, Status: path.Status,
		})
	}
	return vpnWindow{before: snapshot, after: snapshot, probes: sample.Probes, dns: sample.DNSResult}
}

// An illustrative third-party tunnel with two successful IPv4 destinations
// and no IPv6 route. The interface name and readings are synthetic.
func syntheticTunnelSample(sample Sample) Sample {
	sample.Links = []Link{{"en0", "active"}, {"utun7", "unknown"}}
	sample.VPN = "unknown"
	for i, path := range sample.Paths {
		if path.Family == "IPv4" {
			sample.Paths[i].Interface = "utun7"
			sample.Paths[i].Fingerprint = "demo-tunnel"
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
