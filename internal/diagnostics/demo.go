package diagnostics

import (
	_ "embed"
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
	var fixture struct {
		Sequence []string
		Samples  map[string]Sample
	}
	if err := json.Unmarshal(demoJSON, &fixture); err != nil {
		return Report{}, err
	}
	i := 0
	if capture != nil {
		i = capture.Count
	}
	if i < 0 || i >= len(fixture.Sequence) {
		return Report{}, fmt.Errorf("demo replay has ended")
	}
	sample, ok := fixture.Samples[fixture.Sequence[i]]
	if !ok {
		return Report{}, fmt.Errorf("unknown demo sample")
	}
	sample.At = time.Now().UTC().Truncate(time.Second)
	if capture != nil && capture.Last != nil && !sample.At.After(capture.Last.At) {
		sample.At = capture.Last.At.Add(time.Second)
	}
	report := Report{Version: SchemaVersion, Mode: "demo", At: sample.At, DemoComplete: i == len(fixture.Sequence)-1,
		Cards: dashboard(sample, sample.VPN)}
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
	if i == 1 || i == 2 {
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
