package diagnostics

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"time"
)

//go:embed testdata/demo.json
var demoJSON []byte

func Demo(capture *Capture) (Report, error) {
	var samples []Sample
	if err := json.Unmarshal(demoJSON, &samples); err != nil {
		return Report{}, err
	}
	i := 0
	if capture != nil {
		i = capture.Count
	}
	if i < 0 || i >= len(samples) {
		return Report{}, fmt.Errorf("demo replay has ended")
	}
	sample := samples[i]
	sample.At = time.Now().UTC().Truncate(time.Second)
	report := Report{Version: SchemaVersion, Mode: "demo", At: sample.At, DemoComplete: i == len(samples)-1}
	var routes []Row
	for _, path := range sample.Paths {
		routes = append(routes, Row{path.Family + " · " + path.Target, path.Status + " · " + path.Interface})
	}
	probes := rowsFor(sample.Probes, func(p Probe) Row {
		return Row{p.Target, fmt.Sprintf("%s · %d ms", p.Result, p.Millis)}
	})
	probes = append(probes, Row{"System lookup · " + dnsName, sample.DNSResult})
	report.Sections = []Section{
		section("routes", "Sampled routes", "available", "Simulated kernel route lookups.", routes),
		linksSection(sample),
		section("dns", "System resolver configuration", "available", "The simulated outage coincides with a resolver configuration change.", nil),
		section("probes", "Connectivity tests", "available", "Simulated results. Replay sends no traffic.", probes),
	}
	if capture == nil {
		capture = &Capture{}
	}
	report.Capture = capture
	report.Findings = []Finding{capture.Advance(sample, false)}
	return report, nil
}
