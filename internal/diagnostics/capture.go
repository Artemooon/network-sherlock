package diagnostics

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

type Link struct {
	Name  string
	State string
}

type Path struct {
	Family      string
	Target      string
	Interface   string
	Fingerprint string
	Status      string
}

type Probe struct {
	Target string
	Result string
	Millis int64
}

type Sample struct {
	At         time.Time
	Links      []Link
	LinksKnown bool
	Paths      []Path
	Defaults   [2]string
	DNSConfig  string
	Probes     []Probe
	DNSResult  string
}

type Capture struct {
	Count    int        `json:"count"`
	Working  *Sample    `json:"working,omitempty"`
	Active   *Incident  `json:"active,omitempty"`
	Recent   []Incident `json:"recent,omitempty"`
	Timeline []Event    `json:"timeline,omitempty"`
	Last     *Sample    `json:"last,omitempty"`
}

type Event struct {
	At    time.Time `json:"at"`
	Title string    `json:"title"`
}

type Incident struct {
	Before          []Row      `json:"before,omitempty"`
	First           []Row      `json:"first,omitempty"`
	At              time.Time  `json:"at"`
	Recovered       *time.Time `json:"recovered,omitempty"`
	Kind            string     `json:"kind"`
	Title           string     `json:"title"`
	Evidence        []string   `json:"evidence"`
	Causes          string     `json:"causes"`
	RequiredTargets []string   `json:"required_targets,omitempty"`
}

func (capture *Capture) Advance(sample Sample, marked bool) Finding {
	capture.Count++
	baseline, previous := capture.Working, capture.Last
	capture.Last = &sample
	changed := changes(baseline, sample)
	current := classify(baseline, previous, sample)
	if current == nil && marked {
		current = &Incident{Kind: "reported", Title: "Outage reported by you",
			Evidence: []string{"The available samples did not isolate the failure."},
			Causes:   "Possible causes include an intermittent link, an app-specific problem, a VPN policy change, or a failure between samples."}
	}
	if current != nil && (capture.Active == nil || (capture.Active.Kind == "reported" && current.Kind != "reported")) {
		if prior := capture.Active; prior != nil {
			current.At = prior.At
			current.Evidence = append(current.Evidence, "This followed the outage you marked at "+prior.At.Local().Format("15:04:05")+".")
		}
		if current.At.IsZero() {
			current.At = sample.At
		}
		if marked && current.Kind != "reported" {
			current.Evidence = append(current.Evidence, "You marked the connection down.")
		}
		current.Evidence = append(current.Evidence, changed...)
		first := sample
		if previous != nil && current.At.Equal(previous.At) {
			first = *previous
		}
		current.First = sampleEvidence(first)
		if baseline != nil {
			current.Before = sampleEvidence(*baseline)
			current.Evidence = append(current.Evidence, "Previous working sample at "+baseline.At.Local().Format("15:04:05")+".")
		} else {
			current.Evidence = append(current.Evidence, "No working sample was available before this observation.")
		}
		if sample.DNSResult == "off" {
			current.Evidence = append(current.Evidence, "External probes were off. Internet and DNS reachability were untested.")
		}
		capture.Active = current
		capture.record(current.At, current.Title)
	}
	if active := capture.Active; active != nil {
		if current == nil && recovered(active, baseline, sample) {
			at := sample.At
			active.Recovered = &at
			capture.Recent = append(capture.Recent, *active)
			capture.Recent = lastN(capture.Recent, 8)
			capture.Active = nil
			capture.record(at, "Recovery observed")
			if working(sample) {
				capture.remember(baseline, sample)
			}
			return Finding{"good", "Recovery observed", "The signals that failed are working in this sample. First-failure evidence is retained."}
		}
		return Finding{"warning", active.Title, active.Causes}
	}
	if len(changed) > 0 {
		capture.record(sample.At, strings.Join(changed, " "))
	}
	if working(sample) {
		if baseline == nil {
			capture.record(sample.At, "Working baseline recorded")
		}
		capture.remember(baseline, sample)
		if sample.DNSResult == "off" {
			return Finding{"info", "Local network path available", "The route configuration provides a local baseline. Internet and DNS reachability are untested."}
		}
		return Finding{"good", "Connectivity checks passed", "At least one direct TCP target and the system name lookup worked in this sample."}
	}
	return Finding{"info", "Waiting for a working baseline", "The available signals are incomplete. Mark the outage if you are already experiencing it."}
}

func (capture *Capture) remember(before *Sample, s Sample) {
	if before != nil && len(changes(before, s)) == 0 {
		for i, path := range s.Paths {
			if old := pathFor(*before, path.Target); path.Status == "unavailable" && old.Status == "selected" {
				s.Paths = slices.Clone(s.Paths)
				s.Paths[i] = old
			}
		}
		for i, result := range s.Defaults {
			if result == "" {
				s.Defaults[i] = before.Defaults[i]
			}
		}
		if !s.LinksKnown {
			s.Links, s.LinksKnown = before.Links, before.LinksKnown
		}
		if s.DNSConfig == "" {
			s.DNSConfig = before.DNSConfig
		}
	}
	capture.Working = &s
}

func routeLossTitle(base *Sample) string {
	if base == nil {
		return "No usable route observed"
	}
	return "Previously usable route lost"
}

func (capture *Capture) record(at time.Time, title string) {
	capture.Timeline = lastN(append(capture.Timeline, Event{at, title}), 120)
}

func lastN[T any](items []T, limit int) []T {
	if len(items) <= limit {
		return items
	}
	return append([]T(nil), items[len(items)-limit:]...)
}

func working(s Sample) bool {
	return slices.ContainsFunc(s.Paths, func(p Path) bool { return p.Status == "selected" }) &&
		(s.DNSResult == "off" || (successfulDirect(s) && s.DNSResult == "success"))
}

func successfulDirect(s Sample) bool {
	return slices.ContainsFunc(s.Probes, func(p Probe) bool { return p.Result == "success" })
}

func pathFor(s Sample, target string) Path {
	for _, path := range s.Paths {
		if path.Target == target {
			return path
		}
	}
	return Path{Status: "unavailable"}
}

func linkState(s Sample, name string) string {
	for _, link := range s.Links {
		if link.Name == name {
			return link.State
		}
	}
	if s.LinksKnown {
		return "missing"
	}
	return "unknown"
}

func failedPath(status string) bool {
	return status == "no route" || status == "blocked by route" || status == "interface down"
}

func classify(base, previous *Sample, s Sample) *Incident {
	var routeLoss []string
	var routeTargets []string
	if base != nil {
		for _, before := range base.Paths {
			after := pathFor(s, before.Target)
			if before.Status != "selected" || !failedPath(after.Status) {
				continue
			}
			if !tunnelInterface(before.Interface) && linkState(*base, before.Interface) == "active" {
				state := linkState(s, before.Interface)
				if state == "inactive" || state == "missing" {
					return &Incident{Kind: "link", Title: "Network interface lost its link",
						Evidence: []string{fmt.Sprintf("%s changed from active to %s.", before.Interface, state),
							fmt.Sprintf("The %s route to %s changed to %s.", before.Family, before.Target, after.Status)},
						Causes:          "Check Wi-Fi association or roaming, a cable or adapter, and the router or access point. A network switch can produce the same sequence.",
						RequiredTargets: []string{before.Target}}
				}
			}
			routeLoss = append(routeLoss, fmt.Sprintf("%s route to %s changed to %s.", before.Family, before.Target, after.Status))
			routeTargets = append(routeTargets, before.Target)
		}
	} else if len(s.Paths) > 0 && !slices.ContainsFunc(s.Paths, func(p Path) bool { return !failedPath(p.Status) }) {
		for _, path := range s.Paths {
			routeLoss = append(routeLoss, fmt.Sprintf("%s route to %s reports %s.", path.Family, path.Target, path.Status))
			routeTargets = append(routeTargets, path.Target)
		}
	}
	if len(routeLoss) > 0 {
		return &Incident{Kind: "route", Title: routeLossTitle(base),
			Evidence: routeLoss, RequiredTargets: routeTargets,
			Causes: "A gateway, DHCP lease, network switch, or VPN route policy may explain the path loss. Some destinations or address families may still work."}
	}
	if (s.DNSResult == "failed" || s.DNSResult == "timed out") && successfulDirect(s) {
		return &Incident{Kind: "dns", Title: "Name resolution failed while direct TCP worked",
			Evidence: append([]string{"The macOS lookup for " + dnsName + " " + s.DNSResult + "."}, probeEvidence(s)...),
			Causes:   "The configured resolver, DNS filtering, scoped VPN DNS, or a lookup-specific problem could explain the failure. Applications may use other resolvers."}
	}
	if len(s.Probes) > 0 && !successfulDirect(s) {
		// Confirm a failed direct sample and require prior success on two endpoints.
		// A single target or one interval is insufficient to label upstream loss.
		if base != nil && previous != nil && !successfulDirect(*previous) {
			var lost []string
			for _, probe := range s.Probes {
				if probe.Result == "failed" &&
					probeResult(*previous, probe.Target) == "failed" && probeResult(*base, probe.Target) == "success" &&
					pathFor(s, probeHost(probe.Target)).Status == "selected" {
					lost = append(lost, probe.Target)
				}
			}
			if len(lost) >= 2 {
				evidence := []string{"Previously working direct TCP targets failed twice while macOS still selected routes to them."}
				return &Incident{At: previous.At, Kind: "upstream", Title: "Direct internet reachability degraded",
					Evidence: append(evidence, probeEvidence(*previous)...), RequiredTargets: lost,
					Causes: "Possible causes include the local gateway, ISP or upstream routing, captive portal, packet filtering, VPN egress, or endpoint failure."}
			}
		}
	}
	return nil
}

func sampleEvidence(s Sample) []Row {
	var rows []Row
	for _, p := range s.Paths {
		value := p.Status
		if p.Interface != "" {
			value += " · " + p.Interface
		}
		rows = append(rows, Row{p.Family + " route to " + p.Target, value})
	}
	for _, p := range s.Probes {
		rows = append(rows, Row{"TCP " + p.Target, fmt.Sprintf("%s · %d ms", p.Result, p.Millis)})
	}
	return append(rows, Row{"System lookup · " + dnsName, s.DNSResult})
}

func (capture *Capture) MarkRecovered(at time.Time) (Finding, bool) {
	if capture.Active == nil || capture.Active.Kind != "reported" {
		return Finding{}, false
	}
	incident := capture.Active
	incident.Recovered = &at
	capture.Recent = lastN(append(capture.Recent, *incident), 8)
	capture.Active = nil
	capture.record(at, "Recovery reported by you")
	return Finding{"info", "Recovery reported by you", "The watch has kept the outage evidence. This recovery was marked manually."}, true
}

func probeEvidence(s Sample) []string {
	var evidence []string
	for _, p := range s.Probes {
		if p.Result != "skipped" {
			evidence = append(evidence, fmt.Sprintf("%s %s (%d ms).", p.Target, p.Result, p.Millis))
		}
	}
	return evidence
}

func probeResult(s Sample, target string) string {
	for _, p := range s.Probes {
		if p.Target == target {
			return p.Result
		}
	}
	return ""
}

func recovered(incident *Incident, baseline *Sample, s Sample) bool {
	switch incident.Kind {
	case "route", "link":
		return slices.ContainsFunc(s.Paths, func(p Path) bool { return p.Status == "selected" }) &&
			!slices.ContainsFunc(incident.RequiredTargets, func(target string) bool {
				return pathFor(s, target).Status != "selected"
			})
	case "dns":
		return s.DNSResult == "success" && successfulDirect(s)
	case "upstream":
		for _, target := range incident.RequiredTargets {
			if probeResult(s, target) != "success" {
				return false
			}
		}
		return s.DNSResult == "success"
	case "reported":
		return baseline != nil && s.DNSResult != "off" && working(s)
	default:
		return false
	}
}

func changes(base *Sample, s Sample) []string {
	if base == nil {
		return nil
	}
	var result []string
	for i, family := range []string{"IPv4", "IPv6"} {
		if base.Defaults[i] != "" && s.Defaults[i] != "" && base.Defaults[i] != s.Defaults[i] {
			result = append(result, family+" default route or gateway changed.")
		}
	}
	tunnelChanged, pathChanged := false, false
	for _, path := range s.Paths {
		old := pathFor(*base, path.Target)
		if old.Status != "selected" || path.Status != "selected" || old.Fingerprint == path.Fingerprint {
			continue
		}
		pathChanged = true
		tunnelChanged = tunnelChanged || tunnelInterface(old.Interface) || tunnelInterface(path.Interface)
	}
	if tunnelChanged {
		result = append(result, "A sampled route changed and a tunnel-like interface was involved.")
	} else if pathChanged {
		result = append(result, "A sampled effective route changed.")
	}
	if base.DNSConfig != "" && s.DNSConfig != "" && base.DNSConfig != s.DNSConfig {
		result = append(result, "System resolver configuration changed.")
	}
	return result
}
