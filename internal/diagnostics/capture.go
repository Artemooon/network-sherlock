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
	DirectTCP    *DirectTCPComparison `json:",omitempty"`
	HTTP3        []HTTP3Check         `json:",omitempty"`
	SiteStatus   string               `json:",omitempty"`
	Sites        []SiteCheck          `json:",omitempty"`
	Resolver     *ResolverObservation `json:",omitempty"`
	VPN          string
	SelfAssigned bool
	At           time.Time
	Links        []Link
	LinksKnown   bool
	Paths        []Path
	// Sanitized selected next hops, indexed by the same destination as Paths.
	// Keeping these separately preserves the existing compact Path value.
	NextHops     map[string]string `json:",omitempty"`
	Defaults     [2]string
	DNSConfig    string
	Probes       []Probe
	DNSResult    string
	Underlay     *Underlay `json:",omitempty"`
	PeerEvidence string    `json:",omitempty"`
	VPNIPv4      string    `json:",omitempty"`
	VPNIPv6      string    `json:",omitempty"`
}

type Capture struct {
	Count        int        `json:"count"`
	Working      *Sample    `json:"working,omitempty"`
	VerifiedIPv4 *Sample    `json:"verified_ipv4,omitempty"`
	Active       *Incident  `json:"active,omitempty"`
	OtherOpen    []Incident `json:"other_open,omitempty"`
	Recent       []Incident `json:"recent,omitempty"`
	Timeline     []Event    `json:"timeline,omitempty"`
	Last         *Sample    `json:"last,omitempty"`
}

type Event struct {
	At    time.Time `json:"at"`
	Title string    `json:"title"`
}

type Incident struct {
	FailureSamples  int                   `json:"failure_samples,omitempty"`
	LastFailureAt   *time.Time            `json:"last_failure_at,omitempty"`
	WorkingBeforeAt *time.Time            `json:"working_before_at,omitempty"`
	WorkingBefore   []Row                 `json:"working_before,omitempty"`
	DualIPv4        bool                  `json:"dual_ipv4,omitempty"`
	BeforeAt        *time.Time            `json:"before_at,omitempty"`
	BeforeLabel     string                `json:"before_label,omitempty"`
	During          []IncidentObservation `json:"during,omitempty"`
	OmittedChanges  int                   `json:"omitted_changes,omitempty"`
	LastAt          *time.Time            `json:"last_at,omitempty"`
	LastPositive    string                `json:"last_positive,omitempty"`
	After           []Row                 `json:"after,omitempty"`
	Before          []Row                 `json:"before,omitempty"`
	First           []Row                 `json:"first,omitempty"`
	At              time.Time             `json:"at"`
	Recovered       *time.Time            `json:"recovered,omitempty"`
	ReportedAt      *time.Time            `json:"reported_at,omitempty"`
	ReportedSample  []Row                 `json:"reported_sample,omitempty"`
	Kind            string                `json:"kind"`
	Title           string                `json:"title"`
	Evidence        []string              `json:"evidence"`
	Causes          string                `json:"causes"`
	TryNext         string                `json:"try_next,omitempty"`
	RequiredTargets []string              `json:"required_targets,omitempty"`
}

func (capture *Capture) Advance(sample Sample, marked bool) Finding {
	capture.Count++
	baseline, previous, verified := capture.Working, capture.Last, capture.VerifiedIPv4
	capture.Last = &sample
	// Keep the last fully measured IPv4+DNS success independently of
	// route baselines or partial reachability. Never merge older fields.
	if verifiedIPv4(&sample) {
		capture.VerifiedIPv4 = &sample
	}
	changed := changes(baseline, sample)
	open, recovery := capture.resolveOpen(sample)
	for i := range open {
		if open[i].DualIPv4 {
			open[i].updateIPv4(previous, sample)
		}
	}
	var coveredRoutes []string
	for _, incident := range open {
		if incident.Kind == "link" || incident.Kind == "route" {
			coveredRoutes = append(coveredRoutes, incident.RequiredTargets...)
		}
	}
	var candidates []*Incident
	if paths := classifyPath(baseline, sample, coveredRoutes); paths != nil {
		candidates = append(candidates, paths)
	}
	if connectivity := classifyConnectivity(baseline, previous, sample); connectivity != nil &&
		!slices.ContainsFunc(open, func(incident Incident) bool {
			return incident.Kind == connectivity.Kind && (!connectivity.DualIPv4 || incident.DualIPv4)
		}) {
		candidates = append(candidates, connectivity)
	}
	if len(candidates) == 0 && len(open) == 0 && marked {
		candidates = append(candidates, &Incident{Kind: "reported", Title: "Outage reported by you",
			Evidence: []string{"The available samples did not isolate the failure."},
			Causes:   "Possible causes include an intermittent link, an app-specific problem, a VPN policy change, or a failure between samples."})
	}
	for _, incident := range candidates {
		first := sample
		if !incident.At.IsZero() && previous != nil && incident.At.Equal(previous.At) {
			first = *previous
		}
		if incident.At.IsZero() {
			incident.At = sample.At
		}
		if index := slices.IndexFunc(open, func(item Incident) bool { return item.Kind == "reported" }); index >= 0 {
			// Preserve the user report as context. The first measured sample
			// and its time belong to the observed condition, even if the
			// original manual sample showed all checks working.
			reported := open[index]
			incident.ReportedAt = &reported.At
			incident.ReportedSample = reported.First
			open = slices.Delete(open, index, index+1)
		} else if marked && incident.Kind != "reported" {
			incident.ReportedAt = &sample.At
		}
		if incident.DualIPv4 {
			// A previous observation need not have been healthy. Keep its
			// real time and label rather than inventing a working baseline.
			prior := previous
			if prior == nil {
				prior = baseline
			}
			incident.initializeIPv4(prior, verified, first)
		} else {
			incident.Evidence = append(incident.Evidence, changed...)
			incident.TryNext = tryNext(incident.Kind, sample.SelfAssigned)
			incident.First = sampleEvidence(first)
			if baseline != nil {
				incident.Before = sampleEvidence(*baseline)
				incident.BeforeAt = &baseline.At
				incident.Evidence = append(incident.Evidence, "Previous working sample at "+baseline.At.Local().Format("15:04:05")+".")
			} else {
				incident.Evidence = append(incident.Evidence, "No working sample was available before this observation.")
			}
		}
		if summary := directTCPSummary(first); summary != "" {
			incident.Evidence = slices.Insert(incident.Evidence, min(1, len(incident.Evidence)), summary)
		}
		if summary := siteSummary(first.Sites); summary != "" {
			if incident.DualIPv4 && strings.HasPrefix(incident.Title, "Physical network changed") {
				incident.Evidence = append(incident.Evidence, summary)
			} else {
				incident.Evidence = append([]string{summary}, incident.Evidence...)
			}
		}
		if sample.DNSResult == "off" {
			incident.Evidence = append(incident.Evidence, "External probes were off. Internet and DNS reachability were untested.")
		}
		open = append(open, *incident)
		capture.record(sample.At, incident.Title)
	}
	capture.Active, capture.OtherOpen = nil, nil
	if len(open) > 0 {
		index := len(open) - 1
		if dual := slices.IndexFunc(open, func(i Incident) bool { return i.DualIPv4 }); dual >= 0 {
			index = dual
		}
		capture.Active = &open[index]
		capture.OtherOpen = slices.Delete(slices.Clone(open), index, index+1)
	}
	if active := capture.Active; active != nil {
		return Finding{"warning", active.Title, active.Causes}
	}
	if recovery != nil {
		if working(sample) {
			capture.remember(sample)
		}
		return *recovery
	}
	if len(changed) > 0 {
		capture.record(sample.At, strings.Join(changed, " "))
	}
	if working(sample) {
		if baseline == nil {
			capture.record(sample.At, "Working baseline recorded")
		}
		capture.remember(sample)
		if sample.DNSResult == "off" {
			return Finding{"info", "Local network path available", "The route configuration provides a local baseline. Internet and DNS reachability are untested."}
		}
		return Finding{"good", "Connectivity checks passed", "At least one direct TCP target and the system name lookup worked in this sample."}
	}
	if baseline != nil {
		return Finding{"info", "Waiting for a clearer sample", "The previous working sample is retained while the watch checks again."}
	}
	return Finding{"info", "Waiting for a working baseline", "The available signals are incomplete. Mark the outage if you are already experiencing it."}
}

func (capture *Capture) resolveOpen(sample Sample) ([]Incident, *Finding) {
	open := slices.Clone(capture.OtherOpen)
	if capture.Active != nil {
		open = append(open, *capture.Active)
	}
	var recovery *Finding
	open = slices.DeleteFunc(open, func(incident Incident) bool {
		if !recovered(&incident, sample) {
			return false
		}
		finding := Finding{"good", "Recovery observed", "The signals that failed are working in this sample. First-failure evidence is retained."}
		if incident.Kind == "link" || incident.Kind == "route" {
			finding = Finding{"info", "Local route restored", "The affected local routing signal recovered. See the current DNS and TCP cards for reachability."}
		}
		if incident.DualIPv4 {
			incident.LastAt = &sample.At
			incident.After = outageRows(sample)
			incident.LastPositive = sample.At.Local().Format("15:04:05") + " · Both IPv4 TCP destinations reached on recovery. DNS and VPN evidence are separate."

			finding = Finding{"good", "IPv4 TCP recovery observed", "Both failed IPv4 destinations reached in this sample. DNS and VPN evidence remain separate; the full incident is retained."}
		}
		capture.finish(incident, sample.At, finding.Title)
		recovery = &finding
		return true
	})
	return open, recovery
}

// A stored, dated observation must be exactly what this sample measured.
// Missing collector results stay unavailable; do not fill them from earlier
// snapshots and accidentally give old routing evidence a new timestamp.
func (capture *Capture) remember(s Sample) {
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

func classifyPath(base *Sample, s Sample, covered []string) *Incident {
	var routeLoss []string
	var routeTargets []string
	var lostLink string
	if base != nil {
		for _, before := range base.Paths {
			after := pathFor(s, before.Target)
			if before.Status != "selected" || !failedPath(after.Status) || slices.Contains(covered, before.Target) {
				continue
			}
			if !tunnelInterface(before.Interface) && linkState(*base, before.Interface) == "active" {
				state := linkState(s, before.Interface)
				if lostLink == "" && (state == "inactive" || state == "missing") {
					lostLink = fmt.Sprintf("%s changed from active to %s.", before.Interface, state)
				}
			}
			routeLoss = append(routeLoss, fmt.Sprintf("%s route to %s changed to %s.", before.Family, before.Target, after.Status))
			routeTargets = append(routeTargets, before.Target)
		}
	} else if len(s.Paths) > 0 && !slices.ContainsFunc(s.Paths, func(p Path) bool { return !failedPath(p.Status) }) {
		for _, path := range s.Paths {
			if slices.Contains(covered, path.Target) {
				continue
			}
			routeLoss = append(routeLoss, fmt.Sprintf("%s route to %s reports %s.", path.Family, path.Target, path.Status))
			routeTargets = append(routeTargets, path.Target)
		}
	}
	if lostLink != "" {
		return &Incident{Kind: "link", Title: "Network interface lost its link",
			Evidence: append([]string{lostLink}, routeLoss...), RequiredTargets: routeTargets,
			Causes: "Check Wi-Fi association or roaming, a cable or adapter, and the router or access point. A network switch can produce the same sequence."}
	}
	if len(routeLoss) > 0 {
		return &Incident{Kind: "route", Title: routeLossTitle(base),
			Evidence: routeLoss, RequiredTargets: routeTargets,
			Causes: "A gateway, DHCP lease, network switch, or VPN route policy may explain the path loss. Some destinations or address families may still work."}
	}
	return nil
}

func classifyConnectivity(base, previous *Sample, s Sample) *Incident {
	if strongIPv4Failure(s) {
		return newIPv4Incident()
	}
	if (s.DNSResult == "failed" || s.DNSResult == "timed out") && successfulDirect(s) {
		return &Incident{Kind: "dns", Title: "Name resolution failed while direct TCP worked",
			Evidence: []string{"The macOS lookup for " + dnsName + " " + s.DNSResult + ".", "Direct TCP still worked for at least one test destination."},
			Causes:   "The configured resolver, DNS filtering, scoped VPN DNS, or a lookup-specific problem could explain the failure. Applications may use other resolvers."}
	}
	if len(s.Probes) > 0 && !successfulDirect(s) {
		// Confirm a failed direct sample and require prior success on two endpoints.
		// A single target or one interval is insufficient to label upstream loss.
		if base != nil && previous != nil && !successfulDirect(*previous) &&
			s.At.Sub(previous.At) > 0 && s.At.Sub(previous.At) <= time.Minute {
			var lost []string
			for _, probe := range s.Probes {
				if probe.Result == "failed" &&
					probeResult(*previous, probe.Target) == "failed" && probeResult(*base, probe.Target) == "success" &&
					pathFor(*previous, probeHost(probe.Target)).Status == "selected" &&
					pathFor(s, probeHost(probe.Target)).Status == "selected" {
					lost = append(lost, probe.Target)
				}
			}
			if len(lost) >= 2 {
				evidence := []string{"Previously working direct TCP targets failed twice while macOS still selected routes to them.", "Failed targets: " + strings.Join(lost, ", ") + "."}
				return &Incident{At: previous.At, Kind: "upstream", Title: "Direct internet reachability degraded",
					Evidence: evidence, RequiredTargets: lost,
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
		if hop := s.NextHops[p.Target]; hop != "" {
			value += " · next hop " + hop
		}
		rows = append(rows, Row{p.Family + " route to " + p.Target, value})
	}
	for _, p := range s.Probes {
		rows = append(rows, Row{"TCP " + p.Target, fmt.Sprintf("%s · %d ms", p.Result, p.Millis)})
	}
	rows = append(rows, Row{"System lookup · " + dnsName, s.DNSResult})
	rows = append(rows, resolverRows(s.Resolver)...)
	if s.SiteStatus != "" {
		rows = append(rows, Row{"Named-site checks", s.SiteStatus})
	}
	rows = append(rows, siteRows(s.Sites)...)
	rows = append(rows, directTCPRows(s.DirectTCP)...)
	return append(rows, udpRows(s)...)
}

func (capture *Capture) MarkRecovered(at time.Time) (Finding, bool) {
	if capture.Active == nil || capture.Active.Kind != "reported" {
		return Finding{}, false
	}
	capture.finish(*capture.Active, at, "Recovery reported by you")
	capture.Active = nil
	return Finding{"info", "Recovery reported by you", "The watch has kept the outage evidence. This recovery was marked manually."}, true
}

func (capture *Capture) finish(incident Incident, at time.Time, title string) {
	incident.Recovered = &at
	capture.Recent = lastN(append(capture.Recent, incident), 8)
	capture.record(at, title)
}

func probeResult(s Sample, target string) string {
	for _, p := range s.Probes {
		if p.Target == target {
			if measuredFailure(p.Result) {
				return "failed"
			}
			return p.Result
		}
	}
	return ""
}

func recovered(incident *Incident, s Sample) bool {
	switch incident.Kind {
	case "route", "link":
		if incident.Before == nil {
			// A watch started offline has no evidence that every family was
			// available before that outage. Observe the first restored route.
			return slices.ContainsFunc(s.Paths, func(p Path) bool { return p.Status == "selected" })
		}
		return len(incident.RequiredTargets) > 0 &&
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
		return len(incident.RequiredTargets) > 0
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
	if base.VPN != "" && base.VPN != "unknown" && s.VPN != "" && s.VPN != "unknown" && base.VPN != s.VPN {
		result = append(result, "The macOS VPN service changed state.")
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
