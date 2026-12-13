package diagnostics

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIndependentCards(t *testing.T) {
	raw := "Available network connection services in the current set (*=enabled):\n* (Connected)   example VPN (Example)\n"
	if v := parseVPNServices(raw); v != "connected" {
		t.Fatalf("VPN state = %s", v)
	}
	sample := goodSample(time.Now())
	sample.Paths[0].Interface = "utun4"
	sample.DNSResult = "timed out"
	report := dashboard(sample, "connected")
	if report[0].State != "good" || report[1].State != "bad" || report[2].State != "good" {
		t.Fatalf("cards were coupled: %v", report)
	}
	for i := range sample.Probes {
		sample.Probes[i].Result = "failed"
	}
	sample.DNSResult = "success"
	report = dashboard(sample, "unknown")
	if report[0].State != "neutral" || report[0].Title != "Tunnel route seen" ||
		report[1].State != "good" || report[2].State != "bad" {
		t.Fatalf("tunnel routes suggested health or TCP suggested failed DNS: %v", report)
	}
	sample.Paths[0].Interface = "en0"
	sample.Probes = nil
	sample.DNSResult = "off"
	report = dashboard(sample, "disconnected")
	if report[0].Title != "Disconnected" || report[1].Title != "Unchecked" || report[2].Title != "Unchecked" {
		t.Fatalf("disconnect or opt-out was misreported: %v", report)
	}
}

func TestRecentActivityUsesOwnedPublicFlowsFromSecondSample(t *testing.T) {
	raw, err := os.ReadFile("testdata/nettop.csv")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := parseNetTop(string(raw))
	if !ok || !p.bytes || !p.retry {
		t.Fatalf("CSV sample unavailable: %+v", p)
	}
	if app := p.processes["Example Browser"]; app.received != 4096 || app.sent != 512 || app.retry != 24 || app.established != 1 {
		t.Fatalf("browser included a subtotal, previous baseline or LAN flow: %+v", app)
	}
	if p.processes["Example Sync"].received != 2048 || p.processes["Example Mail"].opening != 1 {
		t.Fatalf("IPv6 or opening state missing: %+v", p)
	}
	sections := activitySections(p, true)
	if len(sections[2].Rows) != 1 || sections[2].Rows[0].Label != "Example Browser" ||
		!strings.Contains(sections[2].Note, "packet loss is unavailable") {
		t.Fatalf("unexpected retransmission section: %v", sections[2])
	}
	oneSample, _, _ := strings.Cut(string(raw), "\ntime,,state")
	if _, ok := parseNetTop(oneSample); ok {
		t.Fatal("one sample could expose cumulative counters as recent activity")
	}
}

func TestFallbackKeepsTrafficAndLossUnavailable(t *testing.T) {
	raw := "p101\ncBrowser\nf2\ntIPv4\nPTCP\nn192.0.2.1:48201->1.1.1.1:443\nTST=ESTABLISHED\nf3\ntIPv4\nPTCP\nn192.0.2.1:48202->8.8.8.8:443\nTST=SYN_SENT\n"
	result := readActivity(context.Background(), func(_ context.Context, path string, _ ...string) commandResult {
		if path == "/usr/sbin/lsof" {
			return commandResult{output: raw, ok: true}
		}
		return commandResult{}
	})
	if len(result[0].Rows) != 1 || result[0].Rows[0].Value != "1 established · no traffic measured" ||
		len(result[1].Rows) != 1 || result[1].Rows[0].Value != "1 opening" || result[2].Status != "unavailable" {
		t.Fatalf("socket fallback implied measured traffic or loss: %v", result)
	}
}

func TestGatewayEvidenceUsesARecentMatchingLAN(t *testing.T) {
	start := time.Date(2026, 11, 1, 14, 0, 0, 0, time.UTC)
	sample := goodSample(start)
	raw := "en0: flags=0<UP>\n\tether 02:00:5e:00:53:10\n\tinet 192.0.2.14 netmask 0xffffff00 broadcast 192.0.2.255\n"
	addresses := interfaceAddresses(raw)
	ipv4 := []route{
		{"IPv4", "default", "192.0.2.1", "en0", "UGScg"},
		{"IPv4", "default", "10.0.0.1", "en2", "UGScg"},
	}
	paths := activeLAN([2][]route{ipv4}, []routeLookup{{"IPv4", "1.1.1.1", "192.0.2.1", "en0", "selected"}}, sample, addresses, interfaceMACs(raw))
	if len(paths) != 1 || paths[0].iface != "en0" {
		t.Fatalf("active LAN was ambiguous: %+v", paths)
	}
	cache := [2][]neighbor{{
		{"IPv4", "192.0.2.1", "02:00:5e:00:53:01", "en0"},
		{"IPv4", "10.0.0.1", "02:00:5e:00:53:02", "en2"},
	}}
	view, previous := nearbyDevices(paths, cache, [2]bool{true}, start)
	if len(view.Rows) != 1 || len(previous.Gateways) != 1 || strings.Contains(view.Rows[0].Value, "02:00:5e") {
		t.Fatalf("unrelated or unnecessary addresses exposed: %v", view)
	}
	cache[0][0].Link = "02:00:5e:00:53:03"
	_, next := nearbyDevices(paths, cache, [2]bool{true}, start.Add(2*time.Minute))
	report := Report{NeighborState: &next}
	NoteGatewayChange(&report, previous)
	if len(report.Sections) != 1 || report.Sections[0].Status != "observed" || !strings.Contains(report.Sections[0].Note, "failover") {
		t.Fatalf("wrong interpretation of a changed gateway mapping: %v", report.Sections)
	}
	changedNetwork := append([]lanPath(nil), paths...)
	changedNetwork[0].subnet = netip.MustParsePrefix("192.0.2.0/25")
	_, other := nearbyDevices(changedNetwork, cache, [2]bool{true}, next.At)
	changedNetwork[0] = paths[0]
	changedNetwork[0].localMAC = "02:00:5e:00:53:11"
	_, otherMAC := nearbyDevices(changedNetwork, cache, [2]bool{true}, next.At)
	_, dead := nearbyDevices(paths, cache, [2]bool{}, next.At)
	for _, state := range []NeighborState{other, otherMAC, dead, {At: start.Add(time.Hour), Gateways: next.Gateways}} {
		report := Report{NeighborState: &state}
		NoteGatewayChange(&report, previous)
		if len(report.Sections) > 0 {
			t.Fatalf("different subnet, failed collector or stale sample was compared: %v", report.Sections)
		}
	}
}

func TestWatchKeepsBaselineBeyondFourHours(t *testing.T) {
	start := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	capture := &Capture{}
	for i := range 1100 {
		capture.Advance(goodSample(start.Add(time.Duration(i)*15*time.Second)), false)
	}
	later := goodSample(start.Add(1100 * 15 * time.Second))
	later.DNSResult = "failed"
	capture.Advance(later, false)
	if capture.Count != 1101 || capture.Active == nil || capture.Active.Kind != "dns" ||
		capture.Active.Before == nil || len(capture.Timeline) > 120 {
		t.Fatalf("long capture lost its baseline or exceeded retention: %#v", capture)
	}
}

func TestDHCPHintRequiresLinkLocalAndMissingRoute(t *testing.T) {
	raw := "en0: flags=0<UP>\n\tinet 169.254.1.14 netmask 0xffff0000 broadcast 169.254.255.255\n"
	p := goodSample(time.Now())
	for i := range p.Paths {
		p.Paths[i].Status = "no route"
	}
	addresses := interfaceAddresses(raw)
	if !selfAssignedIPv4(p, addresses) {
		t.Fatal("missing evidence-backed link-local IPv4 hint")
	}
	p.Paths[0].Status = "unavailable"
	if selfAssignedIPv4(p, addresses) {
		t.Fatal("unavailable route collector should not support an address-assignment hint")
	}
	p.Paths[0].Status = "selected"
	if selfAssignedIPv4(p, addresses) {
		t.Fatal("usable route should suppress the hint")
	}
}

func TestResolverDetailsExcludeUnrelatedScopes(t *testing.T) {
	resolvers, ok := parseResolvers(fixture(t)["resolvers"])
	sample := Sample{}
	section := resolverSection(&sample, resolvers, ok)
	if len(section.Rows) != 1 || section.Rows[0].Label != "Default configuration" ||
		slices.ContainsFunc(section.Rows, func(row Row) bool { return strings.Contains(row.Value, "%en0") }) {
		t.Fatalf("unrelated scopes leaked into the dashboard: %v", section)
	}
}

func TestReportedOutageRequiresReportedRecovery(t *testing.T) {
	start := time.Date(2026, 11, 1, 14, 0, 0, 0, time.UTC)
	capture := &Capture{}
	capture.Advance(goodSample(start), false)
	capture.Advance(goodSample(start.Add(15*time.Second)), true)
	capture.Advance(goodSample(start.Add(30*time.Second)), false)
	if capture.Active == nil || capture.Active.Kind != "reported" || len(capture.Recent) != 0 {
		t.Fatalf("unchanged probes incorrectly resolved a reported outage: %+v", capture)
	}
	if _, ok := capture.MarkRecovered(start.Add(45 * time.Second)); !ok || capture.Active != nil {
		t.Fatalf("explicit recovery did not complete the reported outage: %+v", capture)
	}
}

func TestRouteRecoveryBeforeTCPOutageAndDNSFailure(t *testing.T) {
	start := time.Date(2026, 11, 1, 14, 0, 0, 0, time.UTC)
	capture := &Capture{}
	failedTCP := func(at time.Time) Sample {
		s := goodSample(at)
		for i := range s.Probes {
			s.Probes[i].Result = "failed"
		}
		return s
	}
	capture.Advance(goodSample(start), false)
	noRoute := failedTCP(start.Add(15 * time.Second))
	for i := range noRoute.Paths {
		noRoute.Paths[i].Status = "no route"
	}
	capture.Advance(noRoute, false)
	if capture.Active == nil || capture.Active.Kind != "route" {
		t.Fatal("route outage not observed")
	}
	capture.Advance(failedTCP(start.Add(30*time.Second)), false)
	if capture.Active != nil || len(capture.Recent) != 1 || capture.Recent[0].Kind != "route" {
		t.Fatalf("route failure counted as a confirmed TCP outage with a route: %+v", capture)
	}
	capture.Advance(failedTCP(start.Add(45*time.Second)), false)
	if capture.Active == nil || capture.Active.Kind != "upstream" || !capture.Active.At.Equal(start.Add(30*time.Second)) {
		t.Fatalf("two consecutive failures with routes did not open a TCP incident: %+v", capture)
	}
	dns := goodSample(start.Add(time.Minute))
	dns.DNSResult = "failed"
	capture.Advance(dns, false)
	if len(capture.Recent) != 2 || capture.Recent[1].Kind != "upstream" ||
		capture.Active == nil || capture.Active.Kind != "dns" {
		t.Fatalf("the independent DNS failure hid TCP recovery: %+v", capture)
	}
}

func TestOfflineStartRecoversWithOnlyOneAddressFamily(t *testing.T) {
	start := time.Now()
	capture := &Capture{}
	offline := goodSample(start)
	offline.Paths = append(offline.Paths, Path{Family: "IPv6", Target: "2606:4700:4700::1111"})
	for i := range offline.Paths {
		offline.Paths[i].Status = "no route"
	}
	offline.DNSResult, offline.Probes = "off", nil
	capture.Advance(offline, false)
	if capture.Active == nil || capture.Active.Kind != "route" {
		t.Fatalf("missing initial route issue: %+v", capture)
	}
	online := goodSample(start.Add(15 * time.Second))
	online.Paths = append(online.Paths, offline.Paths[2])
	online.DNSResult, online.Probes = "off", nil
	capture.Advance(online, false)
	if capture.Active != nil || capture.Working == nil {
		t.Fatalf("unprovisioned IPv6 prevented detecting IPv4 recovery: %+v", capture)
	}
}

func TestVPNStatusIgnoresNonVPNDisplayNamesAndModems(t *testing.T) {
	const header = "Available network connection services in the current set (*=enabled):\n"
	const modem = "* (Connected) SERVICE PPP --> Example Modem \"VPN for Modems\" [PPP:Modem]\n"
	const vpn = "* (Disconnected) SERVICE VPN (com.example.provider) \"Example\" [VPN:com.example.provider]\n"
	if got := parseVPNServices(header + modem + vpn); got != "disconnected" {
		t.Fatalf("a connected modem presented as connected VPN: %s", got)
	}
	if got := parseVPNServices(header + modem); got != "none" {
		t.Fatalf("a modem presented as a VPN service: %s", got)
	}
	if got := parseVPNServices(header + strings.Replace(vpn, "(Disconnected)", "(Invalid)", 1)); got != "unknown" {
		t.Fatalf("unrecognized VPN state was reported as no service: %s", got)
	}
	if got := parseVPNServices(header + strings.Replace(vpn, "(Disconnected)", "(Disconnecting)", 1)); got != "disconnecting" {
		t.Fatalf("disconnecting VPN presented as a different state: %s", got)
	}
	if got := parseVPNServices(header + "* (Connected) SERVICE PPP --> Example \"Legacy\" [PPP:L2TP]"); got != "connected" {
		t.Fatalf("legacy VPN ignored: %s", got)
	}
}

func TestNetTopSingleHeaderStillRequiresTwoIntervals(t *testing.T) {
	raw, err := os.ReadFile("testdata/nettop.csv")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	const header = "time,,state,bytes_in,bytes_out,re-tx,\n"
	first, second, ok := strings.Cut(strings.TrimPrefix(s, header), header)
	if !ok {
		t.Fatal("invalid fixture")
	}
	sample, available := parseNetTop(header + first + second)
	if !available || sample.processes["Example Browser"].received != 4096 {
		t.Fatalf("single-header output did not use the second interval: %+v", sample)
	}
	if _, available := parseNetTop(header + first); available {
		t.Fatal("the initial cumulative sample escaped as detached activity")
	}
	loopback := "time,,interface,state,bytes_in,bytes_out,re-tx,\n" +
		"08:14:00.000,Example.101,,,6400,400,0,\n" +
		"08:14:00.000,tcp4 192.0.2.1:5000<->8.8.8.8:443,lo0,Established,6400,400,2,\n" +
		"08:14:01.000,Example.101,,,32,12,1,\n" +
		"08:14:01.000,tcp4 192.0.2.1:5000<->8.8.8.8:443,lo0,Established,32,12,1,\n"
	if got, _ := parseNetTop(loopback); len(got.processes) != 0 {
		t.Fatalf("a loopback flow to a public address appeared as network activity: %+v", got)
	}
}

func TestLANFollowsSelectedPhysicalInterface(t *testing.T) {
	s := goodSample(time.Now())
	s.Links = append(s.Links, Link{"en1", "active"})
	table := [2][]route{{{"IPv4", "default", "10.0.0.1", "en1", "UGScg"}}}
	routes := []routeLookup{{"IPv4", "1.1.1.1", "192.0.2.1", "en0", "selected"}}
	paths := activeLAN(table, routes, s, nil, nil)
	if len(paths) != 1 || paths[0].iface != "en0" || paths[0].router.IsValid() {
		t.Fatalf("an unrelated interface supplied the selected LAN gateway: %+v", paths)
	}
	routes = append(routes, routeLookup{"IPv4", "8.8.8.8", "10.0.0.1", "en1", "selected"})
	if paths = activeLAN(table, routes, s, nil, nil); len(paths) > 0 {
		t.Fatalf("ambiguous sampled interfaces yielded one LAN context: %+v", paths)
	}
	scoped := [2][]route{{{"IPv4", "default", "10.0.0.1", "en1", "UGScIg"}}}
	report := routesSection(&s, scoped, [2]bool{true}, routes[:1])
	if slices.ContainsFunc(report.Rows, func(row Row) bool { return row.Label == "IPv4 default" }) {
		t.Fatalf("an existing scoped route was called absent: %+v", report.Rows)
	}
}

func TestLANRemainsVisibleOnAUniqueLinkWithoutInternetRoute(t *testing.T) {
	sample := goodSample(time.Now())
	addresses := interfaceAddresses("en0: flags=0<UP>\n\tinet 192.0.2.14 netmask 0xffffff00\n")
	paths := activeLAN([2][]route{}, nil, sample, addresses, nil)
	if len(paths) != 1 || paths[0].iface != "en0" || paths[0].router.IsValid() {
		t.Fatalf("local LAN cache was lost or assigned a gateway during an outage: %+v", paths)
	}
}

func TestDNSResultKeepsCollectorErrorsSeparate(t *testing.T) {
	for _, tc := range []struct {
		command commandResult
		want    string
	}{
		{commandResult{ok: true, output: "name: one.one.one.one\nip_address: 2606:4700:4700::1111\n"}, "success"},
		{commandResult{ok: true}, "failed"},
		{commandResult{timedOut: true}, "timed out"},
		{commandResult{ok: true, stderr: "collector unavailable"}, "unavailable"},
		{commandResult{ok: true, output: "name: test\nip_address: not-an-address\n"}, "unavailable"},
		{commandResult{}, "unavailable"},
	} {
		if got := resolveResult(tc.command); got != tc.want {
			t.Fatalf("%+v = %q, want %q", tc.command, got, tc.want)
		}
	}
}

func TestPersistentIPv6RouteDoesNotMaskLaterConnectivity(t *testing.T) {
	start := time.Date(2026, 11, 1, 14, 0, 0, 0, time.UTC)
	for _, kind := range []string{"dns", "upstream"} {
		t.Run(kind, func(t *testing.T) {
			healthy := func(offset time.Duration) Sample {
				s := goodSample(start.Add(offset))
				s.Paths = append(s.Paths, Path{"IPv6", "2606:4700:4700::1111", "en0", "ipv6", "selected"})
				return s
			}
			sample := func(offset time.Duration, reachabilityDown bool) Sample {
				s := healthy(offset)
				s.Paths[2].Status = "no route"
				if reachabilityDown && kind == "dns" {
					s.DNSResult = "failed"
				}
				if reachabilityDown && kind == "upstream" {
					for i := range s.Probes {
						s.Probes[i].Result = "failed"
					}
				}
				return s
			}
			capture := &Capture{}
			capture.Advance(healthy(0), false)
			capture.Advance(sample(15*time.Second, false), false)
			if capture.Active == nil || capture.Active.Kind != "route" || len(capture.OtherOpen) != 0 {
				t.Fatalf("first route loss was not recorded: %+v", capture)
			}
			firstRoute := *capture.Active
			for step := 2; step < 8; step++ {
				capture.Advance(sample(time.Duration(step)*15*time.Second, true), false)
			}
			if capture.Active == nil || capture.Active.Kind != kind || len(capture.OtherOpen) != 1 ||
				!capture.OtherOpen[0].At.Equal(firstRoute.At) || capture.OtherOpen[0].Recovered != nil ||
				!slices.Equal(capture.OtherOpen[0].First, firstRoute.First) ||
				len(capture.Recent) != 0 || len(capture.Timeline) != 3 {
				t.Fatalf("later %s failure was masked, duplicated, or caused a false route recovery: %+v", kind, capture)
			}
			raw, err := json.Marshal(capture)
			if err != nil {
				t.Fatal(err)
			}
			var replayed Capture
			if err := json.Unmarshal(raw, &replayed); err != nil {
				t.Fatal(err)
			}
			replayed.Advance(sample(120*time.Second, false), false)
			if replayed.Active == nil || replayed.Active.Kind != "route" ||
				len(replayed.OtherOpen) != 0 || len(replayed.Recent) != 1 ||
				replayed.Recent[0].Kind != kind || replayed.Recent[0].Recovered == nil {
				t.Fatalf("recovering %s changed the unresolved route or lost historical evidence: %+v", kind, replayed)
			}
		})
	}
}

func TestSameKindRouteSwitchRecoversOnlyTheRestoredTarget(t *testing.T) {
	start := time.Date(2026, 11, 1, 14, 0, 0, 0, time.UTC)
	capture := &Capture{}
	capture.Advance(goodSample(start), false)

	first := goodSample(start.Add(15 * time.Second))
	first.Paths[0].Status = "no route"
	capture.Advance(first, false)
	second := goodSample(start.Add(30 * time.Second))
	second.Paths[1].Status = "no route"
	capture.Advance(second, false)
	if len(capture.Recent) != 1 || capture.Recent[0].Recovered == nil ||
		!capture.Recent[0].Recovered.Equal(second.At) ||
		!slices.Equal(capture.Recent[0].RequiredTargets, []string{"1.1.1.1"}) ||
		capture.Active == nil || capture.Active.Kind != "route" ||
		!slices.Equal(capture.Active.RequiredTargets, []string{"8.8.8.8"}) ||
		!capture.Active.At.Equal(second.At) {
		t.Fatalf("same-kind route switch did not settle the restored target and open the new one: %+v", capture)
	}
	second.At = second.At.Add(15 * time.Second)
	capture.Advance(second, false)
	if len(capture.Recent) != 1 || len(capture.OtherOpen) != 0 {
		t.Fatalf("persistent second target duplicated a route incident: %+v", capture)
	}
}

func TestConfirmedIncidentKeepsFirstMeasuredRowsAndManualMarker(t *testing.T) {
	start := time.Date(2026, 11, 1, 14, 0, 0, 0, time.UTC)
	capture := &Capture{}
	capture.Advance(goodSample(start), false)
	reported := goodSample(start.Add(15 * time.Second))
	capture.Advance(reported, true)
	failed := goodSample(start.Add(30 * time.Second))
	failed.DNSResult = "timed out"
	capture.Advance(failed, false)
	incident := capture.Active
	if incident == nil || incident.Kind != "dns" || !incident.At.Equal(failed.At) ||
		incident.ReportedAt == nil || !incident.ReportedAt.Equal(reported.At) ||
		!slices.Equal(incident.First, sampleEvidence(failed)) ||
		!slices.Equal(incident.ReportedSample, sampleEvidence(reported)) ||
		len(capture.Recent) != 0 || len(capture.OtherOpen) != 0 {
		t.Fatalf("manual and measured evidence were conflated: %+v", capture)
	}
}

func TestAdditionalRouteTargetRetainsAnOlderUnresolvedTarget(t *testing.T) {
	start := time.Date(2026, 11, 1, 14, 0, 0, 0, time.UTC)
	capture := &Capture{}
	capture.Advance(goodSample(start), false)
	first := goodSample(start.Add(15 * time.Second))
	first.Paths[0].Status = "no route"
	capture.Advance(first, false)
	second := goodSample(start.Add(30 * time.Second))
	second.Paths[0].Status = "no route"
	second.Paths[1].Status = "blocked by route"
	capture.Advance(second, false)
	if len(capture.Recent) != 0 || len(capture.OtherOpen) != 1 ||
		!slices.Equal(capture.OtherOpen[0].RequiredTargets, []string{"1.1.1.1"}) ||
		capture.OtherOpen[0].Recovered != nil || capture.Active == nil ||
		!slices.Equal(capture.Active.RequiredTargets, []string{"8.8.8.8"}) {
		t.Fatalf("overlapping route failure hid a new target or inferred recovery: %+v", capture)
	}
}
