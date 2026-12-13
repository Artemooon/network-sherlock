package diagnostics

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("testdata/darwin.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]string
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func TestDarwinFixture(t *testing.T) {
	f := fixture(t)
	st, ok := parseRoutes(f["routes6"], "IPv6")
	if !ok || len(st) != 2 || st[0].Gateway != "fe80::1%en0" {
		t.Fatalf("IPv6 routes: %#v, %v", st, ok)
	}
	if got := parseLookup("route: writing to routing socket: not in table", "IPv6", "::1"); got.Status != "no route" {
		t.Fatalf("route miss: %#v", got)
	}
	if got := parseLookup(strings.Replace(f["lookup4"], "GATEWAY", "BLACKHOLE", 1), "IPv4", "1.1.1.1"); got.Status != "blocked by route" {
		t.Fatalf("blackhole route: %#v", got)
	}
	dns, ok := parseResolvers(f["resolvers"])
	if !ok || len(dns) != 2 || dns[1].Group != "Interface-scoped" {
		t.Fatalf("resolvers: %#v, %v", dns, ok)
	}
	items, ok := parseSockets(f["lsof"])
	if !ok || len(items) != 4 || items[0].Bind != "loopback" || items[1].Bind != "wildcard" ||
		items[2].State != "ESTABLISHED" || items[2].Bind != "" || items[3].Protocol != "UDP" || items[3].Bind != "wildcard" {
		t.Fatalf("sockets: %#v, %v", items, ok)
	}
	arp, ok := parseARP(f["arp"])
	if !ok || len(arp) != 1 || arp[0].Link != "02:00:5e:00:53:01" {
		t.Fatalf("ARP: %#v, %v", arp, ok)
	}
	ndp, ok := parseNDP(f["ndp"])
	if !ok || len(ndp) != 1 || ndp[0].Address != "fe80::1" {
		t.Fatalf("NDP: %#v, %v", ndp, ok)
	}
	if links, ok := parseLinks(f["ifconfig"]); !ok || len(links) != 4 || links[1].State != "active" || links[2].State != "inactive" {
		t.Fatalf("links: %#v, %v", links, ok)
	}
}

func TestWatchCollectionIsLocalAndLightweight(t *testing.T) {
	f := fixture(t)
	replies := map[string]string{
		"/sbin/ifconfig -a":                              f["ifconfig"],
		"/usr/sbin/netstat -rnW -f inet":                 f["routes4"],
		"/usr/sbin/netstat -rnW -f inet6":                f["routes6"],
		"/sbin/route -n get -inet 1.1.1.1":               f["lookup4"],
		"/sbin/route -n get -inet 8.8.8.8":               f["lookup4"],
		"/sbin/route -n get -inet6 2606:4700:4700::1111": f["lookup6"],
		"/usr/sbin/scutil --nc list":                     "Available network connection services in the current set (*=enabled):\n",
		"/usr/sbin/scutil --dns":                         f["resolvers"],
	}
	run := func(_ context.Context, path string, args ...string) commandResult {
		key := path + " " + strings.Join(args, " ")
		result, ok := replies[key]
		if !ok {
			t.Errorf("watch invoked unexpected command %q", key)
		}
		return commandResult{output: result, ok: ok}
	}
	capture := &Capture{}
	report := collect(context.Background(), run, false, false, capture, false)
	if capture.Working == nil || capture.Active != nil || len(report.Sections) != 3 {
		t.Fatalf("unexpected report: %#v", report)
	}
	if report.Sections[2].Status != "off" {
		t.Fatal("external checks should be off")
	}
	delete(replies, "/usr/sbin/scutil --dns")
	delete(replies, "/sbin/route -n get -inet 1.1.1.1")
	silentRun := func(_ context.Context, path string, args ...string) commandResult {
		output, ok := replies[path+" "+strings.Join(args, " ")]
		return commandResult{output: output, ok: ok}
	}
	report = collect(context.Background(), silentRun, false, false, capture, false)
	if capture.Active != nil || report.Sections[0].Status != "partial" || report.Sections[1].Status != "unavailable" {
		t.Fatalf("collector failure caused an invalid observation: %#v", report)
	}
}

func goodSample(at time.Time) Sample {
	return Sample{
		At: at, LinksKnown: true, Links: []Link{{"en0", "active"}},
		Paths:    []Path{{"IPv4", "1.1.1.1", "en0", "g1", "selected"}, {"IPv4", "8.8.8.8", "en0", "g1", "selected"}},
		Defaults: [2]string{"defaultsA", ""}, DNSConfig: "dnsA", DNSResult: "success",
		Probes: []Probe{{"1.1.1.1:443", "success", 20}, {"8.8.8.8:443", "success", 30}},
	}
}

func TestOutageToRecovery(t *testing.T) {
	tests := []struct {
		name   string
		kind   string
		repeat bool
		change func(*Sample)
	}{
		{"link loss", "link", false, func(s *Sample) {
			s.Links[0].State = "inactive"
			s.Paths[0].Status = "no route"
			s.DNSResult, s.Probes = "off", nil
		}},
		{"route loss", "route", false, func(s *Sample) {
			s.Paths[0].Status = "blocked by route"
			s.Defaults[0] = "defaultsB"
		}},
		{"DNS outage", "dns", false, func(s *Sample) {
			s.DNSResult, s.DNSConfig = "timed out", "dnsB"
			s.Paths[0].Interface, s.Paths[0].Fingerprint = "utun7", "tunnel"
		}},
		{"direct reachability", "upstream", true, func(s *Sample) {
			s.Probes[0].Result, s.Probes[1].Result = "failed", "failed"
		}},
	}
	start := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			capture := &Capture{}
			capture.Advance(goodSample(start), false)
			if capture.Active != nil || capture.Working == nil {
				t.Fatal("baseline was not established")
			}
			failure := goodSample(start.Add(15 * time.Second))
			tc.change(&failure)
			capture.Advance(failure, false)
			if tc.repeat {
				if capture.Active != nil {
					t.Fatal("an isolated failed probe triggered an outage")
				}
				next := failure
				next.At = next.At.Add(15 * time.Second)
				capture.Advance(next, false)
			}
			if capture.Active == nil || capture.Active.Kind != tc.kind || !capture.Active.At.Equal(failure.At) {
				t.Fatalf("wrong first-failure evidence: %#v", capture.Active)
			}
			if tc.kind == "dns" && !slices.Contains(capture.Active.Evidence, "A sampled route changed and a tunnel-like interface was involved.") {
				t.Fatalf("missing tunnel correlation: %v", capture.Active.Evidence)
			}
			unavailable := Sample{At: start.Add(45 * time.Second), DNSResult: "unavailable"}
			capture.Advance(unavailable, false)
			if capture.Active == nil {
				t.Fatal("collector failure falsely signaled recovery")
			}
			capture.Advance(goodSample(start.Add(60*time.Second)), false)
			if capture.Active != nil || len(capture.Recent) != 1 || capture.Recent[0].Recovered == nil {
				t.Fatalf("recovery not recorded: %#v", capture)
			}
		})
	}
}

func TestNetworkSwitchIsCorrelation(t *testing.T) {
	capture := &Capture{}
	now := time.Now()
	capture.Advance(goodSample(now), false)
	changed := goodSample(now.Add(15 * time.Second))
	changed.Defaults[0] = "defaultsB"
	changed.Paths[0].Interface, changed.Paths[0].Fingerprint = "utun7", "tunnel"
	changed.DNSConfig = "dnsB"
	capture.Advance(changed, false)
	if capture.Active != nil || !strings.Contains(capture.Timeline[len(capture.Timeline)-1].Title, "gateway changed") {
		t.Fatalf("working network switch misclassified: %#v", capture)
	}
}
