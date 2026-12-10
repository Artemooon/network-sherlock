package diagnostics

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

type NeighborState struct {
	At       time.Time         `json:"at"`
	Gateways map[string]string `json:"gateways"`
}

type lanPath struct {
	family, iface string
	router        netip.Addr
	subnet        netip.Prefix
	localMAC      string
}

func lanInterface(name string) bool {
	return strings.HasPrefix(name, "en") && interfacePattern.MatchString(name)
}

func activeLAN(table [2][]route, lookups []routeLookup, sample Sample, addresses map[string][]interfaceAddress, localMACs map[string]string) []lanPath {
	var paths []lanPath
	ambiguous := false
	for i, family := range []string{"IPv4", "IPv6"} {
		var selected []string
		for _, lookup := range lookups {
			if lookup.Status == "selected" && lookup.Family == family &&
				lanInterface(lookup.Interface) && linkState(sample, lookup.Interface) == "active" &&
				!slices.Contains(selected, lookup.Interface) {
				selected = append(selected, lookup.Interface)
			}
		}
		if len(selected) > 1 {
			ambiguous = true
			continue
		}

		var defaults []lanPath
		for _, route := range table[i] {
			// A scoped default can be the physical underlay of a tunnel.
			if !isDefault(route.Destination) || !lanInterface(route.Interface) ||
				!strings.Contains(route.Flags, "U") || !strings.Contains(route.Flags, "G") ||
				strings.ContainsAny(route.Flags, "BR") || linkState(sample, route.Interface) != "active" ||
				(len(selected) == 1 && route.Interface != selected[0]) {
				continue
			}
			router, err := netip.ParseAddr(route.Gateway)
			if err != nil || router.IsMulticast() || router.IsUnspecified() || router.IsLoopback() {
				continue
			}
			router = router.WithZone("")
			path := lanPath{family: family, iface: route.Interface, router: router, localMAC: localMACs[route.Interface]}
			for _, addr := range addresses[route.Interface] {
				if addr.prefix.Contains(router) {
					path.subnet = addr.prefix.Masked()
					break
				}
			}
			if !slices.Contains(defaults, path) {
				defaults = append(defaults, path)
			}
		}
		switch {
		case len(defaults) == 1:
			paths = append(paths, defaults[0])
		case len(selected) == 1:
			// We can show the interface's passive neighbors even when the
			// default gateway is missing or ambiguous.
			paths = append(paths, lanPath{family: family, iface: selected[0]})
		case len(defaults) > 1:
			ambiguous = true
		}
	}
	if len(paths) == 0 && !ambiguous {
		var local []lanPath
		for _, link := range sample.Links {
			if link.State == "active" && lanInterface(link.Name) &&
				slices.ContainsFunc(addresses[link.Name], func(addr interfaceAddress) bool {
					return addr.ip.IsGlobalUnicast() || addr.ip.IsLinkLocalUnicast()
				}) {
				local = append(local, lanPath{family: "IPv4", iface: link.Name})
			}
		}
		if len(local) == 1 {
			// An Internet route can disappear while the local link still
			// has addresses. Show that LAN's caches without a router claim.
			paths = local
		}
	}
	return paths
}

func readNeighbors(ctx context.Context, run runner) ([2][]neighbor, [2]bool) {
	var out [2]commandResult
	var wg sync.WaitGroup
	for i, command := range []string{"/usr/sbin/arp", "/usr/sbin/ndp"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = run(ctx, command, "-an")
		}()
	}
	wg.Wait()
	arp, arpOK := parseARP(out[0].output)
	ndp, ndpOK := parseNDP(out[1].output)
	return [2][]neighbor{arp, ndp}, [2]bool{out[0].ok && arpOK, out[1].ok && ndpOK}
}

func nearbyDevices(paths []lanPath, cache [2][]neighbor, cacheOK [2]bool, at time.Time) (Section, NeighborState) {
	state := NeighborState{At: at, Gateways: make(map[string]string)}
	if len(paths) == 0 {
		return section("lan", "Recently observed on LAN", "unavailable", "No unambiguous active LAN interface was identified.", nil), state
	}
	if len(paths) == 1 {
		// A selected physical interface can have local neighbors in both
		// address families even when only one family has a default route.
		other := "IPv6"
		if paths[0].family == "IPv6" {
			other = "IPv4"
		}
		paths = []lanPath{paths[0], {family: other, iface: paths[0].iface}}
	}
	var rows []Row
	var available, unavailable int
	for _, path := range paths {
		i := 0
		if path.family == "IPv6" {
			i = 1
		}
		if !cacheOK[i] {
			unavailable++
			continue
		}
		available++
		var bindings []string
		for _, item := range cache[i] {
			if item.Interface != path.iface {
				continue
			}
			value := path.family + " · " + path.iface
			if item.Address == path.router.String() {
				value += " · Gateway neighbor"
				if !slices.Contains(bindings, item.Link) {
					bindings = append(bindings, item.Link)
				}
			}
			entry := Row{item.Address, value}
			if len(rows) < 100 && !slices.Contains(rows, entry) {
				rows = append(rows, entry)
			}
		}
		// A link-local IPv6 router address and prefix often repeat across LANs.
		// Restrict change comparisons to an IPv4 gateway with a matching on-link
		// subnet and an unambiguous cached address.
		if path.router.Is4() && path.subnet.IsValid() && path.localMAC != "" && len(bindings) == 1 {
			key := fingerprint(path.iface + " " + path.localMAC + " " + path.subnet.String() + " " + path.router.String())
			state.Gateways[key] = fingerprint(bindings[0])
		}
	}
	status := "available"
	if unavailable > 0 {
		status = "partial"
		if available == 0 {
			status = "unavailable"
		}
	}
	note := "IP addresses in macOS ARP and IPv6 neighbor caches on the identified LAN interfaces. An entry can be stale or missing."
	if unavailable > 0 {
		note += " Some neighbor cache data was unavailable."
	}
	if len(rows) == 100 {
		note += " Showing up to 100 entries."
	}
	return section("lan", "Recently observed on LAN", status, note, rows), state
}

func NoteGatewayChange(report *Report, previous NeighborState) {
	current := report.NeighborState
	if current == nil || current.At.Sub(previous.At) <= 0 || current.At.Sub(previous.At) > 20*time.Minute {
		return
	}
	var changed int
	for anchor, binding := range current.Gateways {
		if old, ok := previous.Gateways[anchor]; ok && old != binding {
			changed++
		}
	}
	if changed > 0 {
		report.Sections = append(report.Sections, section("gateway-note", "Gateway neighbor change", "observed",
			"The same apparent IPv4 gateway and local link context had a different cached link-layer address. Roaming, router failover or a different network can explain this. The cache cannot verify an attack.",
			[]Row{{"Changed mappings", fmt.Sprint(changed)}}))
	}
}
