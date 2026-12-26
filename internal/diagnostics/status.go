package diagnostics

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type Card struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

func dashboard(sample Sample, vpn string) []Card {
	vpnCard := Card{"vpn", "neutral", "Unknown", "macOS did not report a VPN service state."}
	tunnel := slices.ContainsFunc(sample.Paths, func(p Path) bool {
		return p.Status == "selected" && tunnelInterface(p.Interface)
	})
	switch {
	case vpn == "connected":
		vpnCard = Card{"vpn", "good", "Service connected", "macOS reports a connected service. Tunnel health is untested."}
	case vpn == "connecting":
		vpnCard = Card{"vpn", "neutral", "Connecting", "macOS reports a VPN service connecting."}
	case vpn == "disconnecting":
		vpnCard = Card{"vpn", "neutral", "Disconnecting", "macOS reports a VPN service disconnecting."}
	case tunnel:
		vpnCard = Card{"vpn", "neutral", "Tunnel route seen", "A sampled route uses a tunnel. VPN service health is unknown."}
	case vpn == "disconnected":
		vpnCard = Card{"vpn", "neutral", "Disconnected", "macOS reports configured VPN services as disconnected."}
	case vpn == "none":
		vpnCard = Card{"vpn", "neutral", "No service seen", "macOS listed no VPN service in the active configuration."}
	}

	dnsCard := Card{"dns", "neutral", "Unavailable", "The macOS name lookup could not be measured."}
	switch sample.DNSResult {
	case "off":
		dnsCard = Card{"dns", "neutral", "Unchecked", "External checks are off."}
	case "success":
		dnsCard = Card{"dns", "good", "Resolving", "System lookup returned an address; cache possible."}
	case "failed":
		dnsCard = Card{"dns", "bad", "Lookup failed", "System lookup returned no address."}
	case "timed out":
		dnsCard = Card{"dns", "bad", "Lookup timed out", "The system lookup exceeded the sampling deadline."}
	}

	tcpCard := Card{"tcp", "neutral", "Unchecked", "External checks are off."}
	if len(sample.Probes) > 0 || sample.DNSResult != "off" {
		var passed, failed int
		for _, target := range ipv4Checks {
			switch probeResult(sample, target) {
			case "success":
				passed++
			case "failed":
				failed++
			}
		}
		detail := fmt.Sprintf("%d/%d checks passed", passed, len(ipv4Checks))
		if failed > 0 {
			detail += fmt.Sprintf(" · %d failed", failed)
		}
		if missing := len(ipv4Checks) - passed - failed; missing > 0 {
			detail += fmt.Sprintf(" · %d unavailable", missing)
		}
		tcpCard = Card{"tcp", "neutral", "IPv4 unavailable", detail}
		switch {
		case passed == len(ipv4Checks):
			tcpCard.State, tcpCard.Title = "good", "IPv4 reachable"
		case failed == len(ipv4Checks):
			tcpCard.State, tcpCard.Title = "bad", "Both IPv4 checks failed"
		case passed > 0 && failed > 0:
			tcpCard.Title = "IPv4 partly reachable"
		case passed > 0:
			tcpCard.Title = "IPv4 partly checked"
		case failed > 0:
			tcpCard.State, tcpCard.Title = "bad", "IPv4 check failed"
		}
		const ipv6Host = "2606:4700:4700::1111"
		ipv6 := probeResult(sample, "["+ipv6Host+"]:443")
		switch {
		case ipv6 == "success":
			tcpCard.Detail += " · IPv6 reached"
		case pathFor(sample, ipv6Host).Status == "no route":
			tcpCard.Detail += " · IPv6 no route (not counted)"
		case ipv6 == "failed":
			tcpCard.Detail += " · IPv6 TCP check failed"
		}
	}

	return []Card{vpnCard, dnsCard, tcpCard}
}

func hasMeasuredTCP(sample Sample) bool {
	for _, p := range sample.Probes {
		path := pathFor(sample, probeHost(p.Target))
		if path.Family == "IPv6" && path.Status == "no route" && p.Result != "success" {
			continue
		}
		if p.Result == "success" || measuredFailure(p.Result) {
			return true
		}
	}
	return false
}

func parseVPNServices(raw string) string {
	status := "unknown"
	for _, line := range lines(raw) {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
		if strings.HasPrefix(line, "Available network connection services") {
			status = "none"
			continue
		}
		// scutil lists other dial-up services as well. Determine the service
		// type from its structured tokens, never from its quoted display name.
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		kind := fields[2]
		last := fields[len(fields)-1]
		var tag []string
		if strings.HasPrefix(last, "[") && strings.HasSuffix(last, "]") {
			tag = strings.Split(strings.Trim(last, "[]"), ":")
			if len(tag) > 0 {
				kind = tag[0]
			}
		}
		isLegacyVPN := kind == "PPP" && len(tag) == 2 && tag[0] == "PPP" &&
			(tag[1] == "L2TP" || tag[1] == "PPTP")
		if kind != "VPN" && kind != "IPSec" && !isLegacyVPN {
			continue
		}
		switch fields[0] {
		case "(Connected)":
			return "connected"
		case "(Connecting)":
			status = "connecting"
		case "(Disconnecting)":
			if status != "connecting" {
				status = "disconnecting"
			}
		case "(Disconnected)":
			if status != "connecting" && status != "disconnecting" {
				status = "disconnected"
			}
		default:
			if status == "none" {
				status = "unknown"
			}
		}
	}
	return status
}

// Store subnet context only for the manual gateway observation. The watch only
// needs to know whether macOS assigned a link-local IPv4 address.
type interfaceAddress struct {
	ip     netip.Addr
	prefix netip.Prefix
}

func interfaceAddresses(raw string) map[string][]interfaceAddress {
	result := make(map[string][]interfaceAddress)
	var name string
	for _, line := range lines(raw) {
		if key, _, ok := strings.Cut(line, ":"); ok && interfacePattern.MatchString(key) {
			name = key
		}
		f := strings.Fields(line)
		if name == "" || len(f) < 4 || (f[0] != "inet" && f[0] != "inet6") {
			continue
		}
		ip, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		ip = ip.WithZone("")
		if index := slices.Index(f, "netmask"); f[0] == "inet" && index >= 2 && index+1 < len(f) {
			mask, err := parseIPv4Mask(f[index+1])
			if err == nil {
				result[name] = append(result[name], interfaceAddress{ip, netip.PrefixFrom(ip, mask)})
			}
		}
		if index := slices.Index(f, "prefixlen"); f[0] == "inet6" && index >= 2 && index+1 < len(f) {
			if p, err := netip.ParsePrefix(ip.String() + "/" + f[index+1]); err == nil {
				result[name] = append(result[name], interfaceAddress{ip, p})
			}
		}
	}
	return result
}

func interfaceMACs(raw string) map[string]string {
	result := make(map[string]string)
	var name string
	for _, line := range lines(raw) {
		if key, _, ok := strings.Cut(line, ":"); ok && interfacePattern.MatchString(key) {
			name = key
		}
		f := strings.Fields(line)
		if name != "" && len(f) == 2 && f[0] == "ether" {
			if mac, ok := normalizeMAC(f[1]); ok {
				result[name] = mac
			}
		}
	}
	return result
}

func parseIPv4Mask(hex string) (int, error) {
	value, err := strconv.ParseUint(strings.TrimPrefix(hex, "0x"), 16, 32)
	if err != nil {
		return 0, err
	}
	mask := uint32(value)
	bits := 0
	for mask&0x80000000 != 0 {
		bits++
		mask <<= 1
	}
	if mask != 0 {
		return 0, fmt.Errorf("non-contiguous netmask")
	}
	return bits, nil
}

func selfAssignedIPv4(sample Sample, addresses map[string][]interfaceAddress) bool {
	for _, p := range sample.Paths {
		if p.Family == "IPv4" && (p.Status == "selected" || p.Status == "unavailable") {
			return false
		}
	}
	var hasLinkLocal bool
	for _, link := range sample.Links {
		if link.State != "active" || !lanInterface(link.Name) {
			continue
		}
		for _, address := range addresses[link.Name] {
			if !address.ip.Is4() {
				continue
			}
			if !address.ip.IsLinkLocalUnicast() {
				return false
			}
			hasLinkLocal = true
		}
	}
	return hasLinkLocal
}

func tryNext(kind string, selfAssigned bool) string {
	if selfAssigned {
		return "Check the Wi-Fi or Ethernet connection and whether the router is assigning IPv4 addresses. The Mac has a link-local address and no usable sampled IPv4 route."
	}
	switch kind {
	case "link":
		return "Check whether Wi-Fi roamed or disconnected, or whether an Ethernet cable or adapter lost its link."
	case "route":
		return "Check the active gateway and whether the network or VPN changed at the same time."
	case "dns":
		return "Check the configured resolver and VPN DNS settings. Try the same name in an affected app to see whether the failure is app-specific."
	case "upstream":
		return "Compare the dated local gateway, tunnel route and TCP/DNS evidence. Keep watching for recovery. Check the outside-VPN TCP comparison if one was recorded."
	default:
		return "Leave the watch running and compare the next interruption with the captured local and TCP/DNS evidence."
	}
}
