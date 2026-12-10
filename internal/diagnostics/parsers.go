package diagnostics

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var interfacePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,31}[0-9]$`)

type route struct {
	Family      string
	Destination string
	Gateway     string
	Interface   string
	Flags       string
}

func parseRoutes(raw, family string) ([]route, bool) {
	var result []route
	headerSeen := false
	interfaceColumn := -1
	for _, line := range lines(raw) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "Destination" {
			for i, field := range fields {
				if field == "Netif" {
					interfaceColumn = i
				}
			}
			headerSeen = interfaceColumn >= 3 && len(fields) >= 4 &&
				fields[1] == "Gateway" && fields[2] == "Flags"
			continue
		}
		if !headerSeen {
			continue
		}
		if len(fields) <= interfaceColumn || !interfacePattern.MatchString(fields[interfaceColumn]) {
			return nil, false
		}
		result = append(result, route{family, fields[0], fields[1], fields[interfaceColumn], fields[2]})
	}
	return result, headerSeen
}

type routeLookup struct {
	Family    string
	Target    string
	Gateway   string
	Interface string
	Status    string
}

func parseLookup(raw, family, target string) routeLookup {
	result := routeLookup{Family: family, Target: target, Status: "unavailable"}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "not in table") || strings.Contains(lower, "route has not been found") ||
		strings.Contains(lower, "network is unreachable") {
		result.Status = "no route"
		return result
	}
	fields := make(map[string]string)
	for _, line := range lines(raw) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok {
			fields[key] = strings.TrimSpace(value)
		}
	}
	if !interfacePattern.MatchString(fields["interface"]) || fields["flags"] == "" {
		return result
	}
	result.Gateway = fields["gateway"]
	result.Interface = fields["interface"]
	flags := strings.Split(strings.Trim(fields["flags"], "<>"), ",")
	result.Status = "selected"
	if !strings.Contains(","+strings.Join(flags, ",")+",", ",UP,") {
		result.Status = "no route"
	}
	for _, flag := range flags {
		if flag == "REJECT" || flag == "BLACKHOLE" {
			result.Status = "blocked by route"
		}
	}
	return result
}

type resolver struct {
	Group   string
	Number  string
	Details []string
}

func parseResolvers(raw string) ([]resolver, bool) {
	if strings.TrimSpace(raw) == "No DNS configuration available" {
		return nil, true
	}
	group := ""
	var result []resolver
	for _, line := range lines(raw) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "DNS configuration"):
			switch line {
			case "DNS configuration":
				group = "Standard"
			case "DNS configuration (for scoped queries)":
				group = "Interface-scoped"
			case "DNS configuration (for service-specific queries)":
				group = "Service-specific"
			default:
				group = line
			}
		case strings.HasPrefix(line, "resolver #") && group != "":
			result = append(result, resolver{Group: group, Number: strings.TrimPrefix(line, "resolver #")})
		case len(result) != 0 && result[len(result)-1].Group == group:
			key, value, ok := strings.Cut(line, ":")
			key = strings.TrimSpace(key)
			if ok && (strings.HasPrefix(key, "nameserver[") || strings.HasPrefix(key, "search domain[") ||
				key == "domain" || key == "if_index" || key == "flags" || key == "order" ||
				key == "reach" || key == "options") {
				last := &result[len(result)-1]
				last.Details = append(last.Details, key+" "+strings.TrimSpace(value))
			}
		}
	}
	return result, group != ""
}

type socket struct {
	Process  string
	PID      string
	Protocol string
	Family   string
	Endpoint string
	State    string
	Bind     string
}

func parseSockets(raw string) ([]socket, bool) {
	var result []socket
	var current socket
	var process, pid string
	var fileOpen bool
	flush := func() {
		if current.Endpoint == "" || (current.Protocol != "TCP" && current.Protocol != "UDP") {
			return
		}
		local, _, connected := strings.Cut(current.Endpoint, "->")
		if current.State == "LISTEN" || (current.Protocol == "UDP" && !connected) {
			current.Bind = classifyBind(local)
		}
		result = append(result, current)
	}
	for _, line := range lines(raw) {
		if line == "" {
			continue
		}
		value := line[1:]
		switch line[0] {
		case 'p':
			flush()
			current = socket{}
			if _, err := strconv.Atoi(value); err != nil {
				return nil, false
			}
			pid, process, fileOpen = value, "", false
		case 'c':
			process = value
		case 'f':
			flush()
			current = socket{Process: process, PID: pid}
			fileOpen = pid != ""
		case 't', 'P', 'n', 'T':
			if !fileOpen {
				continue
			}
			switch line[0] {
			case 't':
				current.Family = value
			case 'P':
				current.Protocol = value
			case 'n':
				current.Endpoint = value
			case 'T':
				if state, ok := strings.CutPrefix(value, "ST="); ok {
					current.State = state
				}
			}
		}
	}
	flush()
	return result, strings.TrimSpace(raw) == "" || len(result) != 0
}

func classifyBind(local string) string {
	host, _, err := net.SplitHostPort(local)
	if err != nil {
		return "unknown address"
	}
	if host == "*" {
		return "wildcard"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown address"
	}
	switch {
	case ip.IsUnspecified():
		return "wildcard"
	case ip.Unmap().IsLoopback():
		return "loopback"
	default:
		return "specific address"
	}
}

type neighbor struct {
	Family    string
	Address   string
	Link      string
	Interface string
}

func parseARP(raw string) ([]neighbor, bool) {
	var result []neighbor
	for _, line := range lines(raw) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 6 || f[2] != "at" || f[4] != "on" || !interfacePattern.MatchString(f[5]) {
			return nil, false
		}
		ip, err := netip.ParseAddr(strings.Trim(f[1], "()"))
		if err != nil || !ip.Is4() {
			return nil, false
		}
		if mac, ok := normalizeMAC(f[3]); ok && !ip.IsMulticast() && ip.String() != "255.255.255.255" {
			result = append(result, neighbor{"IPv4", ip.String(), mac, f[5]})
		}
	}
	return result, true
}

func parseNDP(raw string) ([]neighbor, bool) {
	var result []neighbor
	headerSeen := false
	for _, line := range lines(raw) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if !headerSeen && f[0] == "Neighbor" && len(f) > 2 && f[1] == "Linklayer" && f[2] == "Address" {
			headerSeen = true
			continue
		}
		if !headerSeen || len(f) < 3 || !interfacePattern.MatchString(f[2]) {
			return nil, false
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || !ip.Is6() {
			return nil, false
		}
		if mac, ok := normalizeMAC(f[1]); ok && !ip.IsMulticast() {
			result = append(result, neighbor{"IPv6", ip.WithZone("").String(), mac, f[2]})
		}
	}
	return result, headerSeen
}

// Some macOS tools print MAC octets without leading zeros.
func normalizeMAC(raw string) (string, bool) {
	pieces := strings.Split(raw, ":")
	if len(pieces) != 6 {
		return "", false
	}
	for i, piece := range pieces {
		if len(piece) == 1 {
			pieces[i] = "0" + piece
		}
	}
	mac, err := net.ParseMAC(strings.Join(pieces, ":"))
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return "", false
	}
	return mac.String(), true
}

func lines(raw string) []string {
	var result []string
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 1024), len(raw)+1024)
	for scanner.Scan() {
		result = append(result, scanner.Text())
	}
	return result
}

func tunnelInterface(name string) bool {
	for _, prefix := range []string{"utun", "tun", "tap", "ppp", "ipsec", "gif", "stf", "wg", "tailscale"} {
		if suffix, ok := strings.CutPrefix(name, prefix); ok && len(suffix) > 0 {
			if _, err := strconv.ParseUint(suffix, 10, 32); err == nil {
				return true
			}
		}
	}
	return false
}

func socketRow(item socket) Row {
	details := []string{item.Protocol, item.Family, item.Endpoint, item.State}
	if item.Bind != "" {
		details = append(details, item.Bind)
	}
	return Row{fmt.Sprintf("%s · PID %s", item.Process, item.PID), strings.TrimSpace(strings.Join(details, " "))}
}
