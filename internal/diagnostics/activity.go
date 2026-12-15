package diagnostics

import (
	"context"
	"encoding/csv"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type processActivity struct {
	name                  string
	sent, received, retry uint64
	established, opening  int
}

type activitySample struct {
	processes map[string]processActivity
	bytes     bool
	retry     bool
}

func readActivity(ctx context.Context, run runner) []Section {
	result := run(ctx, "/usr/bin/nettop", "-n", "-x", "-m", "tcp", "-L", "2", "-s", "1", "-d",
		"-J", "time,interface,state,bytes_in,bytes_out,re-tx")
	sample, available := parseNetTop(result.output)
	if !result.ok || !available {
		list := run(ctx, "/usr/sbin/lsof", "-nP", "-iTCP", "-FpcftPnT", "-Ts")
		items, listOK := parseSockets(list.output)
		sample = socketActivity(items)
		available = (list.ok || list.noOutputExit) && listOK
	}
	return activitySections(sample, available)
}

func parseNetTop(raw string) (activitySample, bool) {
	reader := csv.NewReader(strings.NewReader(raw))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return activitySample{}, false
	}
	var headers []int
	for i, row := range records {
		for j := range row {
			row[j] = strings.TrimSpace(row[j])
		}
		if slices.Contains(row, "bytes_in") && slices.Contains(row, "bytes_out") {
			headers = append(headers, i)
		}
	}
	var header []string
	var sampleRows [][]string
	switch len(headers) {
	case 2:
		header, sampleRows = records[headers[1]], records[headers[1]+1:]
	case 1:
		header = records[headers[0]]
		sampleRows = secondNetTopInterval(records[headers[0]+1:], slices.Index(header, "time"))
	default:
		return activitySample{}, false
	}

	received, sent := slices.Index(header, "bytes_in"), slices.Index(header, "bytes_out")
	retransmit, state := slices.Index(header, "re-tx"), slices.Index(header, "state")
	iface, timeColumn := slices.Index(header, "interface"), slices.Index(header, "time")
	first := min(received, sent)
	for _, column := range []int{retransmit, state, iface} {
		if column >= 0 {
			first = min(first, column)
		}
	}
	sample := activitySample{processes: make(map[string]processActivity)}
	var name string
	var decodedPeers int
	for _, record := range sampleRows {
		// Only consume flow rows with a named owner in the same sample. A process
		// summary includes local traffic and cannot determine internet scope.
		parsedRow := false
		for i, field := range record[:min(first, len(record))] {
			if i == timeColumn {
				continue
			}
			if p := processName(field); p != "" {
				name = p
				parsedRow = true
				break
			}
			peer, flow := nettopPeer(field)
			if !flow {
				continue
			}
			parsedRow = true
			if peer.IsValid() {
				decodedPeers++
			}
			if name == "" || fieldAt(record, iface) == "lo0" || !internetAddress(peer) {
				break
			}
			p := sample.processes[name]
			p.name = name
			addSocketState(&p, fieldAt(record, state))
			input, inOK := counter(fieldAt(record, received))
			output, outOK := counter(fieldAt(record, sent))
			if inOK && outOK {
				p.received += input
				p.sent += output
				sample.bytes = true
			}
			if n, ok := counter(fieldAt(record, retransmit)); ok {
				p.retry += n
				sample.retry = true
			}
			sample.processes[name] = p
			break
		}
		if !parsedRow {
			name = ""
		}
	}
	// Some releases omit flow detail or format identifiers differently. Fall
	// back to socket state instead of treating such output as zero activity.
	available := decodedPeers > 0 && (sample.bytes || sample.retry || len(sample.processes) > 0)
	return sample, available
}

func secondNetTopInterval(rows [][]string, timeColumn int) [][]string {
	// Accept a single header only when timestamps clearly identify two
	// contiguous intervals of delta output. Never treat one sample as recent.
	var first, second time.Time
	var start int
	for i, row := range rows {
		timestamp, err := time.Parse("15:04:05.999999999", fieldAt(row, timeColumn))
		if err != nil {
			return nil
		}
		if first.IsZero() {
			first = timestamp
		} else if second.IsZero() && !timestamp.Equal(first) {
			// The command requested one-second sampling. Timestamps just
			// microseconds apart do not establish a new sample.
			delta := timestamp.Sub(first)
			if delta < 0 {
				delta += 24 * time.Hour
			}
			if delta < 500*time.Millisecond || delta > 3*time.Second {
				return nil
			}
			second, start = timestamp, i
		} else if !second.IsZero() && !timestamp.Equal(second) {
			return nil
		}
	}
	if second.IsZero() {
		return nil
	}
	return rows[start:]
}

func fieldAt(row []string, index int) string {
	if index < 0 || index >= len(row) {
		return ""
	}
	return row[index]
}

func counter(raw string) (uint64, bool) {
	n, err := strconv.ParseUint(raw, 10, 64)
	return n, err == nil
}

// nettop identifies process summaries by name.PID. PID zero is the
// kernel_task process, not a missing PID or a connection row.
func processIdentity(raw string) (string, int, bool) {
	i := strings.LastIndexByte(raw, '.')
	if i < 1 || len(raw) > 256 || strings.ContainsAny(raw, "<>:\r\n\t") {
		return "", 0, false
	}
	pid, err := strconv.ParseUint(raw[i+1:], 10, 31)
	if err != nil || (pid == 0 && raw[:i] != "kernel_task") {
		return "", 0, false
	}
	return raw[:i], int(pid), true
}

func processName(raw string) string {
	name, _, _ := processIdentity(raw)
	return name
}

func nettopPeer(field string) (netip.Addr, bool) {
	protocol, endpoints, ok := strings.Cut(field, " ")
	if !ok || (protocol != "tcp4" && protocol != "tcp6") {
		return netip.Addr{}, false
	}
	_, peer, ok := strings.Cut(endpoints, "<->")
	if !ok {
		return netip.Addr{}, false
	}
	if protocol == "tcp6" && !strings.HasPrefix(peer, "[") {
		// nettop uses Darwin's IPv6 address.port form.
		if index := strings.LastIndexByte(peer, '.'); index >= 0 {
			peer = "[" + peer[:index] + "]:" + peer[index+1:]
		}
	}
	return socketIP(peer), true
}

func socketIP(endpoint string) netip.Addr {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return netip.Addr{}
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(host)
	return ip.Unmap().WithZone("")
}

var nonPublicIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var publicIPv6 = netip.MustParsePrefix("2000::/3")
var documentationIPv6 = netip.MustParsePrefix("2001:db8::/32")

func internetAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is6() {
		return publicIPv6.Contains(ip) && !documentationIPv6.Contains(ip)
	}
	return !slices.ContainsFunc(nonPublicIPv4, func(prefix netip.Prefix) bool { return prefix.Contains(ip) })
}

func socketActivity(items []socket) activitySample {
	result := activitySample{processes: make(map[string]processActivity)}
	for _, socket := range items {
		_, remote, ok := strings.Cut(socket.Endpoint, "->")
		if socket.Protocol != "TCP" || socket.Process == "" || !ok || !internetAddress(socketIP(remote)) {
			continue
		}
		p := result.processes[socket.Process]
		p.name = socket.Process
		addSocketState(&p, socket.State)
		result.processes[socket.Process] = p
	}
	return result
}

func addSocketState(p *processActivity, state string) {
	switch strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(state, "_", ""), "-", "")) {
	case "ESTABLISHED":
		p.established++
	case "SYNSENT", "SYNRECEIVED", "SYNRCVD":
		p.opening++
	}
}

func activitySections(sample activitySample, available bool) []Section {
	var active, connecting, retry []processActivity
	for _, p := range sample.processes {
		if (sample.bytes && (p.sent > 0 || p.received > 0)) || p.established > 0 {
			active = append(active, p)
		}
		if p.opening > 0 {
			connecting = append(connecting, p)
		}
		if sample.retry && p.retry > 0 {
			retry = append(retry, p)
		}
	}
	limit := func(list []processActivity, metric func(processActivity) uint64) []processActivity {
		slices.SortFunc(list, func(a, b processActivity) int {
			if metric(a) > metric(b) {
				return -1
			}
			if metric(a) < metric(b) {
				return 1
			}
			return strings.Compare(a.name, b.name)
		})
		return list[:min(len(list), 8)]
	}
	active = limit(active, func(p processActivity) uint64 { return p.sent + p.received + uint64(p.established) })
	connecting = limit(connecting, func(p processActivity) uint64 { return uint64(p.opening) })
	retry = limit(retry, func(p processActivity) uint64 { return p.retry })

	status, retryStatus := "available", "available"
	note := "Recent TCP bytes on visible connections to public IP addresses. An established socket alone shows no recent traffic."
	retryNote := "Only processes with observed retransmitted TCP bytes appear here. Application packet loss is unavailable."
	if !sample.bytes {
		note = "Showing visible established TCP sockets. Recent byte measurements are unavailable."
	}
	if !sample.retry {
		retryStatus = "unavailable"
		retryNote = "This sample did not provide reliable retransmission counters. Application packet loss is unavailable."
	}
	if !available {
		status = "unavailable"
		note = "macOS did not return usable process activity in this sample."
	}
	return []Section{
		section("activity", "Active processes", status, note, rowsFor(active, func(p processActivity) Row {
			var value string
			if sample.bytes && (p.sent > 0 || p.received > 0) {
				value = fmt.Sprintf("%d B sent · %d B received", p.sent, p.received)
			} else {
				value = fmt.Sprintf("%d established · no traffic measured", p.established)
			}
			return Row{p.name, value}
		})),
		section("connecting", "Still connecting", status, "Visible TCP handshakes in progress. A pending handshake can be normal.", rowsFor(connecting, func(p processActivity) Row {
			return Row{p.name, fmt.Sprintf("%d opening", p.opening)}
		})),
		section("retransmits", "TCP retransmissions", retryStatus, retryNote, rowsFor(retry, func(p processActivity) Row {
			return Row{p.name, fmt.Sprintf("%d B retransmitted", p.retry)}
		})),
	}
}
