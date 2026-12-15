package diagnostics

import (
	"context"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// A nil metric means not measured or not reported; a numeric zero is an
// actual reported counter. Use the process identity, not just the name,
// because multiple instances may have different network activity.
type ProcessTraffic struct {
	ID            string  `json:"id"`
	Process       string  `json:"process"`
	PID           int     `json:"pid"`
	Sent          *uint64 `json:"sent,omitempty"`
	Received      *uint64 `json:"received,omitempty"`
	Retransmitted *uint64 `json:"retransmitted,omitempty"`
	SocketState   string  `json:"socket_state,omitempty"`
}

type TrafficReport struct {
	Status        string           `json:"status"`
	Scope         string           `json:"scope"`
	Note          string           `json:"note"`
	RetryCoverage string           `json:"retry_coverage"`
	Omitted       int              `json:"omitted,omitempty"`
	Rows          []ProcessTraffic `json:"rows"`
}

type processSummary struct {
	rows    map[string]ProcessTraffic
	valid   bool
	partial bool
}

func readProcessTraffic(ctx context.Context, run runner) TrafficReport {
	// A full process summary gives visible TCP+UDP bytes, including LAN and
	// loopback. Obtain retransmitted bytes separately in explicit TCP mode
	// rather than interpreting UDP/QUIC counters as TCP retransmissions.
	var all, tcp commandResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		all = run(ctx, "/usr/bin/nettop", "-n", "-x", "-P", "-L", "2", "-s", "1", "-d", "-J", "time,bytes_in,bytes_out")
	}()
	go func() {
		defer wg.Done()
		tcp = run(ctx, "/usr/bin/nettop", "-n", "-x", "-P", "-m", "tcp", "-L", "2", "-s", "1", "-d", "-J", "time,bytes_in,bytes_out,re-tx")
	}()
	wg.Wait()
	report := combineProcessSummaries(all, tcp)
	if len(report.Rows) != 0 || ctx.Err() != nil {
		return report
	}
	// When the counters are unavailable, display actual socket state only;
	// never convert socket counts into bytes or infer zero retransmissions.
	listCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	list := run(listCtx, "/usr/sbin/lsof", "-nP", "-iTCP", "-FpcftPnT", "-Ts")
	items, ok := parseSockets(list.output)
	if (list.ok || list.noOutputExit) && ok {
		return trafficFromSockets(items)
	}
	return report
}

// Accept two clearly delimited CSV samples, use only the second delta.
// A one-header version must contain distinct contiguous sample timestamps.
func parseProcessSummary(raw string) processSummary {
	reader := csv.NewReader(strings.NewReader(raw))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return processSummary{}
	}
	var headers []int
	for i, row := range records {
		for j := range row {
			row[j] = strings.TrimSpace(row[j])
		}
		if slices.Contains(row, "bytes_in") || slices.Contains(row, "bytes_out") || slices.Contains(row, "re-tx") {
			headers = append(headers, i)
		}
	}
	var header []string
	var rows [][]string
	switch len(headers) {
	case 2:
		header, rows = records[headers[1]], records[headers[1]+1:]
	case 1:
		header = records[headers[0]]
		rows = secondNetTopInterval(records[headers[0]+1:], slices.Index(header, "time"))
	default:
		return processSummary{}
	}
	if len(rows) == 0 {
		return processSummary{}
	}
	// Only the columns requested in process-summary mode are expected.
	// A duplicate header or extra flow-specific column makes attribution
	// ambiguous; fail closed rather than read a shifted counter.
	seenColumns := make(map[string]bool)
	for _, col := range header {
		if col == "" {
			continue
		}
		if seenColumns[col] {
			return processSummary{}
		}
		seenColumns[col] = true
		switch col {
		case "time", "process", "name", "bytes_in", "bytes_out", "re-tx":
		default:
			return processSummary{}
		}
	}
	received, sent, retry := slices.Index(header, "bytes_in"), slices.Index(header, "bytes_out"), slices.Index(header, "re-tx")
	firstCounter := len(header)
	for _, i := range []int{received, sent, retry} {
		if i >= 0 {
			firstCounter = min(firstCounter, i)
		}
	}
	owner := -1
	for i, col := range header[:firstCounter] {
		if col == "" || col == "process" || col == "name" {
			if owner != -1 {
				return processSummary{}
			}
			owner = i
		}
	}
	if owner == -1 {
		return processSummary{}
	}
	summary := processSummary{rows: make(map[string]ProcessTraffic), valid: true}
	duplicates := make(map[string]bool)
	for _, row := range rows {
		if !slices.ContainsFunc(row, func(s string) bool { return s != "" }) {
			continue
		}
		// One final empty CSV field may be emitted or omitted. Otherwise
		// changed row width could shift the ID and counter columns.
		if !sameCSVWidth(header, row) {
			return processSummary{}
		}
		rawID := fieldAt(row, owner)
		if rawID == "" || isNestedFlow(rawID) {
			// Unexpected nested flow/ownerless data is not a verified
			// process summary. Reject potential totals/flows mixing.
			return processSummary{}
		}
		name, pid, ok := processIdentity(rawID)
		if !ok {
			// Column structure is known and this row is not a flow. Its
			// owner alone is unverified; omit only this row, mark partial.
			summary.partial = true
			continue
		}
		if _, ok := summary.rows[rawID]; ok || duplicates[rawID] {
			delete(summary.rows, rawID)
			duplicates[rawID] = true
			summary.partial = true
			continue
		}
		p := ProcessTraffic{ID: rawID, Process: name, PID: pid,
			Sent: optionalCounter(fieldAt(row, sent)), Received: optionalCounter(fieldAt(row, received)),
			Retransmitted: optionalCounter(fieldAt(row, retry))}
		summary.rows[rawID] = p
	}
	if len(summary.rows) == 0 {
		return processSummary{}
	}
	return summary
}

func sameCSVWidth(header, row []string) bool {
	if len(header) == len(row) {
		return true
	}
	if len(header) == len(row)+1 {
		return header[len(header)-1] == ""
	}
	if len(row) == len(header)+1 {
		return row[len(row)-1] == ""
	}
	return false
}

func isNestedFlow(raw string) bool {
	if strings.ContainsAny(raw, "<>") || strings.Contains(raw, "->") {
		return true
	}
	fields := strings.Fields(strings.ToLower(raw))
	if len(fields) < 2 {
		return false
	}
	// nettop -n connection rows begin with a protocol and numeric
	// endpoint, even when no peer has been assigned. Do not treat a
	// valid process name like "TCP Monitor.123" as a nested socket.
	switch fields[0] {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
		endpoint := fields[1]
		return strings.ContainsAny(endpoint, ":*[]") || strings.Count(endpoint, ".") >= 4
	default:
		return false
	}
}

func optionalCounter(raw string) *uint64 {
	n, ok := counter(raw)
	if !ok {
		return nil
	}
	return &n
}

func validProcessSummary(result commandResult) processSummary {
	if !result.ok || strings.TrimSpace(result.stderr) != "" {
		return processSummary{}
	}
	return parseProcessSummary(result.output)
}

func combineProcessSummaries(allResult, tcpResult commandResult) TrafficReport {
	all, tcp := validProcessSummary(allResult), validProcessSummary(tcpResult)
	report := TrafficReport{Status: "unavailable", Scope: "Counters unavailable",
		Note:          "No usable two-interval process counter sample. Missing data is not zero traffic or zero retransmissions.",
		RetryCoverage: "unavailable", Rows: []ProcessTraffic{}}
	allBytes := all.valid && slices.ContainsFunc(summaryValues(all), func(p ProcessTraffic) bool { return p.Sent != nil || p.Received != nil })
	tcpBytes := tcp.valid && slices.ContainsFunc(summaryValues(tcp), func(p ProcessTraffic) bool { return p.Sent != nil || p.Received != nil })
	tcpRetry := tcp.valid && slices.ContainsFunc(summaryValues(tcp), func(p ProcessTraffic) bool { return p.Retransmitted != nil })
	if !allBytes && !tcpBytes && !tcpRetry {
		return report
	}

	merged := make(map[string]ProcessTraffic)
	if allBytes {
		report.Scope = "TCP + UDP · all visible interfaces"
		for k, p := range all.rows {
			p.Retransmitted = nil // never trust a non-TCP-mode re-tx value
			merged[k] = p
		}
	} else if tcpBytes {
		report.Scope = "TCP only · all visible interfaces"
		for k, p := range tcp.rows {
			merged[k] = p
		}
	} else {
		report.Scope = "TCP retransmissions only · byte totals unavailable"
	}
	if tcpRetry {
		for identity, p := range tcp.rows {
			if item, ok := merged[identity]; ok {
				item.Retransmitted = p.Retransmitted
				merged[identity] = item
			} else if p.Retransmitted != nil {
				// A process seen only by the TCP sample has no measured
				// all-protocol total. Do not substitute TCP bytes for it.
				p.Sent, p.Received = nil, nil
				merged[identity] = p
			}
		}
	}
	var knownRetry int
	var missingBytes bool
	for _, p := range merged {
		if p.Retransmitted != nil {
			knownRetry++
		}
		if p.Sent == nil || p.Received == nil {
			missingBytes = true
		}
		report.Rows = append(report.Rows, p)
	}
	switch {
	case knownRetry == 0:
	case knownRetry == len(report.Rows) && !tcp.partial:
		report.RetryCoverage = "available"
	default:
		report.RetryCoverage = "partial"
	}
	report.Status = "available"
	if missingBytes || report.RetryCoverage != "available" || all.partial || tcp.partial || !allBytes {
		report.Status = "partial"
	}
	report.Note = "Second delta sample (~1 second, not cumulative totals or bytes/sec). Parallel TCP-only counter window is approximate. Includes local traffic and visible processes only; TCP retransmitted bytes are not application packet loss or latency. — = not reported."
	if !allBytes {
		report.Note = "All-protocol byte counters unavailable. " + report.Note
	}
	if all.partial || tcp.partial {
		report.Note += " Some process identities could not be resolved and were omitted."
	}
	sortTrafficRows(&report)
	return report
}

func summaryValues(summary processSummary) []ProcessTraffic {
	out := make([]ProcessTraffic, 0, len(summary.rows))
	for _, row := range summary.rows {
		out = append(out, row)
	}
	return out
}

const maxTrafficRows = 250

func sortTrafficRows(report *TrafficReport) {
	// Sort by maximum observed metric without overflowing on bogus sums.
	magnitude := func(p ProcessTraffic) uint64 {
		var result uint64
		for _, n := range []*uint64{p.Sent, p.Received, p.Retransmitted} {
			if n != nil && *n > result {
				result = *n
			}
		}
		return result
	}
	slices.SortFunc(report.Rows, func(a, b ProcessTraffic) int {
		x, y := magnitude(a), magnitude(b)
		if x > y {
			return -1
		}
		if x < y {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	if len(report.Rows) > maxTrafficRows {
		report.Omitted = len(report.Rows) - maxTrafficRows
		report.Rows = report.Rows[:maxTrafficRows]
	}
}

func trafficFromSockets(items []socket) TrafficReport {
	report := TrafficReport{Status: "socket-only", Scope: "Visible TCP socket state · no byte counters",
		Note:          "nettop did not supply usable interval counters. Showing read-only socket observations, not measured traffic or packet loss.",
		RetryCoverage: "unavailable", Rows: []ProcessTraffic{}}
	byProcess := make(map[string]processActivity)
	for _, s := range items {
		if s.Protocol != "TCP" || s.Process == "" || s.PID == "" {
			continue
		}
		if _, _, ok := strings.Cut(s.Endpoint, "->"); !ok {
			continue
		}
		id := s.Process + "." + s.PID
		p := byProcess[id]
		p.name = s.Process
		addSocketState(&p, s.State)
		byProcess[id] = p
	}
	for id, p := range byProcess {
		if p.established == 0 && p.opening == 0 {
			continue
		}
		_, pid, ok := processIdentity(id)
		if !ok {
			continue
		}
		report.Rows = append(report.Rows, ProcessTraffic{ID: id, Process: p.name, PID: pid,
			SocketState: fmt.Sprintf("%d established · %d opening", p.established, p.opening)})
	}
	sortTrafficRows(&report)
	return report
}
