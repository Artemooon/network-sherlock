package diagnostics

import "time"

const SchemaVersion = 1

type Report struct {
	Version         int            `json:"version"`
	Mode            string         `json:"mode"`
	At              time.Time      `json:"at"`
	Findings        []Finding      `json:"findings"`
	Cards           []Card         `json:"cards"`
	UDPState        string         `json:"udp_state,omitempty"`
	UDP             string         `json:"udp,omitempty"`
	TCPMeasured     bool           `json:"tcp_measured,omitempty"`
	Traffic         *TrafficReport `json:"traffic,omitempty"`
	ProbeEvidence   *Section       `json:"probe_evidence,omitempty"`
	VPNVerification *Section       `json:"vpn_verification,omitempty"`
	NeighborState   *NeighborState `json:"neighbor_state,omitempty"`
	Sections        []Section      `json:"sections"`
	Capture         *Capture       `json:"capture,omitempty"`
	DemoComplete    bool           `json:"demo_complete,omitempty"`
}

type Finding struct {
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

type Section struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Note   string `json:"note"`
	Rows   []Row  `json:"rows"`
}

type Row struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

func section(id, title, status, note string, rows []Row) Section {
	if rows == nil {
		rows = []Row{}
	}
	return Section{ID: id, Title: title, Status: status, Note: note, Rows: rows}
}

const maxRows = 600

func rowsFor[T any](input []T, format func(T) Row) []Row {
	rows := make([]Row, 0, min(len(input), maxRows))
	for _, item := range input[:min(len(input), maxRows)] {
		rows = append(rows, format(item))
	}
	return rows
}
