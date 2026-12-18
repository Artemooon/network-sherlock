import Foundation

struct Report: Decodable {
    let version: Int
    let mode: String
    let at: Date
    let findings: [Finding]
    let cards: [StatusCard]
    let sections: [EvidenceSection]
    let capture: Capture?
    let demoComplete: Bool?
    var vpnVerification: EvidenceSection? = nil
    var probeEvidence: EvidenceSection? = nil
    var traffic: ProcessTrafficReport? = nil
    var tcpMeasured: Bool? = nil
    var udp: String? = nil
    var udpState: String? = nil

    enum CodingKeys: String, CodingKey {
        case version, mode, at, findings, cards, sections, capture
        case demoComplete = "demo_complete"
        case vpnVerification = "vpn_verification"
        case probeEvidence = "probe_evidence"
        case traffic
        case tcpMeasured = "tcp_measured"
        case udp
        case udpState = "udp_state"
    }
}

struct ProcessTraffic: Decodable, Identifiable {
    let id: String
    let process: String
    let pid: Int?
    let sent: UInt64?
    let received: UInt64?
    let retransmitted: UInt64?
    let socketState: String?

    enum CodingKeys: String, CodingKey {
        case id, process, pid, sent, received, retransmitted
        case socketState = "socket_state"
    }
}

struct ProcessTrafficReport: Decodable {
    let status: String
    let scope: String
    let note: String
    let retryCoverage: String
    let omitted: Int?
    let rows: [ProcessTraffic]

    enum CodingKeys: String, CodingKey {
        case status, scope, note, omitted, rows
        case retryCoverage = "retry_coverage"
    }

    func filtered(retransmissionsOnly: Bool) -> [ProcessTraffic] {
        retransmissionsOnly ? rows.filter { ($0.retransmitted ?? 0) > 0 } : rows
    }

    func emptyMessage(retransmissionsOnly: Bool) -> String {
        if retransmissionsOnly {
            if retryCoverage == "unavailable" {
                return "TCP retransmission counters unavailable — not a measured zero."
            }
            if retryCoverage == "partial" || (omitted ?? 0) > 0 {
                return "No positive measured retransmissions in displayed rows; other counters may be unavailable or omitted."
            }
            return "No positive retransmitted bytes among the measured rows."
        }
        if status == "socket-only" {
            return "No visible established or connecting TCP sockets. Byte counters are unavailable."
        }
        return "No usable process counter sample. Traffic is unmeasured, not zero."
    }
}

struct StatusCard: Decodable, Identifiable {
    let id: String
    let state: String
    let title: String
    let detail: String
}

struct Finding: Decodable {
    let level: String
    let title: String
    let detail: String
}

struct EvidenceSection: Decodable, Identifiable {
    let id: String
    let title: String
    let status: String
    let note: String
    let rows: [EvidenceRow]
}

struct EvidenceRow: Decodable {
    let label: String
    let value: String
}

struct Capture: Decodable {
    let count: Int
    let active: Incident?
    let recent: [Incident]?
    let otherOpen: [Incident]?
    let timeline: [Event]?

    enum CodingKeys: String, CodingKey {
        case count, active, recent, timeline
        case otherOpen = "other_open"
    }
}

struct IncidentObservation: Decodable {
    let at: Date
    let rows: [EvidenceRow]
    let note: String
}

struct Incident: Decodable {
    let at: Date
    let recovered: Date?
    let reportedAt: Date?
    let reportedSample: [EvidenceRow]?
    let kind: String
    let before: [EvidenceRow]?
    let first: [EvidenceRow]?
    let title: String
    let evidence: [String]
    let causes: String
    let tryNext: String?
    var dualIPv4: Bool? = nil
    var beforeAt: Date? = nil
    var beforeLabel: String? = nil
    var during: [IncidentObservation]? = nil
    var omittedChanges: Int? = nil
    var lastAt: Date? = nil
    var lastPositive: String? = nil
    var after: [EvidenceRow]? = nil
    var failureSamples: Int? = nil
    var lastFailureAt: Date? = nil
    var workingBefore: [EvidenceRow]? = nil
    var workingBeforeAt: Date? = nil

    enum CodingKeys: String, CodingKey {
        case at, recovered, kind, before, first, title, evidence, causes
        case tryNext = "try_next"
        case reportedAt = "reported_at"
        case reportedSample = "reported_sample"
        case dualIPv4 = "dual_ipv4"
        case beforeAt = "before_at"
        case beforeLabel = "before_label"
        case during
        case omittedChanges = "omitted_changes"
        case lastAt = "last_at"
        case lastPositive = "last_positive"
        case after
        case failureSamples = "failure_samples"
        case lastFailureAt = "last_failure_at"
        case workingBefore = "working_before"
        case workingBeforeAt = "working_before_at"
    }
}

extension Capture {
    var featured: Incident? {
        // Preserve the latest recovered dual-target outage when an older
        // route-only signal (e.g. IPv6) remains unresolved.
        if let active, active.dualIPv4 == true { return active }
        if let dual = recent?.last(where: { $0.dualIPv4 == true }),
           let active, active.at < dual.at { return dual }
        return active ?? recent?.last
    }
}

struct Event: Decodable {
    let at: Date
    let title: String
}

struct DashboardReadings {
    let watch: Report?
    let activity: Report?
    let watching: Bool
    let demo: Bool
    let activityWonLatestTie: Bool

    private var useActivity: Bool {
        guard !demo, let activity else { return false }
        guard let watch else { return true }
        guard !watching else { return false }
        return activity.at > watch.at || (activity.at == watch.at && activityWonLatestTie)
    }

    var local: Report? { useActivity ? activity : watch }

    var priorChecks: (section: EvidenceSection, at: Date)? {
        guard !watching, useActivity, let watch,
              let probes = watch.sections.first(where: { $0.id == "probes" && $0.status != "off" }) else { return nil }
        return (probes, watch.at)
    }

    func card(_ id: String) -> (reading: StatusCard?, previousAt: Date?) {
        if id == "dns" || id == "tcp",
           let previous = priorChecks, let reading = watch?.cards.first(where: { $0.id == id }),
           reading.state == "good" || reading.state == "bad" || (id == "tcp" && watch?.tcpMeasured == true) {
            return (reading, previous.at)
        }
        return (local?.cards.first { $0.id == id }, nil)
    }
}
