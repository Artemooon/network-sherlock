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

    enum CodingKeys: String, CodingKey {
        case version, mode, at, findings, cards, sections, capture
        case demoComplete = "demo_complete"
        case vpnVerification = "vpn_verification"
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

    enum CodingKeys: String, CodingKey {
        case at, recovered, kind, before, first, title, evidence, causes
        case tryNext = "try_next"
        case reportedAt = "reported_at"
        case reportedSample = "reported_sample"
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
           reading.state == "good" || reading.state == "bad" {
            return (reading, previous.at)
        }
        return (local?.cards.first { $0.id == id }, nil)
    }
}
