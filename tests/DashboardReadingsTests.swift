import Foundation

@main
struct DashboardReadingsTests {
    static func main() {
        let timestamp = Date(timeIntervalSince1970: 1_800_000_000)
        let samples = [EvidenceRow(label: "DNS", value: "Failed")]
        let savedIncident = Incident(
            at: timestamp, recovered: nil, reportedAt: nil, reportedSample: nil,
            kind: "dns", before: nil, first: samples, title: "DNS failure",
            evidence: ["Failed system lookup"], causes: "Resolver problem", tryNext: nil
        )
        let capture = Capture(count: 1, active: savedIncident, recent: nil, otherOpen: nil, timeline: nil)
        let watch = report(at: timestamp, vpn: "Connected", dns: "Lookup failed", tcp: "Reachable",
                           route: "en0", probed: true, capture: capture)
        let refresh = report(at: timestamp.addingTimeInterval(60), vpn: "Disconnected",
                             dns: "Unchecked", tcp: "Unchecked", route: "en1", probed: false)
        let stopped = DashboardReadings(watch: watch, activity: refresh, watching: false,
                                       demo: false, activityWonLatestTie: true)
        require(stopped.local?.at == refresh.at, "a newer refresh should win after stopping")
        require(stopped.local?.sections.first?.rows.first?.value == "en1", "use the refreshed route details")
        require(stopped.card("vpn").reading?.title == "Disconnected", "show the refreshed local VPN state")
        require(stopped.card("vpn").previousAt == nil, "the refreshed VPN state is current")
        require(stopped.card("dns").reading?.title == "Lookup failed", "retain the measured DNS result")
        require(stopped.card("tcp").reading?.title == "Reachable", "retain the measured TCP result")
        require(stopped.card("dns").previousAt == timestamp && stopped.card("tcp").previousAt == timestamp,
                "both retained external readings must be dated as historical")
        require(stopped.priorChecks?.at == timestamp, "historical probe rows must carry their own time")
        require(stopped.watch?.capture?.active?.title == "DNS failure", "keep the original incident intact")

        let running = DashboardReadings(watch: watch, activity: refresh, watching: true,
                                       demo: false, activityWonLatestTie: true)
        require(running.local?.at == timestamp && running.priorChecks == nil,
                "a separate activity sample must not displace the running watch")

        let old = report(at: timestamp.addingTimeInterval(-60), vpn: "Older", dns: "Unchecked",
                         tcp: "Unchecked", route: "other", probed: false)
        let olderActivity = DashboardReadings(watch: watch, activity: old, watching: false,
                                             demo: false, activityWonLatestTie: true)
        require(olderActivity.local?.at == timestamp && olderActivity.priorChecks == nil,
                "an older activity sample must not displace the final watch reading")

        let equal = report(at: timestamp, vpn: "Refreshed in same second", dns: "Unchecked",
                           tcp: "Unchecked", route: "en1", probed: false)
        for activityWon in [false, true] {
            let tied = DashboardReadings(watch: watch, activity: equal, watching: false,
                                         demo: false, activityWonLatestTie: activityWon)
            require(tied.card("vpn").reading?.title == (activityWon ? "Refreshed in same second" : "Connected"),
                    "ties should follow the most recent reported action")
        }

        let disabled = report(at: timestamp, vpn: "Connected", dns: "Unchecked", tcp: "Unchecked",
                              route: "en0", probed: false)
        let withoutChecks = DashboardReadings(watch: disabled, activity: refresh, watching: false,
                                             demo: false, activityWonLatestTie: true)
        require(withoutChecks.card("dns").previousAt == nil && withoutChecks.priorChecks == nil,
                "disabled probes must not be presented as a historical measurement")
        let demo = DashboardReadings(watch: nil, activity: refresh, watching: true,
                                    demo: true, activityWonLatestTie: true)
        require(demo.local == nil, "an initializing demo must not show live system readings")
        print("Dashboard readings regression passed.")
    }

    static func report(at: Date, vpn: String, dns: String, tcp: String, route: String,
                       probed: Bool, capture: Capture? = nil) -> Report {
        let cards = [
            StatusCard(id: "vpn", state: "neutral", title: vpn, detail: ""),
            StatusCard(id: "dns", state: probed ? "bad" : "neutral", title: dns, detail: ""),
            StatusCard(id: "tcp", state: probed ? "good" : "neutral", title: tcp, detail: "")
        ]
        let sections = [
            EvidenceSection(id: "routes", title: "Routes", status: "available", note: "",
                            rows: [EvidenceRow(label: "Interface", value: route)]),
            EvidenceSection(id: "probes", title: "External probes", status: probed ? "available" : "off",
                            note: "", rows: [])
        ]
        return Report(version: 1, mode: "live", at: at, findings: [], cards: cards,
                      sections: sections, capture: capture, demoComplete: nil)
    }

    static func require(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else { fatalError(message) }
    }
}
