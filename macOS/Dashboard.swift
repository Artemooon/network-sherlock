import Foundation
import SwiftUI

@MainActor
struct Workbench: View {
    @ObservedObject var monitor: Monitor
    @State private var showConsent = false
    @State private var expectedProtocol = "Not specified"
    @State private var retransmissionsOnly = false

    private var readings: DashboardReadings {
        DashboardReadings(watch: monitor.watchReport, activity: monitor.snapshotReport,
                          watching: monitor.running, demo: monitor.demo,
                          activityWonLatestTie: monitor.activityWonLatestTie)
    }

    private var activity: Report? {
        monitor.demo ? monitor.watchReport : monitor.snapshotReport
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                header
                watchControls
                result
                statusCards
                vpnVerification
                activityPanel
                currentDetails
            }
            .frame(maxWidth: 1050, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .confirmationDialog("Start external connectivity checks?", isPresented: $showConsent, titleVisibility: .visible) {
            Button("Start Watching") { monitor.start(demo: false, probes: true) }
            Button("Watch Without Checks") {
                monitor.allowProbes = false
                monitor.start(demo: false, probes: false)
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(consentMessage)
        }
    }

    private var consentMessage: String {
        var message = "Every 15 seconds: TCP to 1.1.1.1:443, 8.8.8.8:443 and [2606:4700:4700::1111]:443, and system lookup of one.one.one.one. Ordinary TCP and DNS follow macOS routing and can use the physical connection. Checks stop with the watch."
        if monitor.localGatewayCheck {
            message += " Optional local echo to one identified on-link private IPv4 gateway at first failure and recovery."
        }
        if monitor.directDNSCheck {
            message += " On an incident: one direct one.one.one.one A query to the identified configured resolver on a verified ordinary path or through a verified matching tunnel."
        }
        if monitor.siteChecks {
            message += " On an incident: github.com, www.google.com and www.wikipedia.org system DNS, IPv4 route, TCP:443 and validated TLS. Also one HTTP/3-only HEAD request over UDP:443 to cloudflare-dns.com at 1.1.1.1 and dns.google at 8.8.8.8, only through a verified matching tunnel. No redirects or TCP fallback."
        }
        if monitor.directTCPCheck {
            message += " Outside-VPN comparison: on first measured IPv4 failure or a manual outage report, try TCP to 1.1.1.1:443 and 8.8.8.8:443 on the identified Wi-Fi or Ethernet interface. These destinations may see your physical connection’s public IP. VPN and network policies still apply."
        }
        return message + " Checks send no diagnostic reports or browsing history."
    }

    private var header: some View {
        HStack(alignment: .center) {
            Text("Network Sherlock").font(.title2.weight(.semibold))
            Spacer()
            if monitor.demo {
                Label("Synthetic demo", systemImage: "play.rectangle")
                    .foregroundStyle(Color.accentColor)
            } else if let latest = readings.local {
                Text("\(monitor.running ? "Updated" : "Last sample") \(clockTime(latest.at))")
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
        .font(.callout)
    }

    private var statusCards: some View {
        HStack(alignment: .top, spacing: 12) {
            signal("vpn", label: "VPN", symbol: "lock.shield")
            signal("dns", label: "DNS", symbol: "magnifyingglass.circle")
            internetCard
        }
    }

    private func signal(_ id: String, label: String, symbol: String) -> some View {
        let observation = readings.card(id)
        let card = observation.reading
        let state = observation.previousAt == nil ? card?.state : nil
        let color: Color = state == "good" ? .green : state == "bad" ? .red : .secondary
        let badge = state == "good" ? "checkmark.circle.fill" :
            state == "bad" ? "xmark.circle.fill" : "minus.circle"
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Image(systemName: symbol)
                    .font(.system(size: 29, weight: .medium))
                    .foregroundStyle(color)
                Spacer()
                Image(systemName: badge).foregroundStyle(color)
            }
            .accessibilityHidden(true)
            Text(label).font(.headline)
            Text(card?.title ?? "Unchecked").font(.title3.weight(.semibold))
            if id == "vpn", let at = readings.local?.at {
                Text("Sampled \(dateTime(at))").font(.caption.weight(.medium)).foregroundStyle(.secondary)
            } else if let at = observation.previousAt {
                Text("Last checked \(clockTime(at))").font(.caption.weight(.medium)).foregroundStyle(.secondary)
            }
            Text(card?.detail ?? "Start watching for a current reading.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

        }
        .frame(maxWidth: .infinity, minHeight: 120, alignment: .topLeading)
        .padding(14)
        .background(color.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
        .overlay {
            RoundedRectangle(cornerRadius: 12).strokeBorder(color.opacity(0.24))
        }
        .accessibilityElement(children: .combine)
    }

    private var internetCard: some View {
        let tcp = readings.card("tcp")
        return VStack(alignment: .leading, spacing: 6) {
            Image(systemName: "network")
                .font(.system(size: 29, weight: .medium))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text("Internet").font(.headline)
            transportLabel("TCP · " + (tcp.reading?.title ?? "Unchecked"),
                           state: tcp.previousAt == nil ? tcp.reading?.state : nil)
            if let at = tcp.previousAt {
                Text("TCP last checked \(clockTime(at))")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
            }
            if let detail = tcp.reading?.detail {
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            transportLabel("UDP · " + (readings.local?.udp ?? "Not tested"),
                           state: readings.local?.udpState)
        }
        .frame(maxWidth: .infinity, minHeight: 120, alignment: .topLeading)
        .padding(14)
        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(Color.secondary.opacity(0.24)) }
        .accessibilityElement(children: .combine)
    }

    private func transportLabel(_ title: String, state: String?) -> some View {
        let symbol = state == "good" ? "checkmark.circle.fill" :
            state == "bad" ? "xmark.circle.fill" : "minus.circle"
        let color: Color = state == "good" ? .green : state == "bad" ? .red : .secondary
        return Label {
            Text(title).font(.caption.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: symbol).foregroundStyle(color).accessibilityHidden(true)
        }
    }

    @ViewBuilder
    private var vpnVerification: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("VPN status").font(.headline)
            if let report = readings.local, let verification = report.vpnVerification {
                evidenceRows(verification.rows)
                Text("Sampled \(dateTime(report.at)). Peer endpoints are reported by the client, not VPN exit IPs; handshake ages are historical.")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Text("Start watching or refresh activity for local VPN status.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if expectedProtocol != "Not specified", !monitor.demo {
                Text("Expected protocol: \(expectedProtocol) (your selection, not measured)")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !monitor.demo {
                DisclosureGroup("VPN inspection settings and help") {
                    VStack(alignment: .leading, spacing: 8) {
                        Toggle("Inspect local WireGuard peers and reported endpoints", isOn: $monitor.inspectWireGuard)
                            .disabled(monitor.running || monitor.sampleInFlight || monitor.takingSnapshot)
                        Text("Off by default. The local wg tool may remove stale interface sockets. Matched peer endpoints appear only in the current local display, not incident history. No endpoint lookup or extra network checks.")
                            .font(.caption).foregroundStyle(.secondary)
                        Picker("Expected protocol", selection: $expectedProtocol) {
                            ForEach(["Not specified", "NordLynx", "WireGuard"], id: \.self) { Text($0).tag($0) }
                        }
                        Text("If the VPN server is not exposed, check the connected server in the provider’s own panel. NordVPN: Settings → General → VPN Protocol. WireGuard: active tunnel → Last Handshake Time. No keys or logs needed.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(.top, 6)
                }
            }
        }
    }

    @ViewBuilder
    private var watchControls: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                if monitor.running {
                    Button(monitor.demo ? "Stop Replay" : "Stop Watching") { monitor.stop() }
                    if !monitor.demo {
                        if monitor.watchReport?.capture?.active?.kind == "reported" {
                            Button("Mark Recovered") { monitor.markRecovered() }
                                .disabled(monitor.markPending)
                        } else {
                            Button("Mark Internet Down") { monitor.markDown() }
                                .disabled(monitor.markPending || monitor.watchReport?.capture?.active != nil)
                        }
                    }
                    Spacer()
                    Label(monitor.demo ? "Replaying" : "Watching", systemImage: "clock")
                        .foregroundStyle(.secondary)
                } else if monitor.demo {
                    Button("Exit Demo") { monitor.closeDemo() }.buttonStyle(.borderedProminent)
                    Button("Replay") { monitor.start(demo: true, probes: false) }
                        .disabled(monitor.sampleInFlight)
                } else {
                    Button("Start Watching") {
                        if monitor.allowProbes {
                            showConsent = true
                        } else {
                            monitor.start(demo: false, probes: false)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(monitor.sampleInFlight)
                    Button("Replay Demo") { monitor.start(demo: true, probes: false) }
                        .disabled(monitor.sampleInFlight)
                    Spacer()
                    Toggle("External checks", isOn: $monitor.allowProbes)
                }
            }
            if !monitor.running && !monitor.demo && monitor.watchReport == nil {
                Text("Start watching now or while the connection works. A measured failure is recorded even without a working baseline. Watching continues until you stop or close the app.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !monitor.running && !monitor.demo {
                Toggle("Check local gateway on outage (optional)", isOn: $monitor.localGatewayCheck)
                    .disabled(!monitor.allowProbes || monitor.sampleInFlight)
                Text("One interface-bound echo to the identified on-link private IPv4 gateway at first failure and recovery.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Compare TCP outside the VPN on outage (optional)", isOn: $monitor.directTCPCheck)
                    .disabled(!monitor.allowProbes || monitor.sampleInFlight)
                Text("A separate check on an identified Wi-Fi or Ethernet interface. Test destinations may see that connection’s public IP.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Compare DNS directly to configured resolver (optional)", isOn: $monitor.directDNSCheck)
                    .disabled(!monitor.allowProbes || monitor.sampleInFlight)
                Text("Fixed one.one.one.one A query. Bypasses Mac resolver cache, not recursive cache. Skipped if VPN/route scope is uncertain.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Compare named TCP/TLS and HTTP/3 paths on an incident", isOn: $monitor.siteChecks)
                    .disabled(!monitor.allowProbes || monitor.sampleInFlight)
                Text("github.com, www.google.com, www.wikipedia.org · DNS, TCP and TLS. HTTP/3-only UDP comparison with Cloudflare and Google on incident capture.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if monitor.markPending {
                Text("Capturing your observation…").font(.callout).foregroundStyle(.secondary)
            }
            if let error = monitor.watchError {
                Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.orange)
            }
        }
    }

    @ViewBuilder
    private var result: some View {
        if let report = monitor.watchReport, let capture = report.capture {
            VStack(alignment: .leading, spacing: 12) {
                if let incident = capture.featured {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("What happened").font(.headline)
                        Text(incident.title).font(.title2.weight(.semibold))
                        incidentTime(incident)
                        if let count = incident.failureSamples, let last = incident.lastFailureAt {
                            Text("\(count) samples with both IPv4 checks failed · Last at \(dateTime(last))")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        if let positive = incident.lastPositive {
                            Label(positive, systemImage: "location.circle")
                                .font(.callout.weight(.medium))
                        }
                        Text(incident.causes).foregroundStyle(.secondary)
                        Text(investigationDescription(incident))
                            .font(.caption).foregroundStyle(.secondary)
                        Text("Evidence").font(.headline)
                        ForEach(Array(incident.evidence.prefix(4).enumerated()), id: \.offset) { _, evidence in
                            Text(evidence).font(.callout)
                        }
                        Text("Try next").font(.headline)
                        Text(incident.tryNext ?? "Keep watching to capture another interruption.")
                            .font(.callout)
                        incidentComparison(incident)
                    }
                    .padding(15)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12))
                } else if let finding = report.findings.first {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(finding.title).font(.headline)
                        Text(finding.detail).font(.callout).foregroundStyle(.secondary)
                        Text("If only a site such as GitHub is failing, mark Internet Down to capture named DNS, route, TCP and TLS stages when enabled. A successful TCP probe is not HTTP success.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                let featured = capture.featured
                let unresolved = (capture.otherOpen ?? []) + (capture.active.map { [$0] } ?? [])
                let other = unresolved.filter { !sameIncident($0, featured) }
                if !other.isEmpty {
                    incidentList("Other unresolved interruptions", incidents: Array(other.reversed()))
                }
                if let recent = capture.recent {
                    let earlier = recent.filter { !sameIncident($0, featured) }
                    if !earlier.isEmpty {
                        incidentList("Earlier interruptions", incidents: Array(earlier.reversed()))
                    }
                }
                if let events = capture.timeline, !events.isEmpty {
                    DisclosureGroup("Timeline · \(capture.count) samples") {
                        ForEach(Array(events.reversed().enumerated()), id: \.offset) { _, event in
                            LabeledContent(clockTime(event.at), value: event.title).font(.callout)
                        }
                    }
                }
            }
        }
    }

    private func investigationDescription(_ incident: Incident) -> String {
        let rows = incident.first ?? []
        var areas = ["selected route / tunnel context"]
        let tcp = rows.filter { $0.label.hasPrefix("TCP ") }
        if tcp.isEmpty {
            areas.append("TCP not sampled")
        } else if tcp.allSatisfy({ $0.value.hasPrefix("unavailable") || $0.value.hasPrefix("canceled") }) {
            areas.append("TCP unavailable")
        } else {
            areas.append("TCP connection results")
        }
        if let dns = rows.first(where: { $0.label.hasPrefix("System lookup") }) {
            areas.append(dns.value == "off" ? "system DNS off" : dns.value == "unavailable" ? "system DNS unavailable" : "system DNS result")
        } else {
            areas.append("system DNS not sampled")
        }
        if rows.contains(where: { $0.label.hasPrefix("L2 ") || $0.label.hasPrefix("L3 ") }) {
            areas.insert("local link, address and gateway context", at: 0)
        }
        if let direct = rows.first(where: { $0.label.hasPrefix("Direct DNS") }) {
            let value = direct.value.lowercased()
            if value == "off" || value.hasPrefix("not sampled") {
                areas.append("direct DNS not run")
            } else if value.hasPrefix("unavailable") || value.hasPrefix("skipped") {
                areas.append("direct DNS unavailable")
            } else {
                areas.append("direct DNS comparison result")
            }
        }
        if rows.contains(where: { $0.label == "github.com" || $0.label == "www.google.com" || $0.label == "www.wikipedia.org" }) {
            areas.append("named-site DNS / TCP / TLS stages (some may be skipped)")
        }
        return "Investigated: " + areas.joined(separator: " · ") + ". Missing evidence is not a failure. TCP timing is connection latency, not process traffic."
    }

    private func sameIncident(_ incident: Incident, _ other: Incident?) -> Bool {
        incident.at == other?.at && incident.kind == other?.kind && incident.dualIPv4 == other?.dualIPv4
    }

    private func incidentList(_ title: String, incidents: [Incident]) -> some View {
        DisclosureGroup(title) {
            ForEach(Array(incidents.enumerated()), id: \.offset) { _, incident in
                DisclosureGroup(incident.title) {
                    VStack(alignment: .leading, spacing: 6) {
                        incidentTime(incident)
                        ForEach(Array(incident.evidence.prefix(4).enumerated()), id: \.offset) { _, item in
                            Text(item).font(.callout)
                        }
                        incidentComparison(incident)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }

    private func incidentComparison(_ incident: Incident) -> some View {
        let sampleLabel = incident.kind == "reported" ? "Sample at report" : "First measured failure"
        let beforeTitle = incident.beforeLabel ?? "Prior working sample"
        return DisclosureGroup("Traceback · before / during / after") {
            VStack(alignment: .leading, spacing: 12) {
                if let earlier = incident.workingBefore, let at = incident.workingBeforeAt {
                    DisclosureGroup("Earlier working IPv4 sample · " + dateTime(at)) {
                        evidenceRows(earlier)
                    }
                }
                if let rows = incident.before {
                    DisclosureGroup(beforeTitle + (incident.beforeAt.map { " · " + dateTime($0) } ?? "")) {
                        evidenceRows(rows)
                    }
                } else {
                    Text("Before: no prior sample available. True onset is unknown.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                comparison(sampleLabel + " · " + dateTime(incident.at), rows: incident.first)
                if let events = incident.during, !events.isEmpty {
                    if let omitted = incident.omittedChanges, omitted > 0 {
                        Text("\(omitted) earlier evidence changes omitted; first failure retained.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    ForEach(Array(events.enumerated()), id: \.offset) { _, event in
                        DisclosureGroup("During · " + dateTime(event.at)) {
                            Text(event.note).font(.callout).foregroundStyle(.secondary)
                            evidenceRows(event.rows)
                        }
                    }
                }
                if let after = incident.after, let recovered = incident.recovered {
                    Divider()
                    comparison("IPv4 TCP recovered · " + dateTime(recovered), rows: after)
                    Text("Recovery is observed at sample time, not an exact end time. DNS and VPN state are separate.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let reportedSample = incident.reportedSample {
                    DisclosureGroup("Sample at your report") {
                        evidenceRows(reportedSample)
                    }
                }
                if incident.evidence.count > 4 {
                    DisclosureGroup("All diagnosis evidence") {
                        ForEach(Array(incident.evidence.enumerated()), id: \.offset) { _, item in
                            Text(item).font(.callout)
                        }
                    }
                }
            }
            .padding(.top, 8)
        }
    }

    private var activityPanel: some View {
        VStack(alignment: .leading, spacing: 12) {
            Divider()
            HStack {
                Text("Process network activity").font(.title3.weight(.semibold))
                Spacer()
                if let activity {
                    Text("\(monitor.demo ? "Simulated" : "Sampled") \(clockTime(activity.at))")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if !monitor.demo {
                    Button(monitor.takingSnapshot ? "Sampling…" : "Refresh Activity") { monitor.refreshInventory() }
                        .disabled(monitor.takingSnapshot)
                }
            }
            if let error = monitor.snapshotError, !monitor.demo {
                Text(error).font(.callout).foregroundStyle(.orange)
            }
            if let traffic = activity?.traffic {
                trafficTable(traffic)
            } else {
                Text("Refresh Activity for a local per-process traffic sample. No test traffic is sent.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if let sections = activity?.sections,
               let lan = sections.first(where: { $0.id == "lan" }) {
                Divider()
                activitySection(lan, empty: "No neighbor IPs observed.")
                if let change = sections.first(where: { $0.id == "gateway-note" }) {
                    activitySection(change, empty: "")
                }
            }
        }
    }

    private func trafficTable(_ traffic: ProcessTrafficReport) -> some View {
        let rows = traffic.filtered(retransmissionsOnly: retransmissionsOnly)
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(traffic.scope).font(.callout.weight(.medium))
                Spacer()
                Toggle("Retransmissions only", isOn: $retransmissionsOnly)
                    .toggleStyle(.checkbox)
            }
            Text(traffic.note).font(.caption).foregroundStyle(.secondary)
            if rows.isEmpty {
                Text(traffic.emptyMessage(retransmissionsOnly: retransmissionsOnly))
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                Table(rows) {
                    TableColumn("Process") { row in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(row.process).lineLimit(1)
                            if let state = row.socketState {
                                Text(state).font(.caption2).foregroundStyle(.secondary)
                            } else if let pid = row.pid {
                                Text("PID \(pid)").font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }.width(min: 150, ideal: 230)
                    TableColumn("Sent") { row in
                        trafficBytes(row.sent)
                    }.width(min: 80, ideal: 115)
                    TableColumn("Received") { row in
                        trafficBytes(row.received)
                    }.width(min: 80, ideal: 115)
                    TableColumn("TCP retransmitted") { row in
                        trafficBytes(row.retransmitted)
                    }.width(min: 130, ideal: 150)
                }
                .frame(height: min(345, max(120, CGFloat(rows.count) * 36 + 30)))
            }
            if traffic.retryCoverage == "unavailable" {
                Text("TCP retransmission counters were not available in this sample.")
                    .font(.caption).foregroundStyle(.secondary)
            } else if traffic.retryCoverage == "partial" {
                Text("Some processes have unreported TCP retransmission counters. Zero is shown only when measured.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let omitted = traffic.omitted, omitted > 0 {
                Text("\(omitted) additional process rows omitted from this bounded snapshot.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func trafficBytes(_ value: UInt64?) -> some View {
        Text(value.map { $0.formatted(.number) + " B" } ?? "—")
            .monospacedDigit()
            .foregroundStyle(value == nil ? Color.secondary : Color.primary)
            .accessibilityLabel(Text(value.map { "\($0) bytes" } ?? "Unavailable"))
    }

    @ViewBuilder
    private var currentDetails: some View {
        if let latest = readings.local {
            DisclosureGroup("Probe evidence") {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Sampled \(dateTime(latest.at))").font(.caption).foregroundStyle(.secondary)
                    if let combined = latest.probeEvidence {
                        activitySection(combined, empty: "")
                    } else {
                        ForEach(latest.sections.filter { ["routes", "probes"].contains($0.id) }) { section in
                            activitySection(section, empty: "")
                        }
                    }
                    ForEach(latest.sections.filter { ["dns", "sites", "ipv4-address"].contains($0.id) }) { section in
                        activitySection(section, empty: "")
                    }
                    if let previous = readings.priorChecks {
                        DisclosureGroup("Last external sample · \(dateTime(previous.at))") {
                            if let combined = monitor.watchReport?.probeEvidence {
                                activitySection(combined, empty: "")
                            } else {
                                evidenceRows(previous.section.rows)
                            }
                        }
                    }
                }
                .padding(.top, 8)
            }
        }
    }

    private func activitySection(_ section: EvidenceSection, empty: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(section.title).font(.headline)
            Text(section.note)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if section.rows.isEmpty, section.status != "unavailable", !empty.isEmpty {
                Text(empty).font(.callout).foregroundStyle(.secondary)
            }
            evidenceRows(Array(section.rows.prefix(6)))
            if section.rows.count > 6 {
                DisclosureGroup("Show \(section.rows.count - 6) more") {
                    evidenceRows(Array(section.rows.dropFirst(6)))
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func evidenceRows(_ rows: [EvidenceRow]) -> some View {
        ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
            HStack(alignment: .top, spacing: 8) {
                Text(row.label).fontWeight(.medium)
                    .frame(minWidth: 110, idealWidth: 170, maxWidth: 220, alignment: .leading)
                Text(row.value).foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .font(.callout)
            .textSelection(.enabled)
        }
    }

    private func comparison(_ title: String, rows: [EvidenceRow]?) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.callout.weight(.semibold))
            if let rows { evidenceRows(rows) }
            else { Text("No working sample available.").font(.callout).foregroundStyle(.secondary) }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    private func incidentTime(_ incident: Incident) -> some View {
        let observed = incident.kind == "reported" ? "Reported" : incident.dualIPv4 == true ? "First failed sample began" : "First observed"
        let first = "\(observed) \(dateTime(incident.at))"
        let uncertainty = incident.dualIPv4 == true ? " · Actual onset unknown" : ""
        let report = incident.reportedAt.map { " · Reported \(clockTime($0))" } ?? ""
        let recoveryLabel = incident.kind == "reported" ? "Recovery reported" : incident.dualIPv4 == true ? "IPv4 TCP restored" : "Signal restored"
        let recovered = incident.recovered.map { " · \(recoveryLabel) \(dateTime($0))" } ?? ""
        let latest = incident.recovered == nil ? (incident.lastAt.map { " · Last sampled " + dateTime($0) } ?? "") : ""
        return Text(first + uncertainty + report + recovered + latest).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
    }

    private func dateTime(_ date: Date) -> String {
        date.formatted(.dateTime.month(.abbreviated).day().hour().minute().second())
    }

    private func clockTime(_ date: Date) -> String {
        date.formatted(.dateTime.hour().minute().second())
    }
}
