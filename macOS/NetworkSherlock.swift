import AppKit
import Foundation
import SwiftUI

struct Report: Decodable {
    let version: Int
    let mode: String
    let at: Date
    let findings: [Finding]
    let sections: [EvidenceSection]
    let capture: Capture?
    let demoComplete: Bool?

    enum CodingKeys: String, CodingKey {
        case version, mode, at, findings, sections, capture
        case demoComplete = "demo_complete"
    }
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
    let timeline: [Event]?
}

struct Incident: Decodable {
    let at: Date
    let recovered: Date?
    let kind: String
    let before: [EvidenceRow]?
    let first: [EvidenceRow]?
    let title: String
    let evidence: [String]
    let causes: String
}

struct Event: Decodable {
    let at: Date
    let title: String
}

enum Helper {
    enum Failure: LocalizedError {
        case missing, failed, invalid

        var errorDescription: String? {
            switch self {
            case .missing: return "The diagnostics helper is missing from the app bundle."
            case .failed: return "The diagnostics helper exited before producing a sample."
            case .invalid: return "The diagnostics helper returned an incompatible sample."
            }
        }
    }

    static func run(_ arguments: [String], state: Data = Data()) throws -> (Report, Data) {
        guard let executable = Bundle.main.url(forAuxiliaryExecutable: "network-sherlock") else {
            throw Failure.missing
        }
        let process = Process()
        let input = Pipe()
        let output = Pipe()
        process.executableURL = executable
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        defer {
            if process.isRunning {
                process.terminate()
            }
        }
        try input.fileHandleForWriting.write(contentsOf: state)
        try input.fileHandleForWriting.close()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw Failure.failed }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let report = try? decoder.decode(Report.self, from: data), report.version == 1 else {
            throw Failure.invalid
        }
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        guard let capture = object?["capture"] else { return (report, Data()) }
        return (report, try JSONSerialization.data(withJSONObject: capture))
    }
}

@MainActor
final class Monitor: ObservableObject {
    @Published var allowProbes = false
    @Published private(set) var running = false
    @Published private(set) var demo = false
    @Published private(set) var takingSnapshot = false
    @Published private(set) var markPending = false
    @Published private(set) var watchReport: Report?
    @Published private(set) var snapshotReport: Report?
    @Published private(set) var watchError: String?
    @Published private(set) var snapshotError: String?
    @Published private(set) var ended = false

    private var watchTask: Task<Void, Never>?
    private var recoveryPending = false

    func start(demo: Bool, probes: Bool) {
        guard !running else { return }
        self.demo = demo
        running = true
        ended = false
        markPending = false
        recoveryPending = false
        watchReport = nil
        watchError = nil
        watchTask = Task {
            let clock = ContinuousClock()
            let end = clock.now.advanced(by: .seconds(3600))
            var state = Data()
            var due = clock.now
            while !Task.isCancelled, clock.now < end {
                if clock.now < due && !markPending {
                    try? await Task.sleep(for: .milliseconds(200))
                    continue
                }
                let mark = markPending
                let recovery = recoveryPending
                var arguments = ["-watch"]
                if demo { arguments.append("-demo") }
                if probes { arguments.append("-probe") }
                if mark { arguments.append(recovery ? "-mark-up" : "-mark-down") }
                let input = state
                let request = arguments
                due = clock.now.advanced(by: .seconds(demo ? 2 : 15))
                do {
                    let (report, next) = try await Task.detached(priority: .userInitiated) {
                        try Helper.run(request, state: input)
                    }.value
                    guard !Task.isCancelled else { return }
                    watchReport = report
                    watchError = nil
                    if mark { markPending = false }
                    state = next
                    if report.demoComplete == true { break }
                } catch {
                    guard !Task.isCancelled else { return }
                    watchError = error.localizedDescription
                    // A failed helper call does not replace the last sample or establish recovery.
                    if mark { markPending = false }
                    try? await Task.sleep(for: .seconds(2))
                }
            }
            guard !Task.isCancelled else { return }
            ended = true
            running = false
        }
    }

    func stop() {
        watchTask?.cancel()
        watchTask = nil
        markPending = false
        running = false
        ended = true
    }

    func markDown() {
        guard running, !demo, watchReport?.capture?.active == nil else { return }
        recoveryPending = false
        markPending = true
    }

    func markRecovered() {
        guard running, !demo, watchReport?.capture?.active?.kind == "reported" else { return }
        recoveryPending = true
        markPending = true
    }

    func refreshInventory() {
        guard !takingSnapshot else { return }
        takingSnapshot = true
        snapshotError = nil
        Task {
            defer { takingSnapshot = false }
            do {
                let (report, _) = try await Task.detached(priority: .userInitiated) {
                    try Helper.run(["-inventory"])
                }.value
                snapshotReport = report
            } catch {
                snapshotError = error.localizedDescription
            }
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
@MainActor
struct NetworkSherlockApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var monitor = Monitor()

    var body: some Scene {
        Window("Network Sherlock", id: "main") {
            Workbench(monitor: monitor)
                .frame(minWidth: 760, minHeight: 570)
                .onDisappear { monitor.stop() }
        }
        .defaultSize(width: 950, height: 720)
    }
}

struct Workbench: View {
    @ObservedObject var monitor: Monitor
    @State private var selected: Panel = .watch
    @State private var showConsent = false

    enum Panel: String, CaseIterable {
        case watch = "Outage watch"
        case inventory = "Network snapshot"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 14) {
                Image(systemName: "waveform.path")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 39, height: 39)
                    .background(Color.accentColor.opacity(0.10), in: RoundedRectangle(cornerRadius: 11))
                    .accessibilityHidden(true)
                Text("Network Sherlock").font(.title2.weight(.semibold))
                Spacer()
                Picker("View", selection: $selected) {
                    ForEach(Panel.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
            }
            .padding(.horizontal, 26)
            .padding(.vertical, 18)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if selected == .watch { watchPanel } else { inventoryPanel }
                }
                .frame(maxWidth: 1050, alignment: .leading)
                .padding(26)
                .frame(maxWidth: .infinity)
            }
        }
        .confirmationDialog("Send repeated connectivity checks?", isPresented: $showConsent, titleVisibility: .visible) {
            Button("Start Watching with Checks") { monitor.start(demo: false, probes: true) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Every 15 seconds, connect to Cloudflare at 1.1.1.1:443 and [2606:4700:4700::1111]:443, and Google at 8.8.8.8:443. The Mac will also look up one.one.one.one using its configured resolver. TCP checks open and close a connection without sending application data.")
        }
    }

    private var watchPanel: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Find where connectivity drops").font(.system(size: 30, weight: .semibold))
            Text("Start watching while the connection works. Use the apps that usually trigger the interruption, then select Mark Internet Down if it happens. Compare the working sample with the first signs of failure.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                if monitor.running {
                    Button(monitor.demo ? "Stop Replay" : "Stop Watching") { monitor.stop() }
                    if !monitor.demo {
                        if monitor.watchReport?.capture?.active?.kind == "reported" {
                            Button(monitor.markPending ? "Mark Queued" : "Mark Recovered") { monitor.markRecovered() }
                                .disabled(monitor.markPending)
                        } else {
                            Button(monitor.markPending ? "Mark Queued" : "Mark Internet Down") { monitor.markDown() }
                                .disabled(monitor.markPending || monitor.watchReport?.capture?.active != nil)
                        }
                    }
                } else {
                    Button("Start Watching") {
                        if monitor.allowProbes {
                            showConsent = true
                        } else {
                            monitor.start(demo: false, probes: false)
                        }
                    }.buttonStyle(.borderedProminent)
                    Button("Replay Synthetic Demo") { monitor.start(demo: true, probes: false) }
                }
                Spacer()
                if monitor.running {
                    ProgressView().controlSize(.small).accessibilityLabel("Sampling")
                }
            }
            Toggle("Allow external connectivity checks", isOn: $monitor.allowProbes)
                .disabled(monitor.running)
            Text("Live capture samples every 15 seconds for up to one hour while Network Sherlock is open. Local samples inspect links, routes and resolver settings. External checks add reachability, latency and a DNS signal.")
                .font(.caption)
                .foregroundStyle(.secondary)
            if monitor.demo && (monitor.running || monitor.watchReport != nil) {
                Label("Synthetic demo · no network activity", systemImage: "play.rectangle")
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
            }
            if let error = monitor.watchError {
                Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.orange)
            }
            if let report = monitor.watchReport {
                watchResults(report)
            }
        }
    }

    @ViewBuilder
    private func watchResults(_ report: Report) -> some View {
        if let capture = report.capture {
            HStack {
                Text("\(capture.count) samples · Latest \(time(report.at))")
                Spacer()
                if monitor.ended {
                    Text(report.demoComplete == true ? "Replay finished" : "Capture ended")
                }
            }
            .font(.caption.monospacedDigit())
            .foregroundStyle(.secondary)
            if let finding = report.findings.first {
                findingCard(finding)
            }
            if let incident = capture.active ?? capture.recent?.last {
                incidentCard(incident)
            }
            if let events = capture.timeline, !events.isEmpty {
                DisclosureGroup("Capture timeline") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(Array(events.reversed().enumerated()), id: \.offset) { _, event in
                            LabeledContent(time(event.at), value: event.title)
                                .font(.callout)
                        }
                    }.padding(.top, 10)
                }.padding(14).background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))
            }
            if let recent = capture.recent, !recent.isEmpty, capture.active != nil || recent.count > 1 {
                DisclosureGroup("Previous interruptions") {
                    ForEach(Array(recent.reversed().enumerated()), id: \.offset) { _, incident in
                        incidentCard(incident)
                    }
                }.padding(14)
            }
            evidence(report, heading: "Latest sample")
        }
    }

    @ViewBuilder
    private var inventoryPanel: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Network snapshot").font(.system(size: 30, weight: .semibold))
            Text("Read current routes, resolver settings, visible process connections and passive neighbor caches. A snapshot makes no external connections.")
                .foregroundStyle(.secondary)
            HStack {
                Button("Refresh Snapshot") { monitor.refreshInventory() }
                    .buttonStyle(.borderedProminent)
                    .disabled(monitor.takingSnapshot)
                if monitor.takingSnapshot { ProgressView().controlSize(.small) }
            }
            if let error = monitor.snapshotError {
                Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.orange)
            }
            if let report = monitor.snapshotReport {
                Text("Captured \(time(report.at))").font(.caption).foregroundStyle(.secondary)
                evidence(report, heading: "Snapshot details")
            }
        }
    }

    private func findingCard(_ finding: Finding) -> some View {
        let warning = finding.level == "warning"
        return HStack(alignment: .top, spacing: 12) {
            Image(systemName: warning ? "exclamationmark.circle" : "waveform.path")
                .font(.title3)
                .foregroundStyle(warning ? Color.orange : Color.accentColor)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text(finding.title).font(.headline)
                Text(finding.detail).foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(14)
        .background((warning ? Color.orange : Color.accentColor).opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
    }

    private func incidentCard(_ incident: Incident) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("First-failure evidence").font(.headline)
            Text(incident.title).font(.title3.weight(.medium))
            if let recovered = incident.recovered {
                Text("First observed \(time(incident.at)) · Recovered \(time(recovered))")
                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            } else {
                Text("First observed \(time(incident.at))")
                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            }
            ForEach(Array(incident.evidence.enumerated()), id: \.offset) { _, item in
                Label(item, systemImage: "smallcircle.filled.circle")
                    .font(.callout)
            }
            Text(incident.causes).foregroundStyle(.secondary)
            DisclosureGroup("Compare working and first-failure samples") {
                HStack(alignment: .top, spacing: 20) {
                    comparison("Working sample", incident.before)
                    comparison("First-failure sample", incident.first)
                }.padding(.top, 8)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))
    }

    private func comparison(_ title: String, _ rows: [EvidenceRow]?) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.callout.weight(.medium))
            if let rows {
                ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(row.label).foregroundStyle(.secondary)
                        Text(row.value)
                    }
                    .font(.system(.caption, design: .monospaced))
                }
            } else {
                Text("Sample unavailable.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func evidence(_ report: Report, heading: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(heading).font(.headline)
            ForEach(report.sections) { section in
                DisclosureGroup {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(section.note).foregroundStyle(.secondary)
                        if section.rows.isEmpty && section.status == "available" {
                            Text("No entries observed.").foregroundStyle(.secondary)
                        }
                        LazyVStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(section.rows.enumerated()), id: \.offset) { _, row in
                                HStack(alignment: .top, spacing: 14) {
                                    Text(row.label).frame(minWidth: 190, alignment: .leading)
                                    Text(row.value).textSelection(.enabled)
                                    Spacer(minLength: 0)
                                }
                                .font(.system(.caption, design: .monospaced))
                            }
                        }
                    }.padding(.top, 10)
                } label: {
                    HStack {
                        Text(section.title)
                        Spacer()
                        if section.status != "available" {
                            Text(section.status.capitalized).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }.padding(12).background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    private func time(_ date: Date) -> String {
        date.formatted(.dateTime.hour().minute().second())
    }
}
