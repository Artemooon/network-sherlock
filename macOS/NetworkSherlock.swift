import AppKit
import Foundation
import SwiftUI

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
        let stateKey = arguments.contains("-inventory") ? "neighbor_state" : "capture"
        guard let capture = object?[stateKey] else { return (report, Data()) }
        return (report, try JSONSerialization.data(withJSONObject: capture))
    }
}

@MainActor
final class Monitor: ObservableObject {
    @Published var allowProbes = true
    @Published private(set) var running = false
    @Published private(set) var sampleInFlight = false
    @Published private(set) var demo = false
    @Published private(set) var takingSnapshot = false
    @Published private(set) var markPending = false
    @Published private(set) var watchReport: Report?
    @Published private(set) var snapshotReport: Report?
    @Published private(set) var activityWonLatestTie = false
    @Published private(set) var watchError: String?
    @Published private(set) var snapshotError: String?

    private var watchTask: Task<Void, Never>?
    private var intervalWait: Task<Void, Never>?
    private var neighborState = Data()
    private var recoveryPending = false

    func start(demo: Bool, probes: Bool) {
        guard !running, !sampleInFlight else { return }
        self.demo = demo
        running = true
        markPending = false
        recoveryPending = false
        watchReport = nil
        watchError = nil
        watchTask = Task {
            let clock = ContinuousClock()
            var state = Data()
            var due = clock.now
            while !Task.isCancelled {
                if clock.now < due && !markPending {
                    let deadline = due
                    let wait = Task<Void, Never> {
                        _ = try? await clock.sleep(until: deadline, tolerance: .milliseconds(200))
                    }
                    intervalWait = wait
                    await wait.value
                    guard !Task.isCancelled else { return }
                    intervalWait = nil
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
                    sampleInFlight = true
                    defer { sampleInFlight = false }
                    let sample = Task.detached(priority: .userInitiated) {
                        try Task.checkCancellation()
                        return try Helper.run(request, state: input)
                    }
                    let (report, next) = try await withTaskCancellationHandler {
                        try await sample.value
                    } onCancel: {
                        sample.cancel()
                    }
                    guard !Task.isCancelled else { return }
                    activityWonLatestTie = false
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
            running = false
        }
    }

    func stop() {
        watchTask?.cancel()
        intervalWait?.cancel()
        watchTask = nil
        intervalWait = nil
        markPending = false
        running = false
    }

    func markDown() {
        guard running, !demo, watchReport?.capture?.active == nil else { return }
        recoveryPending = false
        markPending = true
        intervalWait?.cancel()
    }

    func markRecovered() {
        guard running, !demo, watchReport?.capture?.active?.kind == "reported" else { return }
        recoveryPending = true
        markPending = true
        intervalWait?.cancel()
    }

    func closeDemo() {
        guard !running else { return }
        demo = false
        watchReport = nil
        watchError = nil
    }

    func refreshInventory() {
        guard !takingSnapshot, !demo else { return }
        takingSnapshot = true
        snapshotError = nil
        Task {
            defer { takingSnapshot = false }
            do {
                let previous = neighborState
                let (report, next) = try await Task.detached(priority: .userInitiated) {
                    try Helper.run(["-inventory", "-neighbor-state"], state: previous)
                }.value
                activityWonLatestTie = true
                snapshotReport = report
                neighborState = next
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
                .frame(minWidth: 710, minHeight: 550)
                .onDisappear { monitor.stop() }
        }
        .defaultSize(width: 920, height: 760)
    }
}
