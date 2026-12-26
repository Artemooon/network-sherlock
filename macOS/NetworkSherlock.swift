import AppKit
import Foundation
import SwiftUI

@MainActor
final class Monitor: ObservableObject {
    @Published var allowProbes = true
    @Published var inspectWireGuard = false
    @Published var localGatewayCheck = false
    @Published var directDNSCheck = false
    @Published var directTCPCheck = false
    @Published var siteChecks = true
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
    private var inventoryTask: Task<Void, Never>?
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
        let inspect = !demo && inspectWireGuard
        let gateway = !demo && probes && localGatewayCheck
        let directDNS = !demo && probes && directDNSCheck
        let directTCP = !demo && probes && directTCPCheck
        let sites = !demo && probes && siteChecks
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
                if demo { arguments.append("-demo-vpn") }
                if probes { arguments.append("-probe") }
                if inspect { arguments.append("-inspect-wg") }
                if gateway { arguments.append("-local-gateway-check") }
                if directDNS { arguments.append("-direct-dns-check") }
                if directTCP { arguments.append("-direct-tcp-check") }
                if sites { arguments.append("-site-checks") }
                if mark { arguments.append(recovery ? "-mark-up" : "-mark-down") }
                let input = state
                let request = arguments
                due = clock.now.advanced(by: .seconds(demo ? 2 : 15))
                do {
                    sampleInFlight = true
                    defer { sampleInFlight = false }
                    let cancellation = HelperProcess()
                    let sample = Task.detached(priority: .userInitiated) {
                        try Task.checkCancellation()
                        return try Helper.run(request, state: input, cancellation: cancellation)
                    }
                    let (report, next) = try await withTaskCancellationHandler {
                        try await sample.value
                    } onCancel: {
                        cancellation.cancel()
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

    func close() {
        stop()
        inventoryTask?.cancel()
        inventoryTask = nil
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
        let inspect = inspectWireGuard
        inventoryTask = Task {
            defer { takingSnapshot = false }
            do {
                let previous = neighborState
                let arguments = ["-inventory", "-neighbor-state"] + (inspect ? ["-inspect-wg"] : [])
                let cancellation = HelperProcess()
                let sample = Task.detached(priority: .userInitiated) {
                    try Task.checkCancellation()
                    return try Helper.run(arguments, state: previous, cancellation: cancellation)
                }
                let (report, next) = try await withTaskCancellationHandler {
                    try await sample.value
                } onCancel: {
                    cancellation.cancel()
                    sample.cancel()
                }
                guard !Task.isCancelled else { return }
                activityWonLatestTie = true
                snapshotReport = report
                neighborState = next
            } catch {
                guard !Task.isCancelled else { return }
                snapshotError = error.localizedDescription
            }
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var onTerminate: (() -> Void)?
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ notification: Notification) {
        onTerminate?()
    }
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
                .onAppear {
                    delegate.onTerminate = { [weak monitor = monitor] in monitor?.close() }
                }
                .onDisappear { monitor.close() }
        }
        .defaultSize(width: 920, height: 760)
    }
}
