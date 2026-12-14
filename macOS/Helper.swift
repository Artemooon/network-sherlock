import Foundation
#if canImport(Darwin)
import Darwin
#endif

// A one-shot process handle owned by the sampling worker. Cancellation only
// signals the child; the worker remains the sole owner of its input/output
// streams. The lock spans launch so Stop cannot miss a newly launched child.
final class HelperProcess: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var child: Process?

    func launch(_ process: Process) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !cancelled else { throw CancellationError() }
        try process.run()
        child = process
    }

    func check() throws {
        lock.lock()
        defer { lock.unlock() }
        if cancelled { throw CancellationError() }
    }

    func cancel() {
        lock.lock()
        defer { lock.unlock() }
        guard !cancelled else { return }
        cancelled = true
        if let child, child.isRunning {
            child.terminate()
        }
    }

    func finish(_ process: Process) {
        lock.lock()
        let running = process.isRunning
        if running && !cancelled {
            process.terminate()
        }
        child = nil
        lock.unlock()
        if running {
            process.waitUntilExit()
        }
    }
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

    static func run(_ arguments: [String], state: Data = Data(),
                    cancellation: HelperProcess) throws -> (Report, Data) {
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
        #if canImport(Darwin)
        // The helper can exit while session state is being written. Make
        // a broken pipe a write error rather than a signal to the GUI.
        guard Darwin.fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
            throw Failure.failed
        }
        #endif
        try cancellation.launch(process)
        defer {
            try? input.fileHandleForWriting.close()
            cancellation.finish(process)
        }
        try cancellation.check()
        try input.fileHandleForWriting.write(contentsOf: state)
        try input.fileHandleForWriting.close()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        try cancellation.check()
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
