// SPDX-License-Identifier: GPL-3.0-or-later
import AppKit
import MT76Kit

struct Snapshot: Sendable {
    var status: Status
    var networks: [Network]
}

@MainActor
final class Model: ObservableObject {
    @Published private(set) var snapshot: Snapshot?   // nil while the daemon does not answer
    @Published private(set) var problem: ControlError.Reason?   // and why it does not
    @Published private(set) var busy: String?
    @Published private(set) var message: String?

    /// All daemon traffic happens here, so a slow answer never blocks the menu.
    private let queue = DispatchQueue(label: "mt76.client")
    private let quitting = Cancellation()
    private var refreshing = false

    init() {
        refresh()
        let timer = Timer(timeInterval: 3, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        RunLoop.main.add(timer, forMode: .common)
        // An unfinished connection attempt has to put the daemon back in order.
        let queue = queue, quitting = quitting
        NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification, object: nil, queue: nil) { _ in
            quitting.cancel()
            let done = DispatchSemaphore(value: 0)
            queue.async { done.signal() }
            _ = done.wait(timeout: .now() + 3)
        }
    }

    private typealias Reading = Result<Snapshot, Error>

    nonisolated private static func read() -> Reading {
        Reading {
            let client = try Client()
            return Snapshot(status: try client.status(), networks: try client.scanResults())
        }
    }

    private func show(_ reading: Reading) {
        switch reading {
        case .success(let snapshot):
            self.snapshot = snapshot
            problem = nil
        case .failure(let error):
            snapshot = nil
            problem = (error as? ControlError)?.reason ?? .other
        }
    }

    func refresh() {
        guard !refreshing, busy == nil else { return }
        refreshing = true
        queue.async {
            let reading = Self.read()
            Task { @MainActor in
                self.show(reading)
                self.refreshing = false
            }
        }
    }

    private func perform(_ label: String, _ work: @escaping @Sendable (Client) throws -> Void) {
        guard busy == nil else { return }
        busy = label
        message = nil
        let quitting = quitting
        queue.async {
            var failure: String?
            do {
                try work(try Client(cancellation: quitting))
            } catch {
                failure = "\(error)"
            }
            let reading = Self.read()
            let result = failure
            Task { @MainActor in
                self.show(reading)
                self.message = result
                self.busy = nil
            }
        }
    }

    func scan() {
        perform("Scanning…") { _ = try $0.scan() }
    }

    func connect(_ network: Network, password: String?) {
        perform("Connecting to \(network.name)…") {
            try $0.connect(ssid: network.ssid, password: password, security: network.security)
        }
    }

    func disconnect() {
        perform("Disconnecting…") { try $0.disconnect() }
    }

    func forget(_ ssid: Data) {
        perform("Forgetting…") { _ = try $0.forget(ssid: ssid) }
    }
}
