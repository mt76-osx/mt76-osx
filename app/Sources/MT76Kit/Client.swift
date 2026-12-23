// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

public enum Security: String, Sendable {
    case open = "Open"
    case wpa2 = "WPA2"
    case wpa3 = "WPA3"
    case wpa2wpa3 = "WPA2/WPA3"
    case unsupported = "Unsupported"

    public var needsPassword: Bool { self == .wpa2 || self == .wpa3 || self == .wpa2wpa3 }

    /// How hard the network is to impersonate. Transition mode counts as more
    /// than WPA2, since joining it that way still uses SAE where it can.
    private var strength: Int {
        switch self {
        case .unsupported: return 0
        case .open: return 1
        case .wpa2: return 2
        case .wpa2wpa3: return 3
        case .wpa3: return 4
        }
    }

    /// Which of several networks with the same name to trust. Anyone can put
    /// up a weaker one with a stronger signal.
    public static func safest(_ networks: [Network]) -> Network? {
        networks.max { ($0.security.strength, $0.signal) < ($1.security.strength, $1.signal) }
    }

    /// From the bracketed flags of a scan result.
    init(flags: String) {
        let sae = flags.contains("SAE")
        // "FT/PSK" alone would need fast-transition support.
        let psk = flags.range(of: #"[\[+-]PSK(-SHA256)?"#, options: .regularExpression) != nil
        if sae && psk {
            self = .wpa2wpa3
        } else if sae {
            self = .wpa3
        } else if psk {
            self = .wpa2
        } else if flags.contains("WPA") || flags.contains("RSN") || flags.contains("WEP") {
            self = .unsupported   // Enterprise, OWE, WEP, ...
        } else {
            self = .open
        }
    }
}

public struct Network: Identifiable, Sendable, Equatable {
    public let ssid: Data
    public let bssid: String
    public let frequency: Int
    public let signal: Int
    public let security: Security

    public var id: String { ssid.map { String(format: "%02x", $0) }.joined() + security.rawValue }
    public var name: String { String(decoding: ssid, as: UTF8.self) }
    public var band: String { frequency < 3000 ? "2.4 GHz" : "5 GHz" }
}

/// Reverses wpa_supplicant's printf_encode() of an SSID.
public func decodeSSID(_ text: Substring) -> Data {
    var out = Data()
    var bytes = Array(text.utf8)[...]
    while let byte = bytes.popFirst() {
        guard byte == UInt8(ascii: "\\"), let next = bytes.popFirst() else {
            out.append(byte)
            continue
        }
        switch next {
        case UInt8(ascii: "n"): out.append(10)
        case UInt8(ascii: "r"): out.append(13)
        case UInt8(ascii: "t"): out.append(9)
        case UInt8(ascii: "e"): out.append(27)
        case UInt8(ascii: "x"):
            let digits = String(decoding: bytes.prefix(2), as: UTF8.self)
            if digits.count == 2, let value = UInt8(digits, radix: 16) {
                out.append(value)
                bytes = bytes.dropFirst(2)
            }
        default: out.append(next)   // backslash and quote
        }
    }
    return out
}

func keyValues(_ text: String) -> [String: String] {
    var result: [String: String] = [:]
    for line in text.split(separator: "\n") {
        guard let equals = line.firstIndex(of: "=") else { continue }
        result[String(line[..<equals])] = String(line[line.index(after: equals)...])
    }
    return result
}

public struct SavedNetwork: Sendable {
    let id: Int
    public let ssid: Data
}

/// What the daemon says about the connection and the adapter.
public struct Status: Sendable {
    private let station: [String: String]
    private let driver: [String: String]

    init(station: [String: String], driver: [String: String]) {
        self.station = station
        self.driver = driver
    }

    public var state: String { station["wpa_state"] ?? "?" }
    public var connected: Bool { state == "COMPLETED" }
    public var ssid: Data? { station["ssid"].map { decodeSSID($0[...]) } }
    public var name: String? { ssid.map { String(decoding: $0, as: UTF8.self) } }
    public var keyManagement: String? { station["key_mgmt"] }

    private func number(_ key: String) -> Int? { driver[key].flatMap { Int($0) } }

    /// MHz.
    public var frequency: Int? { number("freq") }
    /// MHz.
    public var width: Int? { number("width") }
    /// dBm.
    public var signal: Int? { number("signal") }
    /// Mbit/s.
    public var transmitRate: Int { (number("tx_kbps") ?? 0) / 1000 }
    /// Mbit/s.
    public var receiveRate: Int { (number("rx_kbps") ?? 0) / 1000 }
    public var packetsSent: Int { number("tx_packets") ?? 0 }
    public var packetsReceived: Int { number("rx_packets") ?? 0 }
    public var packetsFailed: Int { number("tx_failed") ?? 0 }
    public var adapter: String? { driver["adapter"] }
    public var address: String? { driver["mac"] }
    /// Where Ethernet frames go: feth, dext, test or none.
    public var backend: String? { driver["netif"] }
    /// The macOS network interface, if the backend makes one.
    public var interface: String? { driver["ifname"] }
    /// The progress of the test backend's link test.
    public var linkTest: String? {
        driver["test_phase"].map { "\($0), ping \(driver["test_ping"] ?? "0/0")" }
    }
}

/// Where scripts/mt76-up.sh puts the control socket, as root and not.
private func socketCandidates() -> [String] {
    var paths: [String] = []
    if let env = ProcessInfo.processInfo.environment["MT76_CTRL"] { paths.append(env) }
    paths.append("/var/run/mt76/mt76")
    paths.append(NSHomeDirectory() + "/Library/Application Support/MT76/ctrl/mt76")
    return paths
}

/// Stops a scan or a connection attempt from another thread. The operation
/// undoes what it changed in the daemon, then throws.
public final class Cancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    public init() {}

    public func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }

    func check() throws {
        lock.lock()
        defer { lock.unlock() }
        if cancelled { throw ControlError("interrupted", .cancelled) }
    }
}

/// The operations the command line tool and the menu bar app share.
public final class Client {
    private let path: String
    private let control: ControlSocket
    private let cancellation: Cancellation

    public init(path: String? = nil, cancellation: Cancellation = Cancellation()) throws {
        self.cancellation = cancellation
        // Without a path, the first socket that answers: one left behind by
        // a daemon that ran as root must not hide one running now.
        var problem: ControlError?
        for candidate in path.map({ [$0] }) ?? socketCandidates() {
            do {
                control = try Client.open(candidate)
                self.path = candidate
                return
            } catch let error as ControlError {
                // "Not running" is only true if no other reason turns up.
                if problem == nil || problem?.reason == .notRunning { problem = error }
            }
        }
        if path == nil, problem?.reason == .notRunning {
            throw ControlError("the daemon is not running", .notRunning)
        }
        throw problem ?? ControlError("the daemon is not running", .notRunning)
    }

    private static func open(_ path: String) throws -> ControlSocket {
        let control = try ControlSocket(path: path)
        guard try control.request("PING", timeout: 2).hasPrefix("PONG") else {
            throw ControlError("unexpected answer from \(path)")
        }
        return control
    }

    public func status() throws -> Status {
        Status(station: keyValues(try control.request("STATUS")),
               driver: keyValues(try control.request("STATUS-DRIVER")))
    }

    /// The next event before the deadline, or nil. Notices a cancellation soon.
    private func nextEvent(_ events: ControlSocket, before deadline: Date) throws -> String? {
        while deadline.timeIntervalSinceNow > 0 {
            try cancellation.check()
            if let event = events.nextEvent(timeout: min(0.2, deadline.timeIntervalSinceNow)) {
                return event
            }
        }
        return nil
    }

    /// Networks seen so far, strongest first, one entry per name and security.
    public func scanResults() throws -> [Network] {
        var best: [String: Network] = [:]
        for line in try control.request("SCAN_RESULTS").split(separator: "\n").dropFirst() {
            let fields = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard fields.count >= 5, let frequency = Int(fields[1]),
                  let signal = Int(fields[2]) else { continue }
            let ssid = decodeSSID(fields[4])
            if ssid.allSatisfy({ $0 == 0 }) { continue }
            let network = Network(ssid: ssid, bssid: String(fields[0]), frequency: frequency,
                                  signal: signal, security: Security(flags: String(fields[3])))
            if best[network.id].map({ $0.signal < signal }) ?? true {
                best[network.id] = network
            }
        }
        return best.values.sorted { $0.signal > $1.signal }
    }

    /// Scans and waits for the results.
    public func scan(timeout: TimeInterval = 15) throws -> [Network] {
        let events = try ControlSocket(path: path)
        try events.attach()
        let reply = try control.request("SCAN")
        guard reply.hasPrefix("OK") || reply.hasPrefix("FAIL-BUSY") else {
            throw ControlError("the daemon refused to scan")
        }
        defer { _ = try? events.request("DETACH", timeout: 1) }
        let deadline = Date().addingTimeInterval(timeout)
        while let event = try nextEvent(events, before: deadline) {
            if event.hasPrefix("CTRL-EVENT-SCAN-RESULTS") { break }
        }
        return try scanResults()
    }

    public func savedNetworks() throws -> [SavedNetwork] {
        try control.request("LIST_NETWORKS").split(separator: "\n").dropFirst().compactMap {
            let fields = $0.split(separator: "\t", omittingEmptySubsequences: false)
            guard fields.count >= 2, let id = Int(fields[0]) else { return nil }
            return SavedNetwork(id: id, ssid: decodeSSID(fields[1]))
        }
    }

    public func forget(ssid: Data) throws -> Bool {
        let matching = try savedNetworks().filter { $0.ssid == ssid }
        try remove(matching)
        if !matching.isEmpty { save() }
        return !matching.isEmpty
    }

    private func hasPassword(_ network: SavedNetwork) throws -> Bool {
        try control.request("GET_NETWORK \(network.id) key_mgmt")
            .trimmingCharacters(in: .whitespacesAndNewlines) != "NONE"
    }

    private func remove(_ networks: [SavedNetwork]) throws {
        for network in networks {
            try control.command("REMOVE_NETWORK \(network.id)")
        }
    }

    /// Trying one network disables the others. Whatever interrupted that, they
    /// must never be saved that way.
    private func enableAll() { _ = try? control.request("ENABLE_NETWORK all") }

    private func save() {
        enableAll()
        _ = try? control.request("SAVE_CONFIG")
    }

    public func disconnect() throws { try control.command("DISCONNECT") }

    public func reconnect() throws {
        enableAll()
        try control.command("RECONNECT")
    }

    public func stopDaemon() throws { try control.command("TERMINATE") }

    private static func isRawKey(_ password: String) -> Bool {
        password.utf8.count == 64 && password.allSatisfy(\.isHexDigit)
    }

    /// Why this cannot be a Wi-Fi password, or nil if it can.
    public static func problem(withPassword password: String) -> String? {
        if password.contains(where: \.isNewline) { return "the password contains a line break" }
        // The standard counts bytes, not characters.
        if (8...63).contains(password.utf8.count) || isRawKey(password) { return nil }
        return "a Wi-Fi password has 8 to 63 characters"
    }

    private func configure(_ id: Int, ssid: Data, password: String?,
                           security: Security, hidden: Bool) throws {
        func set(_ field: String, _ value: String) throws {
            try control.command("SET_NETWORK \(id) \(field) \(value)")
        }
        try set("ssid", ssid.map { String(format: "%02x", $0) }.joined())
        if hidden { try set("scan_ssid", "1") }
        if security == .open {
            try set("key_mgmt", "NONE")
            return
        }
        guard let password else { throw ControlError("this network needs a password") }
        switch security {
        case .wpa3:
            try set("key_mgmt", "SAE")
            try set("ieee80211w", "2")
        case .wpa2wpa3:
            try set("key_mgmt", "SAE WPA-PSK-SHA256 WPA-PSK")
            try set("ieee80211w", "1")
        default:
            try set("key_mgmt", "WPA-PSK-SHA256 WPA-PSK")
            try set("ieee80211w", "1")
        }
        try set("proto", "RSN WPA")
        try set("pairwise", "CCMP")
        try set("psk", Self.isRawKey(password) ? password : "\"\(password)\"")
    }

    /// Joins a network and waits until it works or clearly will not. Only if
    /// it works is the network saved, in place of what was saved under its name.
    public func connect(ssid: Data, password: String?, security: Security,
                        hidden: Bool = false, timeout: TimeInterval = 30,
                        progress: (String) -> Void = { _ in }) throws {
        guard security != .unsupported else {
            throw ControlError("this kind of network security is not supported")
        }
        guard (1...32).contains(ssid.count) else {
            throw ControlError("a network name has 1 to 32 bytes")
        }
        if security.needsPassword {
            guard let password else { throw ControlError("this network needs a password") }
            if let problem = Self.problem(withPassword: password) { throw ControlError(problem) }
        }
        let previous = try savedNetworks().filter { $0.ssid == ssid }
        // Anyone can put up an open network with this name. Joining it must
        // not replace the one with a password.
        if security == .open, try previous.contains(where: hasPassword) {
            throw ControlError("this network has no password, but the one saved under its name "
                + "has: someone else may have put it up. To join it anyway, forget the saved one")
        }
        guard let id = Int(try control.request("ADD_NETWORK")
            .trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw ControlError("the daemon cannot add a network")
        }
        var keep = false
        defer {
            if !keep { _ = try? control.request("REMOVE_NETWORK \(id)") }
            // SELECT_NETWORK disabled the other saved networks.
            enableAll()
        }
        // Accept both ways of deriving the SAE password element.
        try control.command("SET sae_pwe 2")
        try configure(id, ssid: ssid, password: password, security: security, hidden: hidden)

        let events = try ControlSocket(path: path)
        try events.attach()
        defer { _ = try? events.request("DETACH", timeout: 1) }
        try control.command("SELECT_NETWORK \(id)")

        let deadline = Date().addingTimeInterval(timeout)
        var rejections = 0
        while let event = try nextEvent(events, before: deadline) {
            if event.hasPrefix("CTRL-EVENT-CONNECTED") {
                keep = true
                try remove(previous)
                save()
                return
            }
            if event.contains("reason=WRONG_KEY") {
                throw ControlError("wrong password")
            }
            // SAE verifies the password in its second exchange.
            if event.hasPrefix("CTRL-EVENT-AUTH-REJECT")
                && event.contains("auth_type=3 auth_transaction=2") {
                throw ControlError("wrong password")
            }
            if event.hasPrefix("CTRL-EVENT-ASSOC-REJECT")
                || event.hasPrefix("CTRL-EVENT-AUTH-REJECT") {
                rejections += 1
                if rejections >= 3 {
                    throw ControlError("the access point rejected the connection"
                        + (security == .open ? "" : " (check the password)"))
                }
                progress("rejected, trying again")
            }
            if event.hasPrefix("CTRL-EVENT-NETWORK-NOT-FOUND") {
                progress("looking for the network")
            }
        }
        throw ControlError("timed out while connecting")
    }
}
