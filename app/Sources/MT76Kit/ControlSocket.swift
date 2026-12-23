// SPDX-License-Identifier: GPL-3.0-or-later
import Darwin
import Foundation

public struct ControlError: Error, CustomStringConvertible, LocalizedError {
    public enum Reason: Sendable { case notRunning, noPermission, cancelled, other }

    public let description: String
    public let reason: Reason
    public var errorDescription: String? { description }

    init(_ description: String, _ reason: Reason = .other) {
        self.description = description
        self.reason = reason
    }
}

/// One connection to the daemon's control socket (wpa_supplicant's protocol:
/// text commands over Unix datagrams). Not thread safe.
final class ControlSocket {
    private let fd: Int32
    private let localPath: String
    private static var counter = 0
    private static let counterLock = NSLock()

    init(path: String) throws {
        Self.counterLock.lock()
        Self.counter += 1
        let serial = Self.counter
        Self.counterLock.unlock()

        // The daemon replies to this address, so it must be bound.
        localPath = (NSTemporaryDirectory() as NSString)
            .appendingPathComponent("mt76-\(getpid())-\(serial)")
        fd = socket(AF_UNIX, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw ControlError("cannot create a socket") }
        unlink(localPath)

        var size: Int32 = 1 << 18
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))

        do {
            try Self.withAddress(localPath) { address, length in
                guard Darwin.bind(fd, address, length) == 0 else {
                    throw ControlError("cannot bind \(localPath): \(Self.errorText())")
                }
            }
            // A daemon that runs as another user must be able to answer.
            chmod(localPath, 0o770)
            try Self.withAddress(path) { address, length in
                guard Darwin.connect(fd, address, length) == 0 else {
                    let denied = errno == EACCES || errno == EPERM
                    throw denied
                        ? ControlError("no permission to use \(path)", .noPermission)
                        : ControlError("the daemon is not running (\(path): \(Self.errorText()))",
                                       .notRunning)
                }
            }
        } catch {
            close(fd)
            unlink(localPath)
            throw error
        }
    }

    deinit {
        close(fd)
        unlink(localPath)
    }

    private static func errorText() -> String { String(cString: strerror(errno)) }

    private static func withAddress<T>(
        _ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) throws -> T
    ) throws -> T {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard bytes.count < capacity else {
            throw ControlError("socket path is too long: \(path)")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        return try withUnsafePointer(to: &address) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                try body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }

    private func receive(timeout: TimeInterval) -> String? {
        var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&poller, 1, Int32(max(0, timeout) * 1000)) > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: 65536)
        let count = recv(fd, &buffer, buffer.count, 0)
        guard count >= 0 else { return nil }
        return String(decoding: buffer[0..<count], as: UTF8.self)
    }

    /// Sends a command and returns the reply, skipping event messages.
    func request(_ command: String, timeout: TimeInterval = 5) throws -> String {
        let bytes = Array(command.utf8)
        guard send(fd, bytes, bytes.count, 0) == bytes.count else {
            throw ControlError("cannot reach the daemon: \(Self.errorText())")
        }
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            guard let reply = receive(timeout: deadline.timeIntervalSinceNow) else {
                throw ControlError("the daemon did not answer")
            }
            if !reply.hasPrefix("<") { return reply }
        }
    }

    /// For commands that answer OK.
    func command(_ command: String) throws {
        let reply = try request(command)
        guard reply.hasPrefix("OK") else {
            // Never echo the command: it may carry a password.
            let verb = command.split(separator: " ").first.map(String.init) ?? "?"
            throw ControlError("\(verb) failed")
        }
    }

    /// Subscribes this connection to events.
    func attach() throws { try command("ATTACH") }

    /// The next event without its priority prefix, or nil on timeout.
    func nextEvent(timeout: TimeInterval) -> String? {
        guard let message = receive(timeout: timeout) else { return nil }
        if message.hasPrefix("<"), let end = message.firstIndex(of: ">") {
            return String(message[message.index(after: end)...])
        }
        return message
    }
}
