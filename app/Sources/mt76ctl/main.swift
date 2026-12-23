// SPDX-License-Identifier: GPL-3.0-or-later
import Darwin
import Foundation
import MT76Kit

let usage = """
usage: mt76ctl [--ctrl SOCKET] COMMAND

  status                 connection and adapter state
  scan                   list the networks in range
  connect NAME           join a network (asks for the password)
      --open             the network has no password: anyone can read along,
                         or put up another one with the same name
      --hidden           the network does not announce its name
      --wpa3             with --hidden: the network uses WPA3 only
      --password-stdin   read the password from standard input
  disconnect             leave the network
  reconnect              rejoin a saved network
  saved                  list saved networks
  forget NAME            remove a saved network
  stop                   stop the daemon
"""

func fail(_ message: String, code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code)
}

func pad(_ text: String, _ width: Int) -> String {
    text + String(repeating: " ", count: max(0, width - text.count))
}

/// Network names come from strangers: keep control characters off the terminal.
func printable(_ text: String) -> String {
    String(String.UnicodeScalarView(text.unicodeScalars.map {
        CharacterSet.controlCharacters.contains($0) ? "\u{FFFD}" : $0
    }))
}

func table(_ networks: [Network]) {
    guard !networks.isEmpty else { return print("no networks found") }
    print(pad("NAME", 33) + pad("SECURITY", 13) + pad("BAND", 9) + "SIGNAL")
    for network in networks {
        print(pad(printable(network.name), 33) + pad(network.security.rawValue, 13)
              + pad(network.band, 9) + "\(network.signal) dBm")
    }
}

/// Lets Ctrl-C and the like undo an unfinished connection before we exit.
func interruptible<T>(_ cancellation: Cancellation, _ work: () throws -> T) rethrows -> T {
    let sources = [SIGINT, SIGTERM, SIGHUP].map { number -> DispatchSourceSignal in
        signal(number, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
        source.setEventHandler { cancellation.cancel() }
        source.resume()
        return source
    }
    defer { sources.forEach { $0.cancel() } }
    return try work()
}

var arguments = Array(CommandLine.arguments.dropFirst())
var socketPath: String?
if arguments.first == "--ctrl" {
    guard arguments.count >= 2 else { fail(usage, code: 64) }
    socketPath = arguments[1]
    arguments.removeFirst(2)
}
guard let command = arguments.first else { fail(usage, code: 64) }
arguments.removeFirst()
if ["help", "-h", "--help"].contains(command) {
    print(usage)
    exit(0)
}
let flags = Set(arguments.filter { $0.hasPrefix("--") })
let names = arguments.filter { !$0.hasPrefix("--") }

do {
    let cancellation = Cancellation()
    let client = try Client(path: socketPath, cancellation: cancellation)
    switch command {
    case "status":
        let status = try client.status()
        print("state:    " + status.state)
        if status.connected {
            func text(_ value: Int?) -> String { value.map(String.init) ?? "?" }
            print("network:  " + printable(status.name ?? "?"))
            print("security: " + (status.keyManagement ?? "?"))
            print("channel:  \(text(status.frequency)) MHz, \(text(status.width)) MHz wide")
            print("signal:   \(text(status.signal)) dBm")
            print("rate:     tx \(status.transmitRate) Mbit/s, rx \(status.receiveRate) Mbit/s")
        }
        print("adapter:  " + (status.adapter ?? "?"))
        print("address:  " + (status.address ?? "?"))
        print("traffic:  \(status.packetsSent) sent, \(status.packetsReceived) received, "
              + "\(status.packetsFailed) failed")
        var backend = "network:  backend \(status.backend ?? "?")"
        if let interface = status.interface { backend += ", interface \(interface)" }
        if let test = status.linkTest { backend += ", \(test)" }
        print(backend)
    case "scan":
        table(try client.scan())
    case "connect":
        guard names.count == 1 else { fail(usage, code: 64) }
        let ssid = Data(names[0].utf8)
        let hidden = flags.contains("--hidden")
        let open = flags.contains("--open")
        var security: Security
        if hidden {
            security = open ? .open
                : flags.contains("--wpa3") ? .wpa3 : .wpa2wpa3
        } else {
            var found = try client.scanResults().filter { $0.ssid == ssid }
            if found.isEmpty { found = try client.scan().filter { $0.ssid == ssid } }
            let name = printable(names[0])
            guard let network = Security.safest(found) else {
                fail("no network named \(name) is in range (use --hidden if it is hidden)")
            }
            if open {
                guard found.contains(where: { $0.security == .open }) else {
                    fail("\(name) is not an open network")
                }
                security = .open
            } else if network.security == .open {
                fail("\(name) has no password: anyone can read along, or have put it up. "
                     + "To join it anyway, add --open")
            } else {
                security = network.security
            }
        }
        var password: String?
        if security.needsPassword {
            if flags.contains("--password-stdin") {
                password = readLine(strippingNewline: true)
            } else {
                guard let typed = getpass("Password for \(printable(names[0])): ") else {
                    fail("no password entered")
                }
                password = String(cString: typed)
            }
        }
        print("connecting to \(printable(names[0])) (\(security.rawValue))…")
        try interruptible(cancellation) {
            try client.connect(ssid: ssid, password: password, security: security,
                               hidden: hidden, progress: { print($0) })
        }
        print("connected")
    case "disconnect":
        try client.disconnect()
    case "reconnect":
        try client.reconnect()
    case "saved":
        for network in try client.savedNetworks() {
            print(printable(String(decoding: network.ssid, as: UTF8.self)))
        }
    case "forget":
        guard names.count == 1 else { fail(usage, code: 64) }
        if try !client.forget(ssid: Data(names[0].utf8)) { fail("not a saved network") }
    case "stop":
        try client.stopDaemon()
    default:
        fail(usage, code: 64)
    }
} catch let error as ControlError where error.reason == .cancelled {
    fail("mt76ctl: \(error)", code: 130)
} catch {
    fail("mt76ctl: \(error)")
}
