// SPDX-License-Identifier: GPL-3.0-or-later
import MT76Kit
import SwiftUI

@main
struct MT76BarApp: App {
    @StateObject private var model = Model()
    @StateObject private var updater = Updater()
    @StateObject private var service = ServiceInstaller()

    var body: some Scene {
        MenuBarExtra {
            Panel(model: model, updater: updater, service: service)
        } label: {
            Image(systemName: model.snapshot?.status.connected == true ? "wifi.circle.fill"
                  : model.snapshot == nil ? "wifi.slash" : "wifi.circle")
        }
        .menuBarExtraStyle(.window)
    }
}

struct Panel: View {
    @ObservedObject var model: Model
    @ObservedObject var updater: Updater
    @ObservedObject var service: ServiceInstaller
    @StateObject private var installer = DriverInstaller()
    @State private var selected: Network.ID?
    @State private var password = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            header
            Divider()
            if let snapshot = model.snapshot {
                networks(snapshot)
            } else {
                Text(notRunning)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            serviceControls
            if let busy = model.busy {
                HStack {
                    ProgressView().controlSize(.small)
                    Text(busy)
                }
            }
            if let message = model.message {
                Text(message).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let status = installer.status {
                Text(status).font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            HStack {
                if DriverInstaller.identifier != nil {
                    Button("Install Driver") { installer.install() }
                }
                Button("Scan") { model.scan() }
                    .disabled(model.snapshot == nil || model.busy != nil)
                Spacer()
                if Updater.available {
                    Button("Updates…") { updater.check() }
                        .disabled(!updater.canCheck)
                        .help("Check for a new version of MT76")
                }
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding(12)
        .frame(width: 320)
        .onAppear {
            model.refresh()
            service.refresh()
        }
    }

    /// Why there is nothing to show.
    private var notRunning: String {
        if model.problem == .noPermission {
            return "Only administrators can control the USB Wi-Fi driver on this Mac."
        }
        switch service.state {
        case .unavailable:
            return "The MT76 daemon is not running.\nStart it with scripts/mt76-up.sh."
        case .notInstalled:
            return "The USB Wi-Fi driver is not installed yet."
        case .stopped:
            return "The USB Wi-Fi driver is installed but not running."
        case .outdated, .current:
            return service.adapterFailing
                ? "The USB Wi-Fi adapter does not respond. Unplug it and plug it back in."
                : "Waiting for the adapter. Plug in your MT7612U or MT76x2U USB Wi-Fi adapter."
        }
    }

    @ViewBuilder private var serviceControls: some View {
        switch service.state {
        case .notInstalled, .outdated, .stopped:
            VStack(alignment: .leading, spacing: 4) {
                if case .outdated(let installed) = service.state {
                    Text("Driver \(installed) is installed; this app brings \(service.version).")
                        .font(.caption)
                }
                HStack {
                    Button(serviceAction) {
                        service.install()
                    }
                    .disabled(service.working)
                    if service.working { ProgressView().controlSize(.small) }
                }
                if let message = service.message {
                    Text(message).font(.caption).foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        case .unavailable, .current:
            // A failure that still left the files in place.
            if let message = service.message {
                Text(message).font(.caption).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var serviceAction: String {
        switch service.state {
        case .notInstalled: return "Install Driver…"
        case .stopped: return "Start Driver…"
        default: return "Update Driver…"
        }
    }

    @ViewBuilder private var header: some View {
        if let status = model.snapshot?.status, status.connected {
            HStack(alignment: .top) {
                VStack(alignment: .leading) {
                    Text(status.name ?? "Connected").font(.headline)
                    Text(detail(status)).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Disconnect") { model.disconnect() }.disabled(model.busy != nil)
            }
        } else {
            VStack(alignment: .leading) {
                Text("USB Wi-Fi").font(.headline)
                Text(model.snapshot == nil ? "Not available" : "Not connected")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func detail(_ status: Status) -> String {
        var parts: [String] = []
        if let frequency = status.frequency { parts.append("\(frequency) MHz") }
        if let signal = status.signal { parts.append("\(signal) dBm") }
        if status.transmitRate > 0 { parts.append("\(status.transmitRate) Mbit/s") }
        if let interface = status.interface { parts.append(interface) }
        return parts.joined(separator: " · ")
    }

    private func networks(_ snapshot: Snapshot) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                if snapshot.networks.isEmpty {
                    Text("No networks found yet").foregroundStyle(.secondary)
                }
                ForEach(snapshot.networks) { network in
                    row(network, current: snapshot.status.connected
                        && snapshot.status.ssid == network.ssid)
                }
            }
        }
        // Room for the rows and an open password field, then scroll.
        .frame(height: min(280, CGFloat(max(1, snapshot.networks.count)) * 24
                           + (selected == nil ? 6 : 38)))
    }

    private func row(_ network: Network, current: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Button {
                choose(network)
            } label: {
                HStack {
                    Image(systemName: current ? "checkmark" : "wifi",
                          variableValue: strength(network.signal))
                        .frame(width: 18)
                    Text(network.name).lineLimit(1)
                    Spacer()
                    Text(network.band).font(.caption).foregroundStyle(.secondary)
                    Image(systemName: network.security == .open ? "lock.open" : "lock.fill")
                        .font(.caption)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .padding(.vertical, 3)
            .disabled(network.security == .unsupported || model.busy != nil)
            .help("\(network.security.rawValue), \(network.signal) dBm, \(network.bssid)")
            .contextMenu {
                Button("Forget this network") { model.forget(network.ssid) }
            }
            if selected == network.id {
                HStack {
                    SecureField("Password", text: $password)
                        .onSubmit { join(network) }
                    Button("Join") { join(network) }
                        .disabled(Client.problem(withPassword: password) != nil)
                }
            }
        }
    }

    private func strength(_ dbm: Int) -> Double {
        min(1, max(0.1, Double(dbm + 90) / 40))
    }

    private func choose(_ network: Network) {
        password = ""
        if network.security.needsPassword {
            selected = selected == network.id ? nil : network.id
        } else {
            selected = nil
            model.connect(network, password: nil)
        }
    }

    private func join(_ network: Network) {
        guard Client.problem(withPassword: password) == nil else { return }
        model.connect(network, password: password)
        password = ""
        selected = nil
    }
}
