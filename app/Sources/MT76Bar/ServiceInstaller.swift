// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Security
import ServiceManagement

/// Installs or updates the driver service from the copy embedded in a release
/// build of the app (Contents/Resources/driver), asking for an administrator
/// password through macOS's own prompt.
///
/// The app in /Applications belongs to the user, so anything running as the
/// user could change the installer inside it. As root, the app is therefore
/// copied where only root can write, the copy is checked to be the very build
/// that is running now, and only the checked copy is run.
@MainActor
final class ServiceInstaller: ObservableObject {
    enum State: Equatable {
        case unavailable          // a development build: nothing embedded
        case notInstalled
        case outdated(String)     // the installed version
        case current
        case stopped              // current, but the service is not running
    }

    @Published private(set) var state: State = .unavailable
    @Published private(set) var working = false
    @Published private(set) var message: String?
    /// The service finds the adapter, but cannot get it to work.
    @Published private(set) var adapterFailing = false

    private static let installedVersionFile = "/usr/local/mt76/share/mt76/VERSION"
    /// One word from mt76-up about what it is doing.
    private static let serviceStatusFile = "/var/run/mt76.status"

    private let script = Bundle.main.resourceURL?
        .appendingPathComponent("driver/install.sh")
    let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"

    init() {
        refresh()
        Self.leaveLoginToAgent()
        // After the app updated itself, bring the driver up to the same
        // version: ask once per version, right away, since the user just
        // agreed to the update. Declining leaves the Update Driver button.
        if case .outdated = state,
           UserDefaults.standard.string(forKey: Self.askedKey) != version {
            UserDefaults.standard.set(version, forKey: Self.askedKey)
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                self?.install()
            }
        }
    }

    private static let askedKey = "driverUpdateOfferedFor"

    private static func word(in file: String) -> String? {
        (try? String(contentsOfFile: file, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func refresh() {
        adapterFailing = Self.word(in: Self.serviceStatusFile) == "failing"
        guard let script, FileManager.default.isExecutableFile(atPath: script.path) else {
            state = .unavailable
            return
        }
        guard let installed = Self.word(in: Self.installedVersionFile), !installed.isEmpty else {
            state = .notInstalled
            return
        }
        guard installed == version else {
            state = .outdated(installed)
            return
        }
        state = Self.serviceStopped() ? .stopped : .current
    }

    private static let label = "org.mt76osx.mt76d"

    /// Whether launchd does not have the service, or has it but leaves it off,
    /// as after "mt76ctl stop". launchctl print works without root.
    private static func serviceStopped() -> Bool {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["print", "system/\(label)"]
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        // Not waitUntilExit(): that runs the main run loop meanwhile, and
        // SwiftUI aborts the app if it does while the app is being set up.
        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        guard (try? process.run()) != nil else { return false }
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(),
                          as: UTF8.self)
        finished.wait()
        return process.terminationStatus != 0 || text.split(separator: "\n").contains {
            $0.trimmingCharacters(in: .whitespaces) == "state = not running"
        }
    }

    /// The service's files point at /Applications/MT76.app.
    private var inApplications: Bool {
        Bundle.main.bundleURL.deletingLastPathComponent().path == "/Applications"
    }

    /// Runs as root: $1 is the app, $2 the requirement its copy must meet. The
    /// installer gets none of our environment, which the user controls.
    private static let rootScript = """
        set -eu
        work=$(/usr/bin/mktemp -d /private/var/tmp/mt76-install.XXXXXX)
        trap '/bin/rm -rf "$work"' EXIT
        /usr/bin/ditto "$1" "$work/MT76.app"
        /usr/bin/codesign --verify --strict --deep -R "=$2" "$work/MT76.app"
        /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \
            "$work/MT76.app/Contents/Resources/driver/install.sh" --from-app
        """

    /// A requirement, as text, that only this very build of the app meets.
    ///
    /// The code signing API reads it from the bundle on disk, which may have
    /// been replaced since the app started. So the running process, which the
    /// kernel vouches for, must meet it as well.
    private static func ownRequirement() -> String? {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var designated: SecRequirement?
        var designatedText: CFString?
        var information: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopyDesignatedRequirement(staticCode, [], &designated) == errSecSuccess,
              let designated,
              SecRequirementCopyString(designated, [], &designatedText) == errSecSuccess,
              let designatedText,
              SecCodeCopySigningInformation(staticCode, [], &information) == errSecSuccess,
              let hash = (information as? [CFString: Any])?[kSecCodeInfoUnique] as? Data
        else { return nil }

        let hex = hash.map { String(format: "%02x", $0) }.joined()
        let text = "(\(designatedText)) and cdhash H\"\(hex)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement,
              SecCodeCheckValidity(code, [], requirement) == errSecSuccess
        else { return nil }
        return text
    }

    /// Whether install.sh has the app opened at every user's login. Then this
    /// user's own login item goes, or the icon would be there twice.
    @discardableResult
    private static func leaveLoginToAgent() -> Bool {
        let agent = "/Library/LaunchAgents/org.mt76osx.menubar.plist"
        guard FileManager.default.fileExists(atPath: agent) else { return false }
        if SMAppService.mainApp.status == .enabled {
            try? SMAppService.mainApp.unregister()
        }
        return true
    }

    /// Opens the app at this user's logins, unless they have turned that off.
    private static func openAtLogin() {
        if !leaveLoginToAgent(), SMAppService.mainApp.status == .notRegistered {
            try? SMAppService.mainApp.register()
        }
    }

    func install() {
        guard script != nil, !working else { return }
        guard inApplications else {
            message = "Move MT76 to the Applications folder, open it from there, then install."
            return
        }
        guard let requirement = Self.ownRequirement() else {
            message = "MT76 has changed since it was opened, or is not properly signed. "
                + "Quit it and open it again; if that does not help, download it again."
            return
        }
        working = true
        message = nil
        // Everything variable goes in as an argument, so no quoting can go wrong.
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = [
            "-e", "on run argv",
            "-e", "do shell script \"/bin/sh -c \" & quoted form of item 1 of argv"
                + " & \" mt76 \" & quoted form of item 2 of argv"
                + " & \" \" & quoted form of item 3 of argv"
                + " with prompt \"MT76 needs an administrator password to install the "
                + "USB Wi-Fi driver.\" with administrator privileges",
            "-e", "end run",
            Self.rootScript, Bundle.main.bundlePath, requirement,
        ]
        let errors = Pipe()
        process.standardError = errors
        process.standardOutput = Pipe()
        process.terminationHandler = { finished in
            let detail = String(data: errors.fileHandleForReading.readDataToEndOfFile(),
                                encoding: .utf8) ?? ""
            let status = finished.terminationStatus
            Task { @MainActor in
                self.working = false
                self.refresh()
                if status == 0 {
                    Self.openAtLogin()
                } else {
                    // -128: the user cancelled the password prompt.
                    self.message = detail.contains("-128") ? nil
                        : "The driver could not be installed: "
                            + detail.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            }
        }
        do {
            try process.run()
        } catch {
            working = false
            message = "The installer could not start: \(error.localizedDescription)"
        }
    }
}
