// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Security

/// Installs or updates the driver service from the copy embedded in a release
/// build of the app (Contents/Resources/driver), asking for an administrator
/// password through macOS's own prompt.
///
/// The app in /Applications belongs to the user, so anything running as the
/// user could change the installer inside it. As root, the app is therefore
/// copied where only root can write, the copy is checked against the code
/// signature requirement of this running app (for a release: the same
/// Developer ID and identifier), and only the checked copy is run.
@MainActor
final class ServiceInstaller: ObservableObject {
    enum State: Equatable {
        case unavailable          // a development build: nothing embedded
        case notInstalled
        case outdated(String)     // the installed version
        case current
        case stopped              // current, but launchd has not loaded the service
    }

    @Published private(set) var state: State = .unavailable
    @Published private(set) var working = false
    @Published var message: String?

    static let installedVersionFile = "/usr/local/mt76/share/mt76/VERSION"

    private let script = Bundle.main.resourceURL?
        .appendingPathComponent("driver/install.sh")
    let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"

    init() {
        refresh()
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

    func refresh() {
        guard let script, FileManager.default.isExecutableFile(atPath: script.path) else {
            state = .unavailable
            return
        }
        guard let installed = try? String(contentsOfFile: Self.installedVersionFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines), !installed.isEmpty else {
            state = .notInstalled
            return
        }
        guard installed == version else {
            state = .outdated(installed)
            return
        }
        state = Self.serviceLoaded() ? .current : .stopped
    }

    static let label = "org.mt76osx.mt76d"

    /// Whether launchd has the service, running or waiting for the adapter.
    /// launchctl print works without root.
    private static func serviceLoaded() -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["print", "system/\(label)"]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return true }
        process.waitUntilExit()
        return process.terminationStatus == 0
    }

    /// The service's files point at /Applications/MT76.app.
    var inApplications: Bool {
        Bundle.main.bundleURL.deletingLastPathComponent().path == "/Applications"
    }

    /// Runs as root: $1 is the app, $2 the requirement its copy must meet.
    private static let rootScript = """
        set -eu
        work=$(/usr/bin/mktemp -d /private/var/tmp/mt76-install.XXXXXX)
        trap '/bin/rm -rf "$work"' EXIT
        /usr/bin/ditto "$1" "$work/MT76.app"
        /usr/bin/codesign --verify --strict --deep -R "=$2" "$work/MT76.app"
        "$work/MT76.app/Contents/Resources/driver/install.sh" --from-app --app="$1"
        """

    /// The designated requirement of this running app, as text.
    private static func ownRequirement() -> String? {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var requirement: SecRequirement?
        var text: CFString?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopyDesignatedRequirement(staticCode, [], &requirement) == errSecSuccess,
              let requirement,
              SecRequirementCopyString(requirement, [], &text) == errSecSuccess, let text
        else { return nil }
        return text as String
    }

    func install() {
        guard script != nil, !working else { return }
        guard inApplications else {
            message = "Move MT76 to the Applications folder, open it from there, then install."
            return
        }
        guard let requirement = Self.ownRequirement() else {
            message = "This copy of MT76 is not properly signed; download it again."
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
                if status != 0 {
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
