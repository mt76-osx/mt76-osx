// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import SystemExtensions

/// Asks macOS to install the driver extension embedded in this app. Only the
/// Xcode build (dext/project.yml) has one, and it must be properly signed.
final class DriverInstaller: NSObject, ObservableObject, OSSystemExtensionRequestDelegate {
    @Published private(set) var status: String?

    /// The identifier of the embedded extension, if there is one.
    static let identifier: String? = {
        let folder = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/SystemExtensions")
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        return names.first { $0.hasSuffix(".dext") }
            .flatMap { Bundle(url: folder.appendingPathComponent($0))?.bundleIdentifier }
    }()

    func install() {
        guard let identifier = Self.identifier else { return }
        status = "Asking macOS to install the driver…"
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: identifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties)
        -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        status = "Allow the driver in System Settings → General → Login Items & Extensions."
    }

    func request(_ request: OSSystemExtensionRequest,
                 didFinishWithResult result: OSSystemExtensionRequest.Result) {
        status = result == .completed ? "The driver is installed."
            : "The driver will be ready after a restart."
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        status = "Driver installation failed: \(error.localizedDescription)"
    }
}
