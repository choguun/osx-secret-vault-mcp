import Foundation
import ServiceManagement

public enum LoginItemStatus: String, Equatable, Sendable {
    case enabled
    case notRegistered
    case requiresApproval
    case notFound
    case unavailable
}

public enum LoginItemError: Error, LocalizedError, Equatable, Sendable {
    case appBundleRequired
    case operationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .appBundleRequired:
            return "Install SecretVault.app first (for example via scripts/install-app.sh) and launch it from the app bundle to manage Launch at Login."
        case .operationFailed(let detail):
            return detail
        }
    }
}

public protocol LoginItemManaging: Sendable {
    func currentStatus() -> LoginItemStatus
    func setEnabled(_ enabled: Bool) throws
    func openSystemSettings()
}

public struct SMAppServiceLoginItemManager: LoginItemManaging {
    private let isRunningInAppBundle: @Sendable () -> Bool

    public init(
        isRunningInAppBundle: @escaping @Sendable () -> Bool = {
            Bundle.main.bundleURL.pathExtension == "app"
        }
    ) {
        self.isRunningInAppBundle = isRunningInAppBundle
    }

    public func currentStatus() -> LoginItemStatus {
        guard isRunningInAppBundle() else {
            return .unavailable
        }
        switch SMAppService.mainApp.status {
        case .enabled:
            return .enabled
        case .notRegistered:
            return .notRegistered
        case .requiresApproval:
            return .requiresApproval
        case .notFound:
            return .notFound
        @unknown default:
            return .notFound
        }
    }

    public func setEnabled(_ enabled: Bool) throws {
        guard isRunningInAppBundle() else {
            throw LoginItemError.appBundleRequired
        }
        if enabled {
            try SMAppService.mainApp.register()
        } else {
            try SMAppService.mainApp.unregister()
        }
    }

    public func openSystemSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }
}
