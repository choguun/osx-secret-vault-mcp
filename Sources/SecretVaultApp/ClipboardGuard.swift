import AppKit
import Foundation
import VaultDomain

@MainActor
public protocol PasteboardDriver: AnyObject {
    var changeCount: Int { get }
    var availableTypes: [NSPasteboard.PasteboardType] { get }
    func writeConcealedString(_ value: String) -> Int
    func writePlainString(_ value: String) -> Int
    func readString() -> String?
    func clearContents() -> Int
}

@MainActor
public final class SystemPasteboardDriver: PasteboardDriver {
    private let pasteboard: NSPasteboard

    public init(pasteboard: NSPasteboard = .general) {
        self.pasteboard = pasteboard
    }

    public var changeCount: Int {
        pasteboard.changeCount
    }

    public var availableTypes: [NSPasteboard.PasteboardType] {
        pasteboard.types ?? []
    }

    public func writeConcealedString(_ value: String) -> Int {
        pasteboard.clearContents()
        pasteboard.declareTypes(
            [.string, ClipboardGuard.transientType, ClipboardGuard.concealedType],
            owner: nil
        )
        pasteboard.setString(value, forType: .string)
        pasteboard.setData(Data(), forType: ClipboardGuard.transientType)
        pasteboard.setData(Data(), forType: ClipboardGuard.concealedType)
        return pasteboard.changeCount
    }

    public func writePlainString(_ value: String) -> Int {
        pasteboard.clearContents()
        pasteboard.declareTypes([.string], owner: nil)
        pasteboard.setString(value, forType: .string)
        return pasteboard.changeCount
    }

    public func readString() -> String? {
        pasteboard.string(forType: .string)
    }

    public func clearContents() -> Int {
        pasteboard.clearContents()
    }
}

@MainActor
public final class ClipboardGuard {
    public static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")
    public static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    public nonisolated static let defaultClearAfterSeconds: TimeInterval = 30

    public let clearAfterSeconds: TimeInterval

    private let driver: any PasteboardDriver
    private var clearTask: Task<Void, Never>?
    private var pendingChangeCount: Int?

    public init(
        driver: any PasteboardDriver = SystemPasteboardDriver(),
        clearAfterSeconds: TimeInterval = ClipboardGuard.defaultClearAfterSeconds
    ) {
        self.driver = driver
        self.clearAfterSeconds = max(0.05, clearAfterSeconds)
    }

    public func copySecret(_ secret: SecretMaterial) {
        clearTask?.cancel()
        let recordedChangeCount = driver.writeConcealedString(secret.exposeUTF8())
        pendingChangeCount = recordedChangeCount

        let delaySeconds = clearAfterSeconds
        clearTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: .seconds(delaySeconds))
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            self?.clearIfUnchanged(expectedChangeCount: recordedChangeCount)
        }
    }

    public func copyPlainText(_ value: String) {
        clearTask?.cancel()
        clearTask = nil
        pendingChangeCount = nil
        _ = driver.writePlainString(value)
    }

    public func clearIfUnchanged(expectedChangeCount: Int) {
        guard pendingChangeCount == expectedChangeCount else { return }
        pendingChangeCount = nil
        clearTask = nil
        guard driver.changeCount == expectedChangeCount else { return }
        _ = driver.clearContents()
    }

    public func clearNowIfOwned() {
        clearTask?.cancel()
        clearTask = nil
        guard let expectedChangeCount = pendingChangeCount else { return }
        pendingChangeCount = nil
        guard driver.changeCount == expectedChangeCount else { return }
        _ = driver.clearContents()
    }

    public func cancelPendingClear() {
        clearTask?.cancel()
        clearTask = nil
        pendingChangeCount = nil
    }

    public func currentPasteboardTypes() -> [String] {
        driver.availableTypes.map(\.rawValue)
    }

    public func hasPasteboardStringValue() -> Bool {
        guard let value = driver.readString() else { return false }
        return !value.isEmpty
    }
}
