import AppKit
import Foundation
import Observation
import VaultCore
import VaultDomain
import VaultMCP

public enum SidebarSection: Hashable, Sendable {
    case pool(PoolID)
    case auditLog
    case mcpSetup
}

public struct RevealedSecretState: Sendable {
    public let poolID: PoolID
    public let keyID: KeyID
    public let fingerprint: KeyFingerprint?
    public let expiresAt: Date
    private let secret: SecretMaterial

    public init(
        poolID: PoolID,
        keyID: KeyID,
        fingerprint: KeyFingerprint?,
        secret: SecretMaterial,
        expiresAt: Date
    ) {
        self.poolID = poolID
        self.keyID = keyID
        self.fingerprint = fingerprint
        self.secret = secret
        self.expiresAt = expiresAt
    }

    public var exposedValue: String {
        secret.exposeUTF8()
    }
}

@MainActor
@Observable
public final class VaultAppModel {
    public nonisolated static let defaultRevealTTLSeconds: TimeInterval = 15
    public nonisolated static let defaultAuditLimit = 200

    public private(set) var snapshot: VaultSnapshot
    public private(set) var mcpStatus: MCPServerStatus
    public private(set) var auditEvents: [AuditEvent] = []
    public private(set) var isBusy = false
    public private(set) var bannerError: String?
    public private(set) var statusMessage: String?
    public private(set) var revealedSecret: RevealedSecretState?
    public private(set) var displayNow: Date
    public private(set) var isCooldownTickerRunning = false

    public var selectedSection: SidebarSection?
    public var auditPoolFilter: PoolID?
    public var auditActionFilter: AuditAction?
    public var selectedSnippetClient: MCPClientKind = .claudeCode

    public let bridgePath: AbsoluteFilePath
    public let clipboardGuard: ClipboardGuard
    public let revealTTLSeconds: TimeInterval

    private let vault: Vault
    private let mcpHost: MCPServerHost?
    private let cooldownTickInterval: Duration
    private let notificationCenter: NotificationCenter
    private let clock: @Sendable () -> Date

    private var vaultUpdatesTask: Task<Void, Never>?
    private var mcpStatusTask: Task<Void, Never>?
    private var cooldownTickerTask: Task<Void, Never>?
    private var revealExpiryTask: Task<Void, Never>?
    private var statusMessageTask: Task<Void, Never>?
    private var auditRefreshTask: Task<Void, Never>?
    private var resignActiveObserver: NSObjectProtocol?

    public init(
        vault: Vault,
        mcpHost: MCPServerHost? = nil,
        bridgePath: AbsoluteFilePath,
        clipboardGuard: ClipboardGuard = ClipboardGuard(),
        revealTTLSeconds: TimeInterval = VaultAppModel.defaultRevealTTLSeconds,
        cooldownTickInterval: Duration = .seconds(1),
        notificationCenter: NotificationCenter = .default,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        let now = clock()
        self.vault = vault
        self.mcpHost = mcpHost
        self.bridgePath = bridgePath
        self.clipboardGuard = clipboardGuard
        self.revealTTLSeconds = max(0.05, revealTTLSeconds)
        self.cooldownTickInterval = cooldownTickInterval
        self.notificationCenter = notificationCenter
        self.clock = clock
        self.displayNow = now
        self.snapshot = VaultSnapshot.empty(at: now)
        self.mcpStatus = MCPServerStatus(state: .stopped)

        self.resignActiveObserver = notificationCenter.addObserver(
            forName: NSApplication.didResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.hideRevealedSecret()
            }
        }
    }

    public func startObserving() {
        guard vaultUpdatesTask == nil else { return }

        vaultUpdatesTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let stream = await self.vault.updates()
            for await nextSnapshot in stream {
                if Task.isCancelled { break }
                self.applySnapshot(nextSnapshot)
            }
        }

        if let mcpHost {
            mcpStatusTask = Task { @MainActor [weak self] in
                guard let self else { return }
                let stream = await mcpHost.statusUpdates()
                for await status in stream {
                    if Task.isCancelled { break }
                    self.mcpStatus = status
                }
            }
        }
    }

    public func stopObserving() {
        vaultUpdatesTask?.cancel()
        vaultUpdatesTask = nil
        mcpStatusTask?.cancel()
        mcpStatusTask = nil
        cooldownTickerTask?.cancel()
        cooldownTickerTask = nil
        isCooldownTickerRunning = false
        revealExpiryTask?.cancel()
        revealExpiryTask = nil
        revealedSecret = nil
        statusMessageTask?.cancel()
        statusMessageTask = nil
        auditRefreshTask?.cancel()
        auditRefreshTask = nil
        if let token = resignActiveObserver {
            notificationCenter.removeObserver(token)
            resignActiveObserver = nil
        }
    }

    public var selectedPool: SecretPool? {
        guard case .pool(let id) = selectedSection else { return nil }
        return snapshot.pool(id: id)
    }

    public var filteredAuditEvents: [AuditEvent] {
        auditEvents.filter { event in
            if let poolFilter = auditPoolFilter, event.poolID != poolFilter {
                return false
            }
            if let actionFilter = auditActionFilter, event.action != actionFilter {
                return false
            }
            return true
        }
    }

    public func readiness(for pool: SecretPool) -> PoolReadiness {
        PoolStateMachine.readiness(of: pool, at: displayNow)
    }

    public func effectiveAvailability(of slot: KeySlot) -> KeyAvailability {
        PoolStateMachine.effectiveAvailability(of: slot, at: displayNow)
    }

    public func activeSlotID(for pool: SecretPool) -> KeyID? {
        if case .ready(let active, _, _) = readiness(for: pool) {
            return active.id
        }
        return nil
    }

    public func clientConfigSnippet(for client: MCPClientKind) -> ClientConfigSnippet {
        MCPClientConfigGenerator.snippet(for: client, bridgePath: bridgePath)
    }

    @discardableResult
    public func run(_ operation: (Vault) async throws -> Void) async -> Bool {
        isBusy = true
        bannerError = nil
        defer { isBusy = false }

        do {
            try await operation(vault)
            await refreshFromVault()
            return true
        } catch let error as VaultError {
            bannerError = Self.formatError(error)
            return false
        } catch let error as ValidationError {
            bannerError = Self.formatValidationError(error)
            return false
        } catch {
            bannerError = error.localizedDescription
            return false
        }
    }

    public func revealSecretTemporarily(poolID: PoolID, keyID: KeyID) async {
        hideRevealedSecret()
        var revealed: SecretMaterial?
        let ok = await run { vault in
            revealed = try await vault.revealSecret(poolID: poolID, keyID: keyID)
        }
        guard ok, let secret = revealed else { return }

        guard let slot = snapshot.pool(id: poolID)?.slots.first(where: { $0.id == keyID }) else {
            return
        }
        let expiresAt = clock().addingTimeInterval(revealTTLSeconds)
        revealedSecret = RevealedSecretState(
            poolID: poolID,
            keyID: keyID,
            fingerprint: slot.fingerprint,
            secret: secret,
            expiresAt: expiresAt
        )
        scheduleRevealAutoWipe()
    }

    public func hideRevealedSecret() {
        revealExpiryTask?.cancel()
        revealExpiryTask = nil
        revealedSecret = nil
    }

    public func copySecret(poolID: PoolID, keyID: KeyID) async {
        var fetched: SecretMaterial?
        let ok = await run { vault in
            fetched = try await vault.revealSecret(poolID: poolID, keyID: keyID)
        }
        guard ok, let secret = fetched else { return }

        clipboardGuard.copySecret(secret)
        let seconds = max(1, Int(clipboardGuard.clearAfterSeconds.rounded()))
        showStatusMessage("Secret copied (clears clipboard in \(seconds)s)")
    }

    public func copyConfigSnippet(for client: MCPClientKind) {
        let snippet = clientConfigSnippet(for: client)
        copyPlainText(snippet.content, notice: "Copied \(snippet.title) MCP config")
    }

    public func copyPlainText(_ value: String, notice: String) {
        clipboardGuard.copyPlainText(value)
        showStatusMessage(notice)
    }

    public func refreshFromVault() async {
        let latest = await vault.snapshot()
        applySnapshot(latest)
        await refreshAuditEvents()
    }

    public func refreshAuditEvents() async {
        do {
            let events = try await vault.recentAuditEvents(limit: Self.defaultAuditLimit, poolID: nil)
            auditEvents = events
        } catch {
            bannerError = Self.formatError(error)
        }
    }

    public func clearBannerError() {
        bannerError = nil
    }

    public func clearStatusMessage() {
        statusMessageTask?.cancel()
        statusMessageTask = nil
        statusMessage = nil
    }

    public func showStatusMessage(_ message: String) {
        statusMessageTask?.cancel()
        statusMessage = message
        statusMessageTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: .seconds(4))
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            self?.statusMessage = nil
        }
    }

    private func applySnapshot(_ nextSnapshot: VaultSnapshot) {
        snapshot = nextSnapshot
        displayNow = clock()

        if let currentSection = selectedSection {
            if case .pool(let selectedID) = currentSection,
               nextSnapshot.pool(id: selectedID) == nil {
                selectedSection = nextSnapshot.pools.first.map { .pool($0.id) }
            }
        } else if let first = nextSnapshot.pools.first {
            selectedSection = .pool(first.id)
        }

        if let poolFilter = auditPoolFilter, nextSnapshot.pool(id: poolFilter) == nil {
            auditPoolFilter = nil
        }

        reconcileRevealedSecret(against: nextSnapshot)
        reconcileCooldownTicker()
        scheduleAuditRefresh()
    }

    private func reconcileRevealedSecret(against nextSnapshot: VaultSnapshot) {
        guard let current = revealedSecret else { return }
        guard let pool = nextSnapshot.pool(id: current.poolID),
              let slot = pool.slots.first(where: { $0.id == current.keyID }),
              slot.fingerprint == current.fingerprint
        else {
            hideRevealedSecret()
            return
        }
    }

    private func scheduleRevealAutoWipe() {
        revealExpiryTask?.cancel()
        let ttl = revealTTLSeconds
        revealExpiryTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: .seconds(ttl))
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            self?.hideRevealedSecret()
        }
    }

    private func scheduleAuditRefresh() {
        auditRefreshTask?.cancel()
        auditRefreshTask = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.refreshAuditEvents()
        }
    }

    private func hasAnyCoolingDownSlot(at now: Date) -> Bool {
        snapshot.pools.contains { pool in
            pool.slots.contains { slot in
                if case .coolingDown(_, let until, _, _) = slot.availability {
                    return now < until
                }
                return false
            }
        }
    }

    private func reconcileCooldownTicker() {
        let shouldRun = hasAnyCoolingDownSlot(at: displayNow)
        if !shouldRun {
            cooldownTickerTask?.cancel()
            cooldownTickerTask = nil
            isCooldownTickerRunning = false
            return
        }

        guard cooldownTickerTask == nil else { return }
        isCooldownTickerRunning = true
        let interval = cooldownTickInterval
        cooldownTickerTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.cooldownTickerTask = nil
                self.isCooldownTickerRunning = false
            }
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    return
                }
                if Task.isCancelled { return }
                self.displayNow = self.clock()
                if !self.hasAnyCoolingDownSlot(at: self.displayNow) {
                    return
                }
            }
        }
    }

    public static func formatError(_ error: VaultError) -> String {
        switch error {
        case .validation(let validation):
            return formatValidationError(validation)
        case .envPatch(.unsupportedMultilineSecret):
            return "Multiline secrets cannot be synced to .env or shell export files."
        case .duplicatePoolID:
            return "A pool with that identifier already exists."
        case .duplicatePoolSlug(let slug):
            return "Pool slug '\(slug.rawValue)' is already in use."
        case .duplicateEnvSyncTarget(let filePath, let variableName, let conflictingPool):
            return "\(variableName.rawValue) in \(filePath.rawValue) is already managed by pool '\(conflictingPool.rawValue)'."
        case .poolNotFound(let slug):
            return "Pool '\(slug.rawValue)' was not found."
        case .poolIDNotFound:
            return "The selected pool no longer exists."
        case .keyNotFound:
            return "The selected API key no longer exists."
        case .duplicateKeyID:
            return "A key with that identifier already exists."
        case .keyNotEligible:
            return "That API key is not currently eligible for this action."
        case .invalidKeyReorder:
            return "Key priority reorder failed due to mismatched key list."
        case .poolEmpty(let slug):
            return "Pool '\(slug.rawValue)' has no API keys."
        case .poolAllExhausted(let slug, let nextRecoveryAt, _):
            let remaining = formatDuration(max(1, Int(nextRecoveryAt.timeIntervalSinceNow.rounded(.up))))
            return "All keys in '\(slug.rawValue)' are cooling down. Next recovery in \(remaining)."
        case .poolAllUnavailable(let slug):
            return "All keys in '\(slug.rawValue)' are disabled, exhausted, or missing from Keychain."
        case .approvalDenied(let reason):
            switch reason {
            case .userRejected:
                return "Approval was denied."
            case .timedOut:
                return "Approval timed out."
            case .authenticationUnavailable(let detail):
                return "Authentication unavailable: \(detail)"
            }
        case .keychainMissingSecret:
            return "The secret value is missing from the macOS Login Keychain. Replace the key secret to restore it."
        case .keychainError(let status, let operation):
            return "macOS Keychain \(operation) failed (OSStatus \(status))."
        case .staleSnapshotSchema(let found, let supported):
            return "Vault metadata schema v\(found) is newer than supported v\(supported)."
        case .storageError(let detail):
            return "Vault storage error: \(detail)"
        }
    }

    public static func formatValidationError(_ error: ValidationError) -> String {
        switch error {
        case .invalidPoolSlug(let raw):
            return "Invalid pool slug '\(raw)'. Use lowercase letters, digits, hyphens, or underscores starting with a letter or digit."
        case .invalidEnvVarName(let raw):
            return "Invalid variable name '\(raw)'. Use POSIX format like OPENAI_API_KEY."
        case .invalidAbsolutePath(let raw):
            return "Invalid absolute file path '\(raw)'."
        case .emptySecretMaterial:
            return "Secret value cannot be empty."
        case .secretContainsNullByte:
            return "Secret value cannot contain null bytes."
        case .secretTooLarge(_, let maxBytes):
            return "Secret value exceeds maximum size of \(maxBytes) bytes."
        case .invalidUTF8Secret:
            return "Secret value must be valid UTF-8."
        case .emptyDisplayName:
            return "Pool display name cannot be empty."
        case .emptyLabel:
            return "Key label cannot be empty."
        case .cooldownOutOfRange:
            return "Cooldown duration must be between 5 seconds and 7 days."
        case .sessionDurationOutOfRange:
            return "Session duration must be between 1 minute and 24 hours."
        case .invalidCooldownPolicy(let detail):
            return "Invalid cooldown policy: \(detail)"
        }
    }

    public static func formatDuration(_ totalSeconds: Int) -> String {
        let clamped = max(0, totalSeconds)
        let days = clamped / 86_400
        let hours = (clamped % 86_400) / 3_600
        let minutes = (clamped % 3_600) / 60
        let seconds = clamped % 60
        if days > 0 {
            return hours > 0 ? "\(days)d \(hours)h" : "\(days)d"
        }
        if hours > 0 {
            return minutes > 0 ? "\(hours)h \(minutes)m" : "\(hours)h"
        }
        if minutes > 0 {
            return "\(minutes)m \(String(format: "%02d", seconds))s"
        }
        return "\(seconds)s"
    }

    public static func formatPolicyLabel(_ policy: MCPAccessPolicy) -> String {
        switch policy {
        case .hidden:
            return "Hidden"
        case .autoApprove:
            return "Auto-Approve"
        case .requireApprovalEachTime:
            return "Approve Each Time"
        case .requireApprovalPerSession(let duration):
            let mins = duration.seconds / 60
            if mins >= 60 && mins % 60 == 0 {
                return "Session (\(mins / 60)h)"
            }
            return "Session (\(mins)m)"
        }
    }
}
