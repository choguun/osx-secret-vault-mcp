import AppKit
import Darwin
import Foundation
import Observation
import VaultCore
import VaultDomain
import VaultMCP

public enum BridgeHealthCheckState: Equatable, Sendable {
    case idle
    case running
    case succeeded(toolCount: Int, elapsedMilliseconds: Int)
    case failed(String)
}

private final class LockedDataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func set(_ value: Data) {
        lock.lock()
        data = value
        lock.unlock()
    }

    func get() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}

public enum SidebarSection: Hashable, Sendable {
    case pool(PoolID)
    case auditLog
    case mcpSetup
}

public struct KeyReplacementTarget: Identifiable, Equatable, Sendable {
    public let poolID: PoolID
    public let keyID: KeyID

    public var id: KeyID { keyID }

    public init(poolID: PoolID, keyID: KeyID) {
        self.poolID = poolID
        self.keyID = keyID
    }
}

public struct MissingReconciliationKey: Identifiable, Equatable, Sendable {
    public let pool: SecretPool
    public let slot: KeySlot

    public var id: KeyID { slot.id }

    public init(pool: SecretPool, slot: KeySlot) {
        self.pool = pool
        self.slot = slot
    }
}

public struct RevealedSecretState: Sendable {
    public let poolID: PoolID
    public let keyID: KeyID
    public let label: String
    public let fingerprint: KeyFingerprint?
    public let poolUpdatedAt: Date
    public let expiresAt: Date
    private let secret: SecretMaterial

    public init(
        poolID: PoolID,
        keyID: KeyID,
        label: String,
        fingerprint: KeyFingerprint?,
        poolUpdatedAt: Date,
        secret: SecretMaterial,
        expiresAt: Date
    ) {
        self.poolID = poolID
        self.keyID = keyID
        self.label = label
        self.fingerprint = fingerprint
        self.poolUpdatedAt = poolUpdatedAt
        self.secret = secret
        self.expiresAt = expiresAt
    }

    public var exposedValue: String {
        secret.exposeUTF8()
    }
}

private final class ObserverBag: @unchecked Sendable {
    private let center: NotificationCenter
    private let lock = NSLock()
    private var tokens: [NSObjectProtocol] = []

    init(center: NotificationCenter) {
        self.center = center
    }

    var isEmpty: Bool {
        lock.lock()
        defer { lock.unlock() }
        return tokens.isEmpty
    }

    func add(_ token: NSObjectProtocol) {
        lock.lock()
        tokens.append(token)
        lock.unlock()
    }

    func removeAll() {
        lock.lock()
        let current = tokens
        tokens.removeAll()
        lock.unlock()
        for token in current {
            center.removeObserver(token)
        }
    }

    deinit {
        removeAll()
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
    public private(set) var activeSessions: [ActiveApprovalSession] = []
    public private(set) var reconciliationReport: ReconciliationReport = ReconciliationReport()
    public private(set) var bannerError: String?
    public private(set) var statusMessage: String?
    public private(set) var revealedSecret: RevealedSecretState?
    public private(set) var displayNow: Date
    public private(set) var isCooldownTickerRunning = false
    public private(set) var loginItemStatus: LoginItemStatus
    public private(set) var bridgeHealthCheck: BridgeHealthCheckState = .idle

    public var isBusy: Bool {
        busyCount > 0
    }

    public var isModalOrApprovalActive: Bool {
        approvalCoordinator.activePrompt != nil
            || isPresentingCreatePool
            || activeBackupSheet != nil
            || pendingKeyReplacement != nil
            || !activeChildModals.isEmpty
    }

    public func setChildModalActive(_ identifier: String, isActive: Bool) {
        if isActive {
            if !activeChildModals.contains(identifier) {
                activeChildModals.insert(identifier)
            }
        } else {
            if activeChildModals.contains(identifier) {
                activeChildModals.remove(identifier)
            }
        }
    }

    public var selectedSection: SidebarSection?
    public var auditPoolFilter: PoolID?
    public var auditActionFilter: AuditAction?
    public var selectedSnippetClient: MCPClientKind = .claudeCode
    public var pendingKeyReplacement: KeyReplacementTarget?
    public var isPresentingCreatePool = false
    public var activeBackupSheet: BackupSheetMode?

    public let approvalCoordinator: ApprovalCoordinator
    public let bridgePath: AbsoluteFilePath
    public let clipboardGuard: ClipboardGuard
    public let revealTTLSeconds: TimeInterval

    private let vault: Vault
    private let mcpHost: MCPServerHost?
    private let loginItemManager: any LoginItemManaging
    private let cooldownTickInterval: Duration
    private let postAuthActivationTimeout: Duration
    private let notificationCenter: NotificationCenter
    private let observerBag: ObserverBag
    private let clock: @Sendable () -> Date

    private var busyCount = 0
    private var activeChildModals: Set<String> = []
    private var revealGeneration: UInt64 = 0
    private var cooldownTickerGeneration: UInt64 = 0
    private var sessionExpiryGeneration: UInt64 = 0
    private var isAppActiveForReveal = true
    private var isAwaitingHumanAuthentication = false
    private var isAwaitingRevealAuthentication = false
    private var appActivationWaiters: [UUID: CheckedContinuation<Bool, Never>] = [:]
    private weak var observedMainWindow: NSWindow?

    private var vaultUpdatesTask: Task<Void, Never>?
    private var mcpStatusTask: Task<Void, Never>?
    private var cooldownTickerTask: Task<Void, Never>?
    private var sessionExpiryTask: Task<Void, Never>?
    private var revealExpiryTask: Task<Void, Never>?
    private var statusMessageTask: Task<Void, Never>?
    private var auditRefreshTask: Task<Void, Never>?

    public init(
        vault: Vault,
        mcpHost: MCPServerHost? = nil,
        bridgePath: AbsoluteFilePath,
        clipboardGuard: ClipboardGuard = ClipboardGuard(),
        approvalCoordinator: ApprovalCoordinator = ApprovalCoordinator(),
        loginItemManager: any LoginItemManaging = SMAppServiceLoginItemManager(),
        revealTTLSeconds: TimeInterval = VaultAppModel.defaultRevealTTLSeconds,
        cooldownTickInterval: Duration = .seconds(1),
        postAuthActivationTimeout: Duration = .seconds(2),
        notificationCenter: NotificationCenter = .default,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        let now = clock()
        self.vault = vault
        self.mcpHost = mcpHost
        self.bridgePath = bridgePath
        self.clipboardGuard = clipboardGuard
        self.approvalCoordinator = approvalCoordinator
        self.loginItemManager = loginItemManager
        self.loginItemStatus = loginItemManager.currentStatus()
        self.revealTTLSeconds = max(0.05, revealTTLSeconds)
        self.cooldownTickInterval = cooldownTickInterval
        self.postAuthActivationTimeout = postAuthActivationTimeout
        self.notificationCenter = notificationCenter
        self.observerBag = ObserverBag(center: notificationCenter)
        self.clock = clock
        self.displayNow = now
        self.snapshot = VaultSnapshot.empty(at: now)
        self.mcpStatus = MCPServerStatus(state: .stopped)

        registerNotificationObserversIfNeeded()
    }

    public func attachMainWindow(_ window: NSWindow) {
        observedMainWindow = window
    }

    public func startObserving() {
        registerNotificationObserversIfNeeded()
        refreshLoginItemStatus()
        guard vaultUpdatesTask == nil else { return }

        let vault = self.vault
        vaultUpdatesTask = Task { @MainActor [weak self] in
            let stream = await vault.updates()
            for await nextSnapshot in stream {
                guard let self, !Task.isCancelled else { break }
                self.applySnapshot(nextSnapshot)
            }
        }

        if let mcpHost {
            mcpStatusTask = Task { @MainActor [weak self] in
                let stream = await mcpHost.statusUpdates()
                for await status in stream {
                    guard let self, !Task.isCancelled else { break }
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
        cooldownTickerGeneration &+= 1
        cooldownTickerTask?.cancel()
        cooldownTickerTask = nil
        isCooldownTickerRunning = false
        sessionExpiryGeneration &+= 1
        sessionExpiryTask?.cancel()
        sessionExpiryTask = nil
        hideRevealedSecret()
        statusMessageTask?.cancel()
        statusMessageTask = nil
        auditRefreshTask?.cancel()
        auditRefreshTask = nil
        observerBag.removeAll()
    }

    private func registerNotificationObserversIfNeeded() {
        guard observerBag.isEmpty else { return }

        let resignToken = notificationCenter.addObserver(
            forName: NSApplication.didResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.isAppActiveForReveal = false
                if self.isAwaitingRevealAuthentication {
                    // System Touch ID / password sheet briefly takes focus out-of-process.
                    // Clear any visible secret without invalidating the in-flight auth reveal;
                    // focus return is verified before displaying the authenticated secret.
                    self.revealExpiryTask?.cancel()
                    self.revealExpiryTask = nil
                    self.revealedSecret = nil
                } else {
                    self.hideRevealedSecret()
                }
            }
        }
        observerBag.add(resignToken)

        let becomeActiveToken = notificationCenter.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.isAppActiveForReveal = true
                self.resumeAppActivationWaiters(activated: true)
                self.refreshLoginItemStatus()
            }
        }
        observerBag.add(becomeActiveToken)

        let windowCloseToken = notificationCenter.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            let closedWindow = notification.object as? NSWindow
            MainActor.assumeIsolated {
                guard let self, let closedWindow else { return }
                if closedWindow === self.observedMainWindow
                    || (self.observedMainWindow == nil && Self.isMainVaultWindow(closedWindow)) {
                    self.hideRevealedSecret()
                }
            }
        }
        observerBag.add(windowCloseToken)
    }

    private static func isMainVaultWindow(_ window: NSWindow) -> Bool {
        guard !(window is NSPanel) else { return false }
        let className = String(describing: type(of: window))
        guard !className.contains("StatusBar"), !className.contains("Popover") else { return false }
        return window.title == "Secret Vault"
    }

    public var selectedPool: SecretPool? {
        guard case .pool(let id) = selectedSection else { return nil }
        return snapshot.pool(id: id)
    }

    public var missingReconciliationKeys: [MissingReconciliationKey] {
        let missingIDs = Set(reconciliationReport.newlyMissingKeys)
        guard !missingIDs.isEmpty else { return [] }
        var entries: [MissingReconciliationKey] = []
        for pool in snapshot.pools {
            for slot in pool.slots where missingIDs.contains(slot.id) {
                entries.append(MissingReconciliationKey(pool: pool, slot: slot))
            }
        }
        return entries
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

    public func circuitBreakerStatus(for pool: SecretPool) -> CircuitBreakerStatus {
        PoolStateMachine.circuitBreakerStatus(of: pool, at: displayNow)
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
        bannerError = nil
        if let error = await runReturningError(operation) {
            bannerError = error
            return false
        }
        return true
    }

    public func runReturningError(_ operation: (Vault) async throws -> Void) async -> String? {
        busyCount += 1
        defer { busyCount -= 1 }

        do {
            try await operation(vault)
            await refreshFromVault()
            return nil
        } catch let error as VaultError {
            return Self.formatError(error)
        } catch let error as ValidationError {
            return Self.formatValidationError(error)
        } catch {
            return error.localizedDescription
        }
    }

    public func revealSecretTemporarily(poolID: PoolID, keyID: KeyID) async {
        guard !isAwaitingHumanAuthentication else { return }
        hideRevealedSecret()
        guard isAppActiveForReveal else { return }
        let generation = revealGeneration
        let priorPoolUpdatedAt = snapshot.pool(id: poolID)?.updatedAt
        let requiresAuth = vault.requiresHumanAuthenticationForReveal

        if requiresAuth {
            isAwaitingHumanAuthentication = true
            isAwaitingRevealAuthentication = true
            setChildModalActive("reveal-auth", isActive: true)
        }
        defer {
            if requiresAuth {
                isAwaitingHumanAuthentication = false
                isAwaitingRevealAuthentication = false
                setChildModalActive("reveal-auth", isActive: false)
            }
        }

        var revealed: SecretMaterial?
        let ok = await run { vault in
            revealed = try await vault.revealSecret(poolID: poolID, keyID: keyID, purpose: .reveal)
        }
        guard ok,
              let secret = revealed,
              revealGeneration == generation,
              !Task.isCancelled
        else {
            return
        }

        if !isAppActiveForReveal {
            guard requiresAuth,
                  await waitForAppActivation(generation: generation)
            else {
                return
            }
        }

        guard revealGeneration == generation,
              !Task.isCancelled,
              isAppActiveForReveal
        else {
            return
        }

        guard let pool = snapshot.pool(id: poolID),
              let slot = pool.slots.first(where: { $0.id == keyID }),
              KeyFingerprint.derive(from: secret) == slot.fingerprint
        else {
            return
        }
        if let priorPoolUpdatedAt, pool.updatedAt > priorPoolUpdatedAt {
            return
        }

        let expiresAt = clock().addingTimeInterval(revealTTLSeconds)
        revealedSecret = RevealedSecretState(
            poolID: poolID,
            keyID: keyID,
            label: slot.label,
            fingerprint: slot.fingerprint,
            poolUpdatedAt: pool.updatedAt,
            secret: secret,
            expiresAt: expiresAt
        )
        scheduleRevealAutoWipe()
    }

    public func hideRevealedSecret() {
        revealGeneration &+= 1
        revealExpiryTask?.cancel()
        revealExpiryTask = nil
        revealedSecret = nil
        resumeAppActivationWaiters(activated: false)
    }

    public func copySecret(poolID: PoolID, keyID: KeyID) async {
        guard !isAwaitingHumanAuthentication else { return }
        let requiresAuth = vault.requiresHumanAuthenticationForReveal
        if requiresAuth {
            isAwaitingHumanAuthentication = true
            setChildModalActive("reveal-auth", isActive: true)
        }
        defer {
            if requiresAuth {
                isAwaitingHumanAuthentication = false
                setChildModalActive("reveal-auth", isActive: false)
            }
        }

        var fetched: SecretMaterial?
        let ok = await run { vault in
            fetched = try await vault.revealSecret(poolID: poolID, keyID: keyID, purpose: .copy)
        }
        guard ok, let secret = fetched else { return }

        clipboardGuard.copySecret(secret)
        let seconds = max(1, Int(clipboardGuard.clearAfterSeconds.rounded()))
        showStatusMessage("Secret copied (clears clipboard in \(seconds)s)")
    }

    private func resumeAppActivationWaiters(activated: Bool) {
        let waiters = appActivationWaiters
        appActivationWaiters.removeAll()
        for continuation in waiters.values {
            continuation.resume(returning: activated)
        }
    }

    private func resumeAppActivationWaiter(id: UUID, activated: Bool) {
        if let continuation = appActivationWaiters.removeValue(forKey: id) {
            continuation.resume(returning: activated)
        }
    }

    private func waitForAppActivation(generation: UInt64) async -> Bool {
        if isAppActiveForReveal {
            return true
        }
        guard revealGeneration == generation, !Task.isCancelled else {
            return false
        }

        let waiterID = UUID()
        let timeout = postAuthActivationTimeout
        let timeoutTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: timeout)
            } catch {
                return
            }
            self?.resumeAppActivationWaiter(id: waiterID, activated: false)
        }
        defer { timeoutTask.cancel() }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if self.isAppActiveForReveal {
                    continuation.resume(returning: true)
                } else if self.revealGeneration != generation || Task.isCancelled {
                    continuation.resume(returning: false)
                } else {
                    self.appActivationWaiters[waiterID] = continuation
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.resumeAppActivationWaiter(id: waiterID, activated: false)
            }
        }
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
        guard !Task.isCancelled else { return }
        applySnapshot(latest, scheduleAudit: false)
        let sessions = await vault.activeApprovalSessions()
        guard !Task.isCancelled else { return }
        applyActiveSessions(sessions, scheduleAudit: false)
        let report = await vault.lastReconciliationReport()
        guard !Task.isCancelled else { return }
        reconciliationReport = report
        if let mcpHost {
            let status = await mcpHost.currentStatus()
            guard !Task.isCancelled else { return }
            mcpStatus = status
        }
        await refreshAuditEvents()
    }

    public func applyActiveSessions(
        _ sessions: [ActiveApprovalSession],
        scheduleAudit: Bool = true
    ) {
        activeSessions = sessions
        scheduleNextSessionExpiryRefresh()
        if scheduleAudit {
            scheduleAuditRefresh()
        }
    }

    public func refreshActiveSessions() async {
        let sessions = await vault.activeApprovalSessions()
        guard !Task.isCancelled else { return }
        applyActiveSessions(sessions, scheduleAudit: false)
    }

    public func refreshReconciliationReport() async {
        let report = await vault.lastReconciliationReport()
        guard !Task.isCancelled else { return }
        reconciliationReport = report
    }

    public func revokeApprovalSessions(poolID: PoolID? = nil) async {
        let poolSlug = poolID.flatMap { id in snapshot.pool(id: id)?.slug.rawValue }
        let ok = await run { vault in
            await vault.revokeApprovalSessions(poolID: poolID)
        }
        guard ok else { return }
        if let poolSlug {
            showStatusMessage("Revoked approval sessions for '\(poolSlug)'")
        } else {
            showStatusMessage("Revoked all active approval sessions")
        }
    }

    @discardableResult
    public func revokeApprovalSession(id: ApprovalSessionID) async -> Bool {
        let existing = activeSessions.first(where: { $0.id == id })
        var removed = false
        let ok = await run { vault in
            removed = await vault.revokeApprovalSession(id: id)
        }
        guard ok else { return false }
        if removed {
            if let existing {
                showStatusMessage("Revoked session for \(existing.agentDisplayName) (PID \(existing.grantKey.pid)) on '\(existing.poolSlug.rawValue)'")
            } else {
                showStatusMessage("Revoked approval session")
            }
        }
        return removed
    }

    @discardableResult
    public func deleteOrphanedKeychainItems(_ keyIDs: [KeyID]) async -> Bool {
        guard !keyIDs.isEmpty else { return true }
        let ok = await run { vault in
            _ = try await vault.deleteOrphanedKeychainItems(keyIDs)
        }
        if ok {
            let noun = keyIDs.count == 1 ? "item" : "items"
            showStatusMessage("Cleaned up \(keyIDs.count) orphaned Keychain \(noun)")
        }
        return ok
    }

    public func requestReplaceMissingKey(poolID: PoolID, keyID: KeyID) {
        selectedSection = .pool(poolID)
        pendingKeyReplacement = KeyReplacementTarget(poolID: poolID, keyID: keyID)
    }

    public func refreshAuditEvents() async {
        do {
            let events = try await vault.recentAuditEvents(limit: Self.defaultAuditLimit, poolID: nil)
            guard !Task.isCancelled else { return }
            auditEvents = events
        } catch {
            guard !Task.isCancelled else { return }
            bannerError = Self.formatError(error)
        }
    }

    public func clearBannerError() {
        bannerError = nil
    }

    public func refreshLoginItemStatus() {
        loginItemStatus = loginItemManager.currentStatus()
    }

    public func setLaunchAtLogin(_ enabled: Bool) {
        bannerError = nil
        do {
            try loginItemManager.setEnabled(enabled)
            refreshLoginItemStatus()
            switch loginItemStatus {
            case .enabled:
                showStatusMessage("Launch at Login enabled.")
            case .requiresApproval:
                showStatusMessage("Approve Secret Vault in System Settings > Login Items to finish enabling Launch at Login.")
            case .notRegistered:
                showStatusMessage("Launch at Login disabled.")
            case .notFound, .unavailable:
                break
            }
        } catch {
            refreshLoginItemStatus()
            bannerError = error.localizedDescription
        }
    }

    public func openLoginItemsSettings() {
        loginItemManager.openSystemSettings()
    }

    public func testMCPBridge(timeoutSeconds: TimeInterval = 5) async {
        guard bridgeHealthCheck != .running else { return }
        guard !Task.isCancelled else { return }
        guard case .running(let socketPath) = mcpStatus.state else {
            bridgeHealthCheck = .failed("MCP server is not listening.")
            return
        }
        let bridgeFileURL = bridgePath.fileURL
        let bridgeRawPath = bridgePath.rawValue
        guard FileManager.default.isExecutableFile(atPath: bridgeRawPath) else {
            bridgeHealthCheck = .failed("Bridge executable not found at \(bridgeRawPath).")
            return
        }

        bridgeHealthCheck = .running
        defer {
            if bridgeHealthCheck == .running {
                bridgeHealthCheck = .idle
            }
        }
        let socketRawPath = socketPath.rawValue
        let effectiveTimeout = max(0.05, timeoutSeconds)
        let terminateGrace = min(0.5, effectiveTimeout)
        let result = await Task.detached(priority: .userInitiated) {
            Self.runBridgeHealthCheck(
                bridgeURL: bridgeFileURL,
                socketPath: socketRawPath,
                timeoutSeconds: effectiveTimeout,
                terminateGraceSeconds: terminateGrace
            )
        }.value
        if Task.isCancelled {
            if bridgeHealthCheck == .running {
                bridgeHealthCheck = .idle
            }
            return
        }
        bridgeHealthCheck = result
    }

    public nonisolated static func installLocationWarning(
        bundlePath: String = Bundle.main.bundleURL.path
    ) -> String? {
        if bundlePath.hasPrefix("/Volumes/") {
            return "Secret Vault is running from a mounted disk image (/Volumes). Copy SecretVault.app to /Applications before copying MCP client config paths or enabling Launch at Login."
        }
        if bundlePath.contains("/AppTranslocation/") {
            return "Secret Vault is running from a quarantined App Translocation path. Move SecretVault.app into /Applications before copying MCP client config paths or enabling Launch at Login."
        }
        if bundlePath.contains("/.build/") {
            return "Secret Vault is running from a build directory (/.build). Install SecretVault.app into /Applications before copying MCP client config paths or enabling Launch at Login."
        }
        return nil
    }

    internal nonisolated static func runBridgeHealthCheck(
        bridgeURL: URL,
        socketPath: String,
        timeoutSeconds: TimeInterval = 5,
        terminateGraceSeconds: TimeInterval = 0.5
    ) -> BridgeHealthCheckState {
        let effectiveTimeout = max(0.05, timeoutSeconds)
        let effectiveGrace = max(0.05, terminateGraceSeconds)
        let start = ContinuousClock.now
        let process = Process()
        process.executableURL = bridgeURL
        process.arguments = ["--socket", socketPath, "--no-autolaunch"]

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardInput = stdinPipe
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            exited.signal()
        }

        do {
            try process.run()
        } catch {
            return .failed("Failed to launch bridge: \(error.localizedDescription)")
        }

        let probePayload = Data((
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"secret-vault-ui-check","version":"0.1.0"}}}"#
            + "\n"
            + #"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#
            + "\n"
        ).utf8)

        let stdoutBox = LockedDataBox()
        let stderrBox = LockedDataBox()
        let ioGroup = DispatchGroup()

        ioGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer {
                try? stdinPipe.fileHandleForWriting.close()
                ioGroup.leave()
            }
            try? stdinPipe.fileHandleForWriting.write(contentsOf: probePayload)
        }

        ioGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer { ioGroup.leave() }
            stdoutBox.set(stdoutPipe.fileHandleForReading.readDataToEndOfFile())
        }

        ioGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer { ioGroup.leave() }
            stderrBox.set(stderrPipe.fileHandleForReading.readDataToEndOfFile())
        }

        if exited.wait(timeout: .now() + effectiveTimeout) == .timedOut {
            process.terminate()
            if exited.wait(timeout: .now() + effectiveGrace) == .timedOut, process.isRunning {
                let pid = process.processIdentifier
                if pid > 0 {
                    _ = Darwin.kill(pid, SIGKILL)
                    _ = exited.wait(timeout: .now() + effectiveGrace)
                }
            }
            let timeoutDescription = effectiveTimeout.rounded() == effectiveTimeout
                ? "\(Int(effectiveTimeout))s"
                : "\(effectiveTimeout)s"
            return .failed("Bridge timed out after \(timeoutDescription).")
        }

        _ = ioGroup.wait(timeout: .now() + .seconds(1))

        let elapsed = ContinuousClock.now - start
        let components = elapsed.components
        let elapsedMs = max(1, Int(components.seconds * 1_000 + components.attoseconds / 1_000_000_000_000_000))

        guard process.terminationStatus == 0 else {
            let errText = String(decoding: stderrBox.get(), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if errText.isEmpty {
                return .failed("Bridge exited with status \(process.terminationStatus).")
            }
            return .failed(errText)
        }

        let lines = String(decoding: stdoutBox.get(), as: UTF8.self)
            .split(separator: "\n")
            .map(String.init)
        guard lines.count >= 2 else {
            return .failed("Bridge returned incomplete response (\(lines.count) lines).")
        }

        var initOK = false
        var toolCount: Int?
        for line in lines {
            guard let object = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else {
                return .failed("Bridge returned invalid JSON.")
            }
            if let errorObj = object["error"] as? [String: Any] {
                let message = errorObj["message"] as? String ?? "JSON-RPC error"
                return .failed(message)
            }
            guard let idNum = object["id"] as? Int,
                  let resultObj = object["result"] as? [String: Any]
            else {
                continue
            }
            if idNum == 1 {
                initOK = true
            } else if idNum == 2, let tools = resultObj["tools"] as? [Any] {
                toolCount = tools.count
            }
        }

        guard initOK, let toolCount else {
            return .failed("Bridge handshake succeeded without a valid tools/list response.")
        }
        return .succeeded(toolCount: toolCount, elapsedMilliseconds: elapsedMs)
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

    private func applySnapshot(_ nextSnapshot: VaultSnapshot, scheduleAudit: Bool = true) {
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

        if let replacement = pendingKeyReplacement,
           nextSnapshot.pool(id: replacement.poolID)?.slots.contains(where: { $0.id == replacement.keyID }) != true {
            pendingKeyReplacement = nil
        }

        reconcileRevealedSecret(against: nextSnapshot)
        reconcileCooldownTicker()
        if scheduleAudit {
            scheduleAuditRefresh()
        } else {
            auditRefreshTask?.cancel()
            auditRefreshTask = nil
        }
    }

    private func reconcileRevealedSecret(against nextSnapshot: VaultSnapshot) {
        guard let current = revealedSecret else { return }
        guard let pool = nextSnapshot.pool(id: current.poolID),
              let slot = pool.slots.first(where: { $0.id == current.keyID }),
              slot.fingerprint == current.fingerprint,
              slot.label == current.label,
              pool.updatedAt <= current.poolUpdatedAt
        else {
            hideRevealedSecret()
            return
        }
    }

    private func scheduleRevealAutoWipe() {
        revealExpiryTask?.cancel()
        let ttl = revealTTLSeconds
        let generation = revealGeneration
        revealExpiryTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: .seconds(ttl))
            } catch {
                return
            }
            guard let self, !Task.isCancelled, self.revealGeneration == generation else { return }
            self.hideRevealedSecret()
        }
    }

    private func scheduleAuditRefresh() {
        auditRefreshTask?.cancel()
        auditRefreshTask = Task { @MainActor [weak self] in
            guard let self, !Task.isCancelled else { return }
            await self.refreshAuditEvents()
        }
    }

    private func scheduleNextSessionExpiryRefresh() {
        sessionExpiryGeneration &+= 1
        sessionExpiryTask?.cancel()
        sessionExpiryTask = nil

        guard let earliestExpiry = activeSessions.map(\.expiresAt).min() else {
            return
        }

        let myGeneration = sessionExpiryGeneration
        let delaySeconds = max(0.05, earliestExpiry.timeIntervalSince(clock()) + 0.05)
        sessionExpiryTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: .seconds(delaySeconds))
            } catch {
                return
            }
            guard let self,
                  !Task.isCancelled,
                  self.sessionExpiryGeneration == myGeneration
            else {
                return
            }
            await self.refreshActiveSessions()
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

    private func hasAnyOpenCircuitBreaker(at now: Date) -> Bool {
        snapshot.pools.contains { pool in
            if case .open = PoolStateMachine.circuitBreakerStatus(of: pool, at: now) {
                return true
            }
            return false
        }
    }

    private func hasAnyActiveCountdown(at now: Date) -> Bool {
        hasAnyCoolingDownSlot(at: now) || hasAnyOpenCircuitBreaker(at: now)
    }

    private func reconcileCooldownTicker() {
        let shouldRun = hasAnyActiveCountdown(at: displayNow)
        if !shouldRun {
            cooldownTickerGeneration &+= 1
            cooldownTickerTask?.cancel()
            cooldownTickerTask = nil
            isCooldownTickerRunning = false
            return
        }

        guard cooldownTickerTask == nil else { return }
        cooldownTickerGeneration &+= 1
        let myGeneration = cooldownTickerGeneration
        isCooldownTickerRunning = true
        let interval = cooldownTickInterval
        cooldownTickerTask = Task { @MainActor [weak self] in
            defer {
                if let self, self.cooldownTickerGeneration == myGeneration {
                    self.cooldownTickerTask = nil
                    self.isCooldownTickerRunning = false
                }
            }
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    return
                }
                guard let self,
                      !Task.isCancelled,
                      self.cooldownTickerGeneration == myGeneration
                else {
                    return
                }
                self.displayNow = self.clock()
                if !self.hasAnyActiveCountdown(at: self.displayNow) {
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
        case .rotationCircuitBreakerOpen(let pool, let retryAfterSeconds, let windowLimit):
            return "Rotation circuit breaker is open for '\(pool.rawValue)' (limit \(windowLimit)). Retry in \(formatDuration(retryAfterSeconds)) or reset the breaker."
        case .approvalDenied(let reason):
            switch reason {
            case .userRejected:
                return "Authentication was cancelled or denied."
            case .timedOut:
                return "Approval timed out."
            case .authenticationUnavailable(let detail):
                return "Authentication unavailable: \(detail)"
            }
        case .keychainMissingSecret:
            return "The secret value is missing from the macOS Login Keychain. Replace the key secret to restore it."
        case .keychainError(let status, let operation):
            return "macOS Keychain \(operation) failed: \(Vault.describeKeychainStatus(status))"
        case .staleSnapshotSchema(let found, let supported):
            return "Vault metadata schema v\(found) is newer than supported v\(supported)."
        case .storageError(let detail):
            return "Vault storage error: \(detail)"
        case .backupPassphraseTooShort(let minLength):
            return "Backup passphrase must be at least \(minLength) characters."
        case .backupInvalidFormat(let detail):
            return "Invalid backup archive: \(detail)"
        case .backupDecryptionFailed:
            return "Backup decryption failed. Verify the passphrase and ensure the archive has not been modified."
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
        case .invalidCircuitBreakerPolicy(let detail):
            return "Invalid circuit breaker policy: \(detail)"
        }
    }

    public nonisolated static func formatDuration(_ totalSeconds: Int) -> String {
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

    public static func formatFailureReason(_ reason: EnvSyncFailureReason) -> String {
        switch reason {
        case .parentDirectoryMissing:
            return "Parent directory missing"
        case .symlinkTargetRejected:
            return "Symlink rejected"
        case .unsupportedMultilineSecret:
            return "Multiline secret"
        case .permissionDenied:
            return "Permission denied"
        case .ioError(let detail):
            return detail
        }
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
            return "Session (\(formatSessionDurationShort(duration)))"
        }
    }

    public nonisolated static func formatSessionDurationShort(_ duration: SessionDuration) -> String {
        let seconds = duration.seconds
        if seconds % 3600 == 0 {
            return "\(seconds / 3600)h"
        }
        if seconds % 60 == 0 {
            return "\(seconds / 60)m"
        }
        return "\(seconds)s"
    }

    public nonisolated static func formatExhaustionReason(_ reason: ExhaustionReason) -> String {
        switch reason {
        case .rateLimit429:
            return "Rate Limit (429)"
        case .quotaExceeded:
            return "Quota Exceeded"
        case .billingDisabled:
            return "Billing Disabled (permanent)"
        case .invalidAuth401:
            return "Invalid Auth 401 (permanent)"
        case .manual:
            return "Manual"
        }
    }
}
