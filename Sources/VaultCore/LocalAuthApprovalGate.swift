import Foundation
import LocalAuthentication
import VaultDomain

public struct ApprovalConfirmationRequest: Equatable, Sendable, Identifiable {
    public let id: UUID
    public let poolID: PoolID
    public let poolSlug: PoolSlug
    public let poolDisplayName: String
    public let policy: MCPAccessPolicy
    public let peer: AgentPeer
    public let operationDescription: String
    public let reportedKeyHint: KeyFingerprint?
    public let exhaustionReason: ExhaustionReason?
    public let sessionDuration: SessionDuration?
    public let requestedAt: Date

    public init(
        id: UUID = UUID(),
        poolID: PoolID,
        poolSlug: PoolSlug,
        poolDisplayName: String,
        policy: MCPAccessPolicy,
        peer: AgentPeer,
        operationDescription: String,
        reportedKeyHint: KeyFingerprint? = nil,
        exhaustionReason: ExhaustionReason? = nil,
        sessionDuration: SessionDuration? = nil,
        requestedAt: Date
    ) {
        self.id = id
        self.poolID = poolID
        self.poolSlug = poolSlug
        self.poolDisplayName = poolDisplayName
        self.policy = policy
        self.peer = peer
        self.operationDescription = operationDescription
        self.reportedKeyHint = reportedKeyHint
        self.exhaustionReason = exhaustionReason
        self.sessionDuration = sessionDuration
        self.requestedAt = requestedAt
    }
}

public enum ApprovalConfirmationDecision: Equatable, Hashable, Sendable {
    case approveOnce
    case approveForSession
    case deny(ApprovalDenialReason)
}

public typealias ApprovalConfirmHandler = @Sendable (ApprovalConfirmationRequest) async -> ApprovalConfirmationDecision

public final class ScreenLockObserver: @unchecked Sendable {
    public static let screenLockedNotificationName = Notification.Name("com.apple.screenIsLocked")
    public static let screensDidSleepNotificationName = Notification.Name("NSWorkspaceScreensDidSleepNotification")

    private let lock = NSLock()
    private let onLock: @Sendable () -> Void
    private var notificationTokens: [(center: NotificationCenter, token: NSObjectProtocol)] = []
    private var distributedTokens: [(center: DistributedNotificationCenter, token: NSObjectProtocol)] = []

    public init(
        observeDistributedScreenLock: Bool = true,
        distributedCenter: DistributedNotificationCenter = .default(),
        onLock: @escaping @Sendable () -> Void
    ) {
        self.onLock = onLock
        if observeDistributedScreenLock {
            let handler = onLock
            let token = distributedCenter.addObserver(
                forName: Self.screenLockedNotificationName,
                object: nil,
                queue: nil
            ) { _ in
                handler()
            }
            lock.lock()
            distributedTokens.append((distributedCenter, token))
            lock.unlock()
        }
    }

    public func observe(center: NotificationCenter, notificationNames: [Notification.Name]) {
        let handler = onLock
        var added: [(NotificationCenter, NSObjectProtocol)] = []
        added.reserveCapacity(notificationNames.count)
        for name in notificationNames {
            let token = center.addObserver(forName: name, object: nil, queue: nil) { _ in
                handler()
            }
            added.append((center, token))
        }
        lock.lock()
        notificationTokens.append(contentsOf: added)
        lock.unlock()
    }

    public func triggerLock() {
        onLock()
    }

    public func stop() {
        lock.lock()
        let regular = notificationTokens
        let distributed = distributedTokens
        notificationTokens.removeAll()
        distributedTokens.removeAll()
        lock.unlock()

        for entry in regular {
            entry.center.removeObserver(entry.token)
        }
        for entry in distributed {
            entry.center.removeObserver(entry.token)
        }
    }

    deinit {
        stop()
    }
}

internal enum BiometricAuthResult: Equatable, Sendable {
    case authenticated
    case denied(ApprovalDenialReason)
}

internal protocol BiometricAuthenticator: Sendable {
    func evaluate(reason: String) async -> BiometricAuthResult
}

private final class SendableLAContextBox: @unchecked Sendable {
    let context = LAContext()
}

internal struct SystemBiometricAuthenticator: BiometricAuthenticator {
    func evaluate(reason: String) async -> BiometricAuthResult {
        let box = SendableLAContextBox()
        box.context.touchIDAuthenticationAllowableReuseDuration = 0
        var authError: NSError?
        guard box.context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            let message = authError?.localizedDescription ?? "macOS authentication is unavailable"
            return .denied(.authenticationUnavailable(message))
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                    if success {
                        continuation.resume(returning: .authenticated)
                        return
                    }
                    guard let error else {
                        continuation.resume(returning: .denied(.userRejected))
                        return
                    }
                    let nsError = error as NSError
                    if nsError.domain == LAError.errorDomain,
                       let code = LAError.Code(rawValue: nsError.code) {
                        switch code {
                        case .userCancel, .appCancel, .systemCancel, .authenticationFailed:
                            continuation.resume(returning: .denied(.userRejected))
                        default:
                            continuation.resume(returning: .denied(.authenticationUnavailable(nsError.localizedDescription)))
                        }
                    } else {
                        continuation.resume(returning: .denied(.authenticationUnavailable(nsError.localizedDescription)))
                    }
                }
            }
        } onCancel: {
            box.context.invalidate()
        }
    }
}

internal struct AccessApprovalRequest: Sendable {
    let poolID: PoolID
    let poolSlug: PoolSlug
    let poolDisplayName: String
    let policy: MCPAccessPolicy
    let peer: AgentPeer
    let operationDescription: String
    let reportedKeyHint: KeyFingerprint?
    let exhaustionReason: ExhaustionReason?
}

internal enum ApprovalDecision: Equatable, Sendable {
    case approvedAuto
    case approvedByCachedSession(ApprovalSessionID, expiresAt: Date)
    case approvedByUser(session: ActiveApprovalSession?)
    case denied(ApprovalDenialReason)
}

internal protocol ApprovalGate: Sendable {
    var requiresHumanAuthentication: Bool { get }
    func authenticateHuman(reason: String) async -> BiometricAuthResult
    func authorize(_ request: AccessApprovalRequest) async -> ApprovalDecision
    func activeSessions() async -> [ActiveApprovalSession]
    func revokeSessions(for poolID: PoolID?) async
    func revokeSession(id: ApprovalSessionID) async -> Bool
}

internal actor LocalAuthApprovalGate: ApprovalGate {
    private struct SessionKey: Hashable, Sendable {
        let poolID: PoolID
        let grantKey: PeerGrantKey
    }

    private struct RevocationGeneration: Equatable, Sendable {
        let global: UInt64
        let pool: UInt64
        let sessionKey: UInt64
    }

    private struct CoalesceKey: Hashable, Sendable {
        let poolID: PoolID
        let grantKey: PeerGrantKey
        let operationDescription: String
        let reportedKeyHint: KeyFingerprint?
        let exhaustionReason: ExhaustionReason?
    }

    private enum PromptOutcome: Equatable, Sendable {
        case approved(grantSession: Bool)
        case denied(ApprovalDenialReason)
    }

    private final class PromptController: @unchecked Sendable {
        let id: UUID
        let poolID: PoolID
        let sessionKey: SessionKey
        let policy: MCPAccessPolicy
        let coalesceKey: CoalesceKey?
        let generation: RevocationGeneration

        private let lock = NSLock()
        private let onEvent: @Sendable (ApprovalPromptEvent) -> Void
        private var didEmitFinished = false
        private var outcome: PromptOutcome?
        private var continuation: CheckedContinuation<PromptOutcome, Never>?
        private var workerTask: Task<Void, Never>?
        private var timeoutTask: Task<Void, Never>?
        private var waiters: Set<UUID> = []

        init(
            id: UUID,
            poolID: PoolID,
            sessionKey: SessionKey,
            policy: MCPAccessPolicy,
            coalesceKey: CoalesceKey?,
            generation: RevocationGeneration,
            onEvent: @escaping @Sendable (ApprovalPromptEvent) -> Void
        ) {
            self.id = id
            self.poolID = poolID
            self.sessionKey = sessionKey
            self.policy = policy
            self.coalesceKey = coalesceKey
            self.generation = generation
            self.onEvent = onEvent
        }

        var isResolved: Bool {
            lock.lock()
            defer { lock.unlock() }
            return outcome != nil
        }

        func start(
            request: ApprovalConfirmationRequest,
            timeout: Duration,
            biometricEnabled: Bool,
            authenticator: any BiometricAuthenticator,
            confirmHandler: ApprovalConfirmHandler?
        ) {
            if confirmHandler == nil && !biometricEnabled {
                resolve(with: .denied(.authenticationUnavailable("Interactive approval is disabled")))
                return
            }

            let worker = Task.detached(priority: .userInitiated) { [weak self] in
                guard let self else { return }
                var grantSession: Bool
                if case .requireApprovalPerSession = request.policy {
                    grantSession = true
                } else {
                    grantSession = false
                }

                if let confirmHandler {
                    let decision = await confirmHandler(request)
                    if Task.isCancelled || self.isResolved {
                        return
                    }
                    switch decision {
                    case .deny(let reason):
                        self.resolve(with: .denied(reason))
                        return
                    case .approveOnce:
                        grantSession = false
                    case .approveForSession:
                        if case .requireApprovalPerSession = request.policy {
                            grantSession = true
                        } else {
                            grantSession = false
                        }
                    }
                }

                if biometricEnabled {
                    if Task.isCancelled || self.isResolved {
                        return
                    }
                    let reason = LocalAuthApprovalGate.biometricReason(for: request, grantSession: grantSession)
                    let authResult = await authenticator.evaluate(reason: reason)
                    if Task.isCancelled || self.isResolved {
                        return
                    }
                    switch authResult {
                    case .authenticated:
                        self.resolve(with: .approved(grantSession: grantSession))
                    case .denied(let denial):
                        self.resolve(with: .denied(denial))
                    }
                    return
                }

                self.resolve(with: .approved(grantSession: grantSession))
            }

            let timer = Task.detached(priority: .userInitiated) { [weak self] in
                do {
                    try await Task.sleep(for: timeout)
                } catch {
                    return
                }
                self?.resolve(with: .denied(.timedOut))
            }

            let alreadyResolved: Bool
            lock.lock()
            if self.outcome != nil {
                alreadyResolved = true
            } else {
                self.workerTask = worker
                self.timeoutTask = timer
                alreadyResolved = false
            }
            lock.unlock()

            if alreadyResolved {
                worker.cancel()
                timer.cancel()
            }
        }

        func waitForOutcome() async -> PromptOutcome {
            await withCheckedContinuation { continuation in
                let existing: PromptOutcome?
                lock.lock()
                if let resolved = self.outcome {
                    existing = resolved
                } else {
                    self.continuation = continuation
                    existing = nil
                }
                lock.unlock()

                if let existing {
                    continuation.resume(returning: existing)
                }
            }
        }

        private struct ResolutionEffects {
            let continuation: CheckedContinuation<PromptOutcome, Never>?
            let worker: Task<Void, Never>?
            let timer: Task<Void, Never>?
            let shouldEmitFinished: Bool
            let outcome: PromptOutcome
        }

        func resolve(with newOutcome: PromptOutcome) {
            lock.lock()
            let effects = resolveLocked(with: newOutcome)
            lock.unlock()
            completeResolution(effects)
        }

        private func resolveLocked(with newOutcome: PromptOutcome) -> ResolutionEffects? {
            if self.outcome != nil {
                return nil
            }
            self.outcome = newOutcome
            let cont = self.continuation
            self.continuation = nil
            let worker = self.workerTask
            self.workerTask = nil
            let timer = self.timeoutTask
            self.timeoutTask = nil
            let shouldEmitFinished: Bool
            if !self.didEmitFinished {
                self.didEmitFinished = true
                shouldEmitFinished = true
            } else {
                shouldEmitFinished = false
            }
            return ResolutionEffects(
                continuation: cont,
                worker: worker,
                timer: timer,
                shouldEmitFinished: shouldEmitFinished,
                outcome: newOutcome
            )
        }

        private func completeResolution(_ effects: ResolutionEffects?) {
            guard let effects else { return }
            effects.worker?.cancel()
            effects.timer?.cancel()
            if effects.shouldEmitFinished {
                onEvent(.promptFinished(id: id))
            }
            effects.continuation?.resume(returning: effects.outcome)
        }

        func addWaiter() -> UUID {
            let waiterID = UUID()
            lock.lock()
            waiters.insert(waiterID)
            lock.unlock()
            return waiterID
        }

        func addWaiterIfCoalescable() -> UUID? {
            let waiterID = UUID()
            lock.lock()
            let allowed: Bool
            switch outcome {
            case nil, .approved(grantSession: true):
                allowed = true
            case .approved(grantSession: false), .denied:
                allowed = false
            }
            if allowed {
                waiters.insert(waiterID)
            }
            lock.unlock()
            return allowed ? waiterID : nil
        }

        func removeWaiter(_ waiterID: UUID) {
            lock.lock()
            waiters.remove(waiterID)
            let effects: ResolutionEffects?
            if waiters.isEmpty && outcome == nil {
                effects = resolveLocked(with: .denied(.userRejected))
            } else {
                effects = nil
            }
            lock.unlock()
            completeResolution(effects)
        }

        func cancelSuperseded() {
            resolve(with: .denied(.userRejected))
        }
    }

    private final class WaiterState: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<ApprovalDecision, Never>?
        private var resolvedDecision: ApprovalDecision?

        func wait() async -> ApprovalDecision {
            await withCheckedContinuation { continuation in
                let existing: ApprovalDecision?
                lock.lock()
                if let resolved = resolvedDecision {
                    existing = resolved
                } else {
                    self.continuation = continuation
                    existing = nil
                }
                lock.unlock()
                if let existing {
                    continuation.resume(returning: existing)
                }
            }
        }

        func resolve(_ decision: ApprovalDecision) -> Bool {
            lock.lock()
            guard resolvedDecision == nil else {
                lock.unlock()
                return false
            }
            resolvedDecision = decision
            let cont = continuation
            continuation = nil
            lock.unlock()
            cont?.resume(returning: decision)
            return true
        }
    }

    private struct ActivePrompt: Sendable {
        let controller: PromptController
        let decisionTask: Task<ApprovalDecision, Never>
    }

    private let clock: any VaultClock
    private let promptTimeout: Duration
    private let biometricEnabled: Bool
    private let authenticator: any BiometricAuthenticator
    private let confirmHandler: ApprovalConfirmHandler?
    private let onEvent: @Sendable (ApprovalPromptEvent) -> Void

    private var sessions: [SessionKey: ActiveApprovalSession] = [:]
    private var activePrompts: [UUID: ActivePrompt] = [:]
    private var coalescedSessionPrompts: [CoalesceKey: UUID] = [:]
    private var globalRevocationGeneration: UInt64 = 0
    private var poolRevocationGenerations: [PoolID: UInt64] = [:]
    private var sessionKeyRevocationGenerations: [SessionKey: UInt64] = [:]

    internal init(
        clock: any VaultClock,
        promptTimeout: Duration = .seconds(60),
        biometricEnabled: Bool = true,
        authenticator: any BiometricAuthenticator = SystemBiometricAuthenticator(),
        confirmHandler: ApprovalConfirmHandler? = nil,
        onEvent: @escaping @Sendable (ApprovalPromptEvent) -> Void = { _ in }
    ) {
        self.clock = clock
        self.promptTimeout = promptTimeout
        self.biometricEnabled = biometricEnabled
        self.authenticator = authenticator
        self.confirmHandler = confirmHandler
        self.onEvent = onEvent
    }

    deinit {
        for entry in activePrompts.values {
            entry.controller.cancelSuperseded()
        }
    }

    nonisolated var requiresHumanAuthentication: Bool {
        biometricEnabled
    }

    nonisolated func authenticateHuman(reason: String) async -> BiometricAuthResult {
        guard biometricEnabled else {
            return .authenticated
        }
        return await authenticator.evaluate(reason: reason)
    }

    func authorize(_ request: AccessApprovalRequest) async -> ApprovalDecision {
        switch request.policy {
        case .hidden:
            return .denied(.userRejected)
        case .autoApprove:
            return .approvedAuto
        case .requireApprovalPerSession, .requireApprovalEachTime:
            break
        }

        while true {
            if Task.isCancelled {
                return .denied(.userRejected)
            }
            let now = clock.now()
            pruneExpiredSessions(at: now)

            let sessionKey = SessionKey(poolID: request.poolID, grantKey: request.peer.grantKey)
            let coalesceKey: CoalesceKey?
            if case .requireApprovalPerSession = request.policy {
                if let existing = sessions[sessionKey], existing.isValid(at: now) {
                    return .approvedByCachedSession(existing.id, expiresAt: existing.expiresAt)
                }
                coalesceKey = CoalesceKey(
                    poolID: request.poolID,
                    grantKey: request.peer.grantKey,
                    operationDescription: request.operationDescription,
                    reportedKeyHint: request.reportedKeyHint,
                    exhaustionReason: request.exhaustionReason
                )
            } else {
                coalesceKey = nil
            }

            let generationSnapshot = currentGenerations(for: sessionKey)
            if let coalesceKey,
               let inFlightID = coalescedSessionPrompts[coalesceKey],
               let inFlight = activePrompts[inFlightID],
               inFlight.controller.policy == request.policy,
               inFlight.controller.generation == generationSnapshot,
               let waiterID = inFlight.controller.addWaiterIfCoalescable() {
                let coalescedDecision = await awaitDecision(
                    controller: inFlight.controller,
                    decisionTask: inFlight.decisionTask,
                    waiterID: waiterID
                )
                if Task.isCancelled {
                    return .denied(.userRejected)
                }
                if case .approvedByUser(session: nil) = coalescedDecision {
                    continue
                }
                return coalescedDecision
            }

            let promptID = UUID()
            let timeout = promptTimeout
            let biometric = biometricEnabled
            let auth = authenticator
            let confirm = confirmHandler
            let eventHandler = onEvent
            let sessionDuration = sessionDuration(for: request.policy)

            let notice = PendingApprovalNotice(
                id: promptID,
                poolID: request.poolID,
                poolSlug: request.poolSlug,
                peer: request.peer,
                operationDescription: request.operationDescription,
                reportedKeyHint: request.reportedKeyHint,
                exhaustionReason: request.exhaustionReason,
                sessionDuration: sessionDuration,
                requestedAt: now
            )

            let confirmRequest = ApprovalConfirmationRequest(
                id: promptID,
                poolID: request.poolID,
                poolSlug: request.poolSlug,
                poolDisplayName: request.poolDisplayName,
                policy: request.policy,
                peer: request.peer,
                operationDescription: request.operationDescription,
                reportedKeyHint: request.reportedKeyHint,
                exhaustionReason: request.exhaustionReason,
                sessionDuration: sessionDuration,
                requestedAt: now
            )

            let controller = PromptController(
                id: promptID,
                poolID: request.poolID,
                sessionKey: sessionKey,
                policy: request.policy,
                coalesceKey: coalesceKey,
                generation: generationSnapshot,
                onEvent: eventHandler
            )
            let waiterID = controller.addWaiter()

            let decisionTask = Task.detached(priority: .userInitiated) { [weak self] () -> ApprovalDecision in
                let outcome = await controller.waitForOutcome()
                guard let self else {
                    return .denied(.userRejected)
                }
                return await self.finalizePrompt(
                    sessionKey: sessionKey,
                    coalesceKey: coalesceKey,
                    promptID: promptID,
                    generationBefore: generationSnapshot,
                    request: request,
                    outcome: outcome
                )
            }

            activePrompts[promptID] = ActivePrompt(controller: controller, decisionTask: decisionTask)
            if let coalesceKey {
                coalescedSessionPrompts[coalesceKey] = promptID
            }

            eventHandler(.promptStarted(notice))
            controller.start(
                request: confirmRequest,
                timeout: timeout,
                biometricEnabled: biometric,
                authenticator: auth,
                confirmHandler: confirm
            )

            return await awaitDecision(
                controller: controller,
                decisionTask: decisionTask,
                waiterID: waiterID
            )
        }
    }

    private nonisolated func awaitDecision(
        controller: PromptController,
        decisionTask: Task<ApprovalDecision, Never>,
        waiterID: UUID
    ) async -> ApprovalDecision {
        let waiter = WaiterState()
        let bridgeTask = Task.detached(priority: .userInitiated) {
            let decision = await decisionTask.value
            _ = waiter.resolve(decision)
        }
        return await withTaskCancellationHandler {
            let decision = await waiter.wait()
            bridgeTask.cancel()
            return decision
        } onCancel: {
            let didCancel = waiter.resolve(.denied(.userRejected))
            bridgeTask.cancel()
            if didCancel {
                controller.removeWaiter(waiterID)
            }
        }
    }

    func activeSessions() async -> [ActiveApprovalSession] {
        pruneExpiredSessions(at: clock.now())
        return sortedSessions()
    }

    func revokeSessions(for poolID: PoolID?) async {
        let supersededControllers: [PromptController]
        if let poolID {
            poolRevocationGenerations[poolID, default: 0] &+= 1
            sessions = sessions.filter { $0.key.poolID != poolID }
            supersededControllers = activePrompts.values
                .filter { $0.controller.poolID == poolID }
                .map(\.controller)
        } else {
            globalRevocationGeneration &+= 1
            sessions.removeAll()
            supersededControllers = Array(activePrompts.values.map(\.controller))
        }

        for controller in supersededControllers {
            activePrompts.removeValue(forKey: controller.id)
            if let coalesceKey = controller.coalesceKey,
               coalescedSessionPrompts[coalesceKey] == controller.id {
                coalescedSessionPrompts.removeValue(forKey: coalesceKey)
            }
            controller.cancelSuperseded()
        }

        onEvent(.sessionsChanged(sortedSessions()))
    }

    func revokeSession(id: ApprovalSessionID) async -> Bool {
        pruneExpiredSessions(at: clock.now())
        guard let matched = sessions.first(where: { $0.value.id == id }) else {
            return false
        }

        let removedKey = matched.key
        sessions.removeValue(forKey: removedKey)
        sessionKeyRevocationGenerations[removedKey, default: 0] &+= 1

        let supersededControllers = activePrompts.values
            .filter { $0.controller.sessionKey == removedKey }
            .map(\.controller)

        for controller in supersededControllers {
            activePrompts.removeValue(forKey: controller.id)
            if let coalesceKey = controller.coalesceKey,
               coalescedSessionPrompts[coalesceKey] == controller.id {
                coalescedSessionPrompts.removeValue(forKey: coalesceKey)
            }
            controller.cancelSuperseded()
        }

        onEvent(.sessionsChanged(sortedSessions()))
        return true
    }

    private func finalizePrompt(
        sessionKey: SessionKey,
        coalesceKey: CoalesceKey?,
        promptID: UUID,
        generationBefore: RevocationGeneration,
        request: AccessApprovalRequest,
        outcome: PromptOutcome
    ) -> ApprovalDecision {
        activePrompts.removeValue(forKey: promptID)
        if let coalesceKey, coalescedSessionPrompts[coalesceKey] == promptID {
            coalescedSessionPrompts.removeValue(forKey: coalesceKey)
        }

        switch outcome {
        case .denied(let reason):
            return .denied(reason)
        case .approved(let grantSession):
            let generationNow = currentGenerations(for: sessionKey)
            if generationNow != generationBefore {
                return .denied(.userRejected)
            }

            if grantSession, case .requireApprovalPerSession(let duration) = request.policy {
                let grantedAt = clock.now()
                let session = ActiveApprovalSession(
                    poolID: request.poolID,
                    poolSlug: request.poolSlug,
                    grantKey: request.peer.grantKey,
                    agentDisplayName: request.peer.displayName,
                    grantedAt: grantedAt,
                    expiresAt: grantedAt.addingTimeInterval(duration.timeInterval)
                )
                sessions[sessionKey] = session
                pruneExpiredSessions(at: grantedAt)
                onEvent(.sessionsChanged(sortedSessions()))
                return .approvedByUser(session: session)
            }

            return .approvedByUser(session: nil)
        }
    }

    private func currentGenerations(for sessionKey: SessionKey) -> RevocationGeneration {
        RevocationGeneration(
            global: globalRevocationGeneration,
            pool: poolRevocationGenerations[sessionKey.poolID, default: 0],
            sessionKey: sessionKeyRevocationGenerations[sessionKey, default: 0]
        )
    }

    private func pruneExpiredSessions(at now: Date) {
        let beforeCount = sessions.count
        sessions = sessions.filter { $0.value.isValid(at: now) }
        if sessions.count != beforeCount {
            onEvent(.sessionsChanged(sortedSessions()))
        }
    }

    private func sortedSessions() -> [ActiveApprovalSession] {
        sessions.values.sorted { lhs, rhs in
            if lhs.expiresAt != rhs.expiresAt {
                return lhs.expiresAt < rhs.expiresAt
            }
            return lhs.id.rawValue.uuidString < rhs.id.rawValue.uuidString
        }
    }

    private func sessionDuration(for policy: MCPAccessPolicy) -> SessionDuration? {
        if case .requireApprovalPerSession(let duration) = policy {
            return duration
        }
        return nil
    }

    private static func biometricReason(
        for request: ApprovalConfirmationRequest,
        grantSession: Bool
    ) -> String {
        let scopeNote: String
        if grantSession, let duration = request.sessionDuration {
            scopeNote = " for \(duration.seconds / 60)m session"
        } else {
            scopeNote = " (once)"
        }
        return "Allow \(request.peer.displayName) (PID \(request.peer.pid)) to run \(request.operationDescription) on pool '\(request.poolSlug.rawValue)'\(scopeNote)"
    }
}
