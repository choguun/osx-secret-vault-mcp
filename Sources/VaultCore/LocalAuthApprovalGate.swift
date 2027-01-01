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
    func authorize(_ request: AccessApprovalRequest) async -> ApprovalDecision
    func activeSessions() async -> [ActiveApprovalSession]
    func revokeSessions(for poolID: PoolID?) async
}

internal actor LocalAuthApprovalGate: ApprovalGate {
    private struct SessionKey: Hashable, Sendable {
        let poolID: PoolID
        let grantKey: PeerGrantKey
    }

    private enum PromptOutcome: Sendable {
        case approved(grantSession: Bool)
        case denied(ApprovalDenialReason)
    }

    private struct InFlightPrompt {
        let id: UUID
        let policy: MCPAccessPolicy
        let generation: (global: UInt64, pool: UInt64)
        let task: Task<ApprovalDecision, Never>
    }

    private let clock: any VaultClock
    private let promptTimeout: Duration
    private let biometricEnabled: Bool
    private let authenticator: any BiometricAuthenticator
    private let confirmHandler: ApprovalConfirmHandler?
    private let onEvent: @Sendable (ApprovalPromptEvent) -> Void

    private var sessions: [SessionKey: ActiveApprovalSession] = [:]
    private var inFlightPrompts: [SessionKey: InFlightPrompt] = [:]
    private var globalRevocationGeneration: UInt64 = 0
    private var poolRevocationGenerations: [PoolID: UInt64] = [:]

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

    func authorize(_ request: AccessApprovalRequest) async -> ApprovalDecision {
        switch request.policy {
        case .hidden:
            return .denied(.userRejected)
        case .autoApprove:
            return .approvedAuto
        case .requireApprovalPerSession, .requireApprovalEachTime:
            break
        }

        let now = clock.now()
        pruneExpiredSessions(at: now)

        let sessionKey = SessionKey(poolID: request.poolID, grantKey: request.peer.grantKey)
        if case .requireApprovalPerSession = request.policy,
           let existing = sessions[sessionKey],
           existing.isValid(at: now) {
            return .approvedByCachedSession(existing.id, expiresAt: existing.expiresAt)
        }

        let generationSnapshot = currentGenerations(for: request.poolID)
        if let inFlight = inFlightPrompts[sessionKey],
           inFlight.policy == request.policy,
           inFlight.generation == generationSnapshot {
            return await inFlight.task.value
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

        let task = Task.detached(priority: .userInitiated) { [weak self] () -> ApprovalDecision in
            eventHandler(.promptStarted(notice))
            let outcome = await Self.runPromptWithTimeout(
                request: confirmRequest,
                timeout: timeout,
                biometricEnabled: biometric,
                authenticator: auth,
                confirmHandler: confirm
            )
            eventHandler(.promptFinished(id: promptID))
            guard let self else {
                return .denied(.userRejected)
            }
            return await self.finalizePrompt(
                key: sessionKey,
                promptID: promptID,
                generationBefore: generationSnapshot,
                request: request,
                outcome: outcome
            )
        }

        inFlightPrompts[sessionKey] = InFlightPrompt(
            id: promptID,
            policy: request.policy,
            generation: generationSnapshot,
            task: task
        )
        return await task.value
    }

    func activeSessions() async -> [ActiveApprovalSession] {
        pruneExpiredSessions(at: clock.now())
        return sortedSessions()
    }

    func revokeSessions(for poolID: PoolID?) async {
        if let poolID {
            poolRevocationGenerations[poolID, default: 0] &+= 1
            sessions = sessions.filter { $0.key.poolID != poolID }
        } else {
            globalRevocationGeneration &+= 1
            sessions.removeAll()
        }
        onEvent(.sessionsChanged(sortedSessions()))
    }

    private func finalizePrompt(
        key: SessionKey,
        promptID: UUID,
        generationBefore: (global: UInt64, pool: UInt64),
        request: AccessApprovalRequest,
        outcome: PromptOutcome
    ) -> ApprovalDecision {
        if inFlightPrompts[key]?.id == promptID {
            inFlightPrompts.removeValue(forKey: key)
        }

        switch outcome {
        case .denied(let reason):
            return .denied(reason)
        case .approved(let grantSession):
            let generationNow = currentGenerations(for: request.poolID)
            let wasRevoked = generationNow.global != generationBefore.global
                || generationNow.pool != generationBefore.pool
            if wasRevoked {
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
                sessions[key] = session
                pruneExpiredSessions(at: grantedAt)
                onEvent(.sessionsChanged(sortedSessions()))
                return .approvedByUser(session: session)
            }

            return .approvedByUser(session: nil)
        }
    }

    private func currentGenerations(for poolID: PoolID) -> (global: UInt64, pool: UInt64) {
        (globalRevocationGeneration, poolRevocationGenerations[poolID, default: 0])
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

    private static func runPromptWithTimeout(
        request: ApprovalConfirmationRequest,
        timeout: Duration,
        biometricEnabled: Bool,
        authenticator: any BiometricAuthenticator,
        confirmHandler: ApprovalConfirmHandler?
    ) async -> PromptOutcome {
        if confirmHandler == nil && !biometricEnabled {
            return .denied(.authenticationUnavailable("Interactive approval is disabled"))
        }

        return await withTaskGroup(of: PromptOutcome.self) { group in
            group.addTask {
                var grantSession: Bool
                if case .requireApprovalPerSession = request.policy {
                    grantSession = true
                } else {
                    grantSession = false
                }

                if let confirmHandler {
                    let decision = await confirmHandler(request)
                    if Task.isCancelled {
                        return .denied(.timedOut)
                    }
                    switch decision {
                    case .deny(let reason):
                        return .denied(reason)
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
                    if Task.isCancelled {
                        return .denied(.timedOut)
                    }
                    let reason = biometricReason(for: request, grantSession: grantSession)
                    let authResult = await authenticator.evaluate(reason: reason)
                    switch authResult {
                    case .authenticated:
                        return .approved(grantSession: grantSession)
                    case .denied(let denial):
                        if Task.isCancelled {
                            return .denied(.timedOut)
                        }
                        return .denied(denial)
                    }
                }

                return .approved(grantSession: grantSession)
            }

            group.addTask {
                do {
                    try await Task.sleep(for: timeout)
                    return .denied(.timedOut)
                } catch {
                    return .denied(.userRejected)
                }
            }

            let first = await group.next() ?? .denied(.timedOut)
            group.cancelAll()
            return first
        }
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
