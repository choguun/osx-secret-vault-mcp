import Foundation

public enum MCPAccessPolicy: Equatable, Hashable, Sendable, Codable {
    case hidden
    case autoApprove
    case requireApprovalEachTime
    case requireApprovalPerSession(duration: SessionDuration)

    public var isVisibleToMCP: Bool {
        switch self {
        case .hidden: false
        case .autoApprove, .requireApprovalEachTime, .requireApprovalPerSession: true
        }
    }
}

public enum ExhaustionReason: String, Equatable, Hashable, Sendable, Codable, CaseIterable {
    case rateLimit429 = "rate_limit_429"
    case quotaExceeded = "quota_exceeded"
    case billingDisabled = "billing_disabled"
    case invalidAuth401 = "invalid_auth_401"
    case manual = "manual"

    public var isPermanentByDefault: Bool {
        switch self {
        case .billingDisabled, .invalidAuth401: true
        case .rateLimit429, .quotaExceeded, .manual: false
        }
    }
}

public struct CooldownPolicy: Equatable, Hashable, Sendable, Codable {
    public let baseSeconds: Int
    public let maxBackoffSeconds: Int
    public let minClampSeconds: Int
    public let maxClampSeconds: Int
    public let strikeDecaySeconds: Int

    public init(
        baseSeconds: Int,
        maxBackoffSeconds: Int,
        minClampSeconds: Int = 10,
        maxClampSeconds: Int = 30 * 24 * 3600,
        strikeDecaySeconds: Int = 3600
    ) throws(ValidationError) {
        guard baseSeconds >= 1 else {
            throw .invalidCooldownPolicy("baseSeconds must be >= 1")
        }
        guard maxBackoffSeconds >= baseSeconds else {
            throw .invalidCooldownPolicy("maxBackoffSeconds must be >= baseSeconds")
        }
        guard minClampSeconds >= 1 else {
            throw .invalidCooldownPolicy("minClampSeconds must be >= 1")
        }
        guard maxClampSeconds >= minClampSeconds else {
            throw .invalidCooldownPolicy("maxClampSeconds must be >= minClampSeconds")
        }
        guard strikeDecaySeconds >= 1 else {
            throw .invalidCooldownPolicy("strikeDecaySeconds must be >= 1")
        }
        self.baseSeconds = baseSeconds
        self.maxBackoffSeconds = maxBackoffSeconds
        self.minClampSeconds = minClampSeconds
        self.maxClampSeconds = maxClampSeconds
        self.strikeDecaySeconds = strikeDecaySeconds
    }

    private init(
        uncheckedBaseSeconds: Int,
        maxBackoffSeconds: Int,
        minClampSeconds: Int,
        maxClampSeconds: Int,
        strikeDecaySeconds: Int
    ) {
        self.baseSeconds = uncheckedBaseSeconds
        self.maxBackoffSeconds = maxBackoffSeconds
        self.minClampSeconds = minClampSeconds
        self.maxClampSeconds = maxClampSeconds
        self.strikeDecaySeconds = strikeDecaySeconds
    }

    public static let `default` = CooldownPolicy(
        uncheckedBaseSeconds: 60,
        maxBackoffSeconds: 6 * 3600,
        minClampSeconds: 10,
        maxClampSeconds: 30 * 24 * 3600,
        strikeDecaySeconds: 3600
    )

    public init(baseCooldown: CooldownDuration) {
        let base = baseCooldown.seconds
        self.init(
            uncheckedBaseSeconds: base,
            maxBackoffSeconds: max(base, 6 * 3600),
            minClampSeconds: min(base, 10),
            maxClampSeconds: max(base, 30 * 24 * 3600),
            strikeDecaySeconds: 3600
        )
    }

    public func resolveCooldownUntil(
        now: Date,
        previousStrikes: Int,
        lastCooldownEndedAt: Date?,
        callerRetryAfter: CooldownDuration?,
        callerResetAt: Date?
    ) -> (until: Date, nextStrikes: Int) {
        let effectiveStrikes: Int
        if let lastEnded = lastCooldownEndedAt,
           now.timeIntervalSince(lastEnded) >= TimeInterval(strikeDecaySeconds) {
            effectiveStrikes = 0
        } else {
            effectiveStrikes = max(0, previousStrikes)
        }

        let resolvedSeconds: TimeInterval
        if let callerResetAt, callerResetAt > now {
            let delta = callerResetAt.timeIntervalSince(now)
            resolvedSeconds = min(max(delta, TimeInterval(minClampSeconds)), TimeInterval(maxClampSeconds))
        } else if let callerRetryAfter {
            let requested = TimeInterval(callerRetryAfter.seconds)
            resolvedSeconds = min(max(requested, TimeInterval(minClampSeconds)), TimeInterval(maxClampSeconds))
        } else {
            var backoff = baseSeconds
            if effectiveStrikes > 0 {
                for _ in 0..<min(effectiveStrikes, 30) {
                    if backoff >= maxBackoffSeconds {
                        backoff = maxBackoffSeconds
                        break
                    }
                    let (doubled, overflow) = backoff.multipliedReportingOverflow(by: 2)
                    backoff = overflow ? maxBackoffSeconds : min(doubled, maxBackoffSeconds)
                }
            }
            resolvedSeconds = TimeInterval(backoff)
        }

        return (
            until: now.addingTimeInterval(resolvedSeconds),
            nextStrikes: min(effectiveStrikes, Int.max - 1) + 1
        )
    }

    private enum CodingKeys: String, CodingKey {
        case baseSeconds
        case maxBackoffSeconds
        case minClampSeconds
        case maxClampSeconds
        case strikeDecaySeconds
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let baseSeconds = try container.decode(Int.self, forKey: .baseSeconds)
        let maxBackoffSeconds = try container.decode(Int.self, forKey: .maxBackoffSeconds)
        let minClampSeconds = try container.decode(Int.self, forKey: .minClampSeconds)
        let maxClampSeconds = try container.decode(Int.self, forKey: .maxClampSeconds)
        let strikeDecaySeconds = try container.decode(Int.self, forKey: .strikeDecaySeconds)
        do {
            try self.init(
                baseSeconds: baseSeconds,
                maxBackoffSeconds: maxBackoffSeconds,
                minClampSeconds: minClampSeconds,
                maxClampSeconds: maxClampSeconds,
                strikeDecaySeconds: strikeDecaySeconds
            )
        } catch {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Invalid CooldownPolicy: \(error)"
                )
            )
        }
    }
}

public enum LogicalKeyAvailability: Equatable, Hashable, Sendable, Codable {
    case healthy
    case coolingDown(since: Date, until: Date, reason: ExhaustionReason, strikes: Int)
    case exhausted(since: Date, reason: ExhaustionReason)
    case disabled(since: Date)

    public var keyAvailability: KeyAvailability {
        switch self {
        case .healthy:
            return .healthy
        case .coolingDown(let since, let until, let reason, let strikes):
            return .coolingDown(since: since, until: until, reason: reason, strikes: strikes)
        case .exhausted(let since, let reason):
            return .exhausted(since: since, reason: reason)
        case .disabled(let since):
            return .disabled(since: since)
        }
    }
}

public enum KeyAvailability: Equatable, Hashable, Sendable, Codable {
    case healthy
    case coolingDown(since: Date, until: Date, reason: ExhaustionReason, strikes: Int)
    case exhausted(since: Date, reason: ExhaustionReason)
    case disabled(since: Date)
    case missingFromKeychain(detectedAt: Date, prior: LogicalKeyAvailability)

    public var logicalAvailability: LogicalKeyAvailability {
        switch self {
        case .healthy:
            return .healthy
        case .coolingDown(let since, let until, let reason, let strikes):
            return .coolingDown(since: since, until: until, reason: reason, strikes: strikes)
        case .exhausted(let since, let reason):
            return .exhausted(since: since, reason: reason)
        case .disabled(let since):
            return .disabled(since: since)
        case .missingFromKeychain(_, let prior):
            return prior
        }
    }
}

public enum EnvFileFormat: String, Equatable, Hashable, Sendable, Codable, CaseIterable {
    case dotenv
    case shellExport
}

public enum EnvSyncStatus: Equatable, Hashable, Sendable, Codable {
    case pending
    case synced(keyID: KeyID, at: Date)
    case unchanged(keyID: KeyID, at: Date)
    case skippedAllExhausted
    case failed(at: Date, reason: EnvSyncFailureReason)

    public var isFailure: Bool {
        if case .failed = self { return true }
        return false
    }
}

public struct EnvSyncOwnershipKey: Equatable, Hashable, Sendable, Codable {
    public let filePath: AbsoluteFilePath
    public let variableName: EnvVarName

    public init(filePath: AbsoluteFilePath, variableName: EnvVarName) {
        self.filePath = filePath
        self.variableName = variableName
    }
}

public struct EnvSyncTarget: Equatable, Hashable, Sendable, Codable, Identifiable {
    public let id: UUID
    public var filePath: AbsoluteFilePath
    public var variableName: EnvVarName
    public var format: EnvFileFormat
    public var lastSyncStatus: EnvSyncStatus

    public init(
        id: UUID = UUID(),
        filePath: AbsoluteFilePath,
        variableName: EnvVarName,
        format: EnvFileFormat,
        lastSyncStatus: EnvSyncStatus = .pending
    ) {
        self.id = id
        self.filePath = filePath
        self.variableName = variableName
        self.format = format
        self.lastSyncStatus = lastSyncStatus
    }

    public var ownershipKey: EnvSyncOwnershipKey {
        EnvSyncOwnershipKey(filePath: filePath, variableName: variableName)
    }
}

public struct KeySlot: Equatable, Hashable, Sendable, Codable, Identifiable {
    public let id: KeyID
    public var label: String
    public var fingerprint: KeyFingerprint
    public var availability: KeyAvailability
    public var quotaHitCount: Int
    public var consecutiveStrikes: Int
    public var readCount: Int
    public let createdAt: Date
    public var lastActivatedAt: Date?
    public var lastUsedAt: Date?
    public var lastExhaustedAt: Date?
    public var lastCooldownEndedAt: Date?

    public init(
        id: KeyID = KeyID(),
        label: String,
        fingerprint: KeyFingerprint,
        availability: KeyAvailability = .healthy,
        quotaHitCount: Int = 0,
        consecutiveStrikes: Int = 0,
        readCount: Int = 0,
        createdAt: Date,
        lastActivatedAt: Date? = nil,
        lastUsedAt: Date? = nil,
        lastExhaustedAt: Date? = nil,
        lastCooldownEndedAt: Date? = nil
    ) {
        self.id = id
        self.label = label
        self.fingerprint = fingerprint
        self.availability = availability
        self.quotaHitCount = quotaHitCount
        self.consecutiveStrikes = consecutiveStrikes
        self.readCount = readCount
        self.createdAt = createdAt
        self.lastActivatedAt = lastActivatedAt
        self.lastUsedAt = lastUsedAt
        self.lastExhaustedAt = lastExhaustedAt
        self.lastCooldownEndedAt = lastCooldownEndedAt
    }
}

public struct SecretPool: Equatable, Hashable, Sendable, Codable, Identifiable {
    public let id: PoolID
    public var slug: PoolSlug
    public var displayName: String
    public var note: String
    public var accessPolicy: MCPAccessPolicy
    public var cooldownPolicy: CooldownPolicy
    public var circuitBreaker: RotationCircuitBreakerPolicy?
    public var recentRotationTimestamps: [Date]
    public var envSyncTargets: [EnvSyncTarget]
    public var slots: [KeySlot]
    public var activeKeyID: KeyID?
    public var epoch: RotationEpoch
    public let createdAt: Date
    public var updatedAt: Date

    public init(
        id: PoolID = PoolID(),
        slug: PoolSlug,
        displayName: String,
        note: String = "",
        accessPolicy: MCPAccessPolicy,
        cooldownPolicy: CooldownPolicy = .default,
        circuitBreaker: RotationCircuitBreakerPolicy? = nil,
        recentRotationTimestamps: [Date] = [],
        envSyncTargets: [EnvSyncTarget] = [],
        slots: [KeySlot] = [],
        activeKeyID: KeyID? = nil,
        epoch: RotationEpoch = .initial,
        createdAt: Date,
        updatedAt: Date
    ) {
        self.id = id
        self.slug = slug
        self.displayName = displayName
        self.note = note
        self.accessPolicy = accessPolicy
        self.cooldownPolicy = cooldownPolicy
        self.circuitBreaker = circuitBreaker
        self.recentRotationTimestamps = recentRotationTimestamps
        self.envSyncTargets = envSyncTargets
        self.slots = slots
        self.activeKeyID = activeKeyID
        self.epoch = epoch
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case slug
        case displayName
        case note
        case accessPolicy
        case cooldownPolicy
        case circuitBreaker
        case recentRotationTimestamps
        case envSyncTargets
        case slots
        case activeKeyID
        case epoch
        case createdAt
        case updatedAt
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(PoolID.self, forKey: .id)
        self.slug = try container.decode(PoolSlug.self, forKey: .slug)
        self.displayName = try container.decode(String.self, forKey: .displayName)
        self.note = try container.decode(String.self, forKey: .note)
        self.accessPolicy = try container.decode(MCPAccessPolicy.self, forKey: .accessPolicy)
        self.cooldownPolicy = try container.decode(CooldownPolicy.self, forKey: .cooldownPolicy)
        self.circuitBreaker = try container.decodeIfPresent(
            RotationCircuitBreakerPolicy.self,
            forKey: .circuitBreaker
        )
        self.recentRotationTimestamps = try container.decodeIfPresent(
            [Date].self,
            forKey: .recentRotationTimestamps
        ) ?? []
        self.envSyncTargets = try container.decode([EnvSyncTarget].self, forKey: .envSyncTargets)
        self.slots = try container.decode([KeySlot].self, forKey: .slots)
        self.activeKeyID = try container.decodeIfPresent(KeyID.self, forKey: .activeKeyID)
        self.epoch = try container.decode(RotationEpoch.self, forKey: .epoch)
        self.createdAt = try container.decode(Date.self, forKey: .createdAt)
        self.updatedAt = try container.decode(Date.self, forKey: .updatedAt)
    }
}

public enum CircuitBreakerStatus: Equatable, Hashable, Sendable {
    case disabled
    case closed(recentCount: Int, limit: Int, windowSeconds: Int)
    case open(retryAfterSeconds: Int, limit: Int, windowSeconds: Int)
}

public enum PoolReadiness: Equatable, Hashable, Sendable {
    case empty
    case ready(active: KeySlot, healthyCount: Int, coolingDownCount: Int)
    case allExhausted(nextRecoveryAt: Date, coolingDownCount: Int)
    case allUnavailable
}

public struct PeerGrantKey: Equatable, Hashable, Sendable, Codable {
    public let pid: Int32
    public let executablePath: String

    public init(pid: Int32, executablePath: String) {
        self.pid = pid
        self.executablePath = executablePath
    }
}

public struct AgentPeer: Equatable, Hashable, Sendable, Codable {
    public let pid: Int32
    public let executablePath: String
    public let displayName: String
    public let viaSelfRelay: Bool
    public let uid: UInt32
    public var reportedClientName: String?
    public var reportedClientVersion: String?

    public init(
        pid: Int32,
        executablePath: String,
        displayName: String,
        viaSelfRelay: Bool,
        uid: UInt32,
        reportedClientName: String? = nil,
        reportedClientVersion: String? = nil
    ) {
        self.pid = pid
        self.executablePath = executablePath
        self.displayName = displayName
        self.viaSelfRelay = viaSelfRelay
        self.uid = uid
        self.reportedClientName = reportedClientName
        self.reportedClientVersion = reportedClientVersion
    }

    public var grantKey: PeerGrantKey {
        PeerGrantKey(pid: pid, executablePath: executablePath)
    }
}

public enum CallerIdentity: Equatable, Hashable, Sendable, Codable {
    case humanApp
    case mcpAgent(AgentPeer)
}

public struct VaultSnapshot: Equatable, Sendable, Codable {
    public static let currentSchemaVersion = 1

    public let schemaVersion: Int
    public var pools: [SecretPool]
    public var evaluatedAt: Date

    public init(
        schemaVersion: Int = VaultSnapshot.currentSchemaVersion,
        pools: [SecretPool],
        evaluatedAt: Date
    ) {
        self.schemaVersion = schemaVersion
        self.pools = pools
        self.evaluatedAt = evaluatedAt
    }

    public static func empty(at now: Date) -> VaultSnapshot {
        VaultSnapshot(schemaVersion: currentSchemaVersion, pools: [], evaluatedAt: now)
    }

    public func pool(id: PoolID) -> SecretPool? {
        pools.first { $0.id == id }
    }

    public func pool(slug: PoolSlug) -> SecretPool? {
        pools.first { $0.slug == slug }
    }
}

public struct ReconciliationReport: Equatable, Hashable, Sendable, Codable {
    public let newlyMissingKeys: [KeyID]
    public let restoredKeys: [KeyID]
    public let orphanedKeyIDs: [KeyID]

    public init(
        newlyMissingKeys: [KeyID] = [],
        restoredKeys: [KeyID] = [],
        orphanedKeyIDs: [KeyID] = []
    ) {
        self.newlyMissingKeys = newlyMissingKeys
        self.restoredKeys = restoredKeys
        self.orphanedKeyIDs = orphanedKeyIDs
    }

    public var hasFindings: Bool {
        !newlyMissingKeys.isEmpty || !restoredKeys.isEmpty || !orphanedKeyIDs.isEmpty
    }
}

public struct CreatePoolInput: Equatable, Sendable {
    public let slug: PoolSlug
    public let displayName: String
    public let note: String
    public let accessPolicy: MCPAccessPolicy
    public let cooldownPolicy: CooldownPolicy
    public let circuitBreaker: RotationCircuitBreakerPolicy?
    public let envSyncTargets: [EnvSyncTarget]

    public init(
        slug: PoolSlug,
        displayName: String,
        note: String = "",
        accessPolicy: MCPAccessPolicy,
        cooldownPolicy: CooldownPolicy = .default,
        circuitBreaker: RotationCircuitBreakerPolicy? = nil,
        envSyncTargets: [EnvSyncTarget] = []
    ) {
        self.slug = slug
        self.displayName = displayName
        self.note = note
        self.accessPolicy = accessPolicy
        self.cooldownPolicy = cooldownPolicy
        self.circuitBreaker = circuitBreaker
        self.envSyncTargets = envSyncTargets
    }
}

public struct UpdatePoolInput: Equatable, Sendable {
    public let slug: PoolSlug
    public let displayName: String
    public let note: String
    public let accessPolicy: MCPAccessPolicy
    public let cooldownPolicy: CooldownPolicy
    public let circuitBreaker: RotationCircuitBreakerPolicy?
    public let envSyncTargets: [EnvSyncTarget]

    public init(
        slug: PoolSlug,
        displayName: String,
        note: String = "",
        accessPolicy: MCPAccessPolicy,
        cooldownPolicy: CooldownPolicy,
        circuitBreaker: RotationCircuitBreakerPolicy? = nil,
        envSyncTargets: [EnvSyncTarget]
    ) {
        self.slug = slug
        self.displayName = displayName
        self.note = note
        self.accessPolicy = accessPolicy
        self.cooldownPolicy = cooldownPolicy
        self.circuitBreaker = circuitBreaker
        self.envSyncTargets = envSyncTargets
    }
}

public struct ActiveSecretLease: Sendable {
    public let poolSlug: PoolSlug
    public let keyID: KeyID
    public let label: String
    public let fingerprint: KeyFingerprint
    public let epoch: RotationEpoch
    public let secret: SecretMaterial
    public let envSyncStatuses: [EnvSyncStatus]

    public init(
        poolSlug: PoolSlug,
        keyID: KeyID,
        label: String,
        fingerprint: KeyFingerprint,
        epoch: RotationEpoch,
        secret: SecretMaterial,
        envSyncStatuses: [EnvSyncStatus] = []
    ) {
        self.poolSlug = poolSlug
        self.keyID = keyID
        self.label = label
        self.fingerprint = fingerprint
        self.epoch = epoch
        self.secret = secret
        self.envSyncStatuses = envSyncStatuses
    }
}

public enum QuotaRotationOutcome: Sendable {
    case rotated(previousKeyID: KeyID, active: ActiveSecretLease)
    case alreadyRotated(reportedKeyID: KeyID, active: ActiveSecretLease)
    case staleEpoch(reportedKeyID: KeyID, active: ActiveSecretLease)
    case poolExhausted(reportedKeyID: KeyID, nextRecoveryAt: Date?, coolingDownCount: Int)
}

public struct PoolSummary: Equatable, Sendable {
    public let slug: PoolSlug
    public let displayName: String
    public let note: String
    public let readiness: PoolReadiness
    public let totalKeyCount: Int
    public let epoch: RotationEpoch
    public let accessPolicy: MCPAccessPolicy
    public let envSyncTargetCount: Int
    public let hasEnvSyncError: Bool

    public init(
        slug: PoolSlug,
        displayName: String,
        note: String,
        readiness: PoolReadiness,
        totalKeyCount: Int,
        epoch: RotationEpoch,
        accessPolicy: MCPAccessPolicy,
        envSyncTargetCount: Int,
        hasEnvSyncError: Bool
    ) {
        self.slug = slug
        self.displayName = displayName
        self.note = note
        self.readiness = readiness
        self.totalKeyCount = totalKeyCount
        self.epoch = epoch
        self.accessPolicy = accessPolicy
        self.envSyncTargetCount = envSyncTargetCount
        self.hasEnvSyncError = hasEnvSyncError
    }
}

public struct KeySlotStatus: Equatable, Sendable {
    public let keyID: KeyID
    public let label: String
    public let fingerprint: KeyFingerprint
    public let effectiveAvailability: KeyAvailability
    public let isActive: Bool
    public let quotaHitCount: Int
    public let consecutiveStrikes: Int
    public let readCount: Int
    public let lastUsedAt: Date?

    public init(
        keyID: KeyID,
        label: String,
        fingerprint: KeyFingerprint,
        effectiveAvailability: KeyAvailability,
        isActive: Bool,
        quotaHitCount: Int,
        consecutiveStrikes: Int,
        readCount: Int,
        lastUsedAt: Date?
    ) {
        self.keyID = keyID
        self.label = label
        self.fingerprint = fingerprint
        self.effectiveAvailability = effectiveAvailability
        self.isActive = isActive
        self.quotaHitCount = quotaHitCount
        self.consecutiveStrikes = consecutiveStrikes
        self.readCount = readCount
        self.lastUsedAt = lastUsedAt
    }
}

public struct PoolDetailedStatus: Equatable, Sendable {
    public let slug: PoolSlug
    public let displayName: String
    public let note: String
    public let readiness: PoolReadiness
    public let epoch: RotationEpoch
    public let accessPolicy: MCPAccessPolicy
    public let cooldownPolicy: CooldownPolicy
    public let envSyncTargetCount: Int
    public let hasEnvSyncError: Bool
    public let slots: [KeySlotStatus]

    public init(
        slug: PoolSlug,
        displayName: String,
        note: String,
        readiness: PoolReadiness,
        epoch: RotationEpoch,
        accessPolicy: MCPAccessPolicy,
        cooldownPolicy: CooldownPolicy,
        envSyncTargetCount: Int,
        hasEnvSyncError: Bool,
        slots: [KeySlotStatus]
    ) {
        self.slug = slug
        self.displayName = displayName
        self.note = note
        self.readiness = readiness
        self.epoch = epoch
        self.accessPolicy = accessPolicy
        self.cooldownPolicy = cooldownPolicy
        self.envSyncTargetCount = envSyncTargetCount
        self.hasEnvSyncError = hasEnvSyncError
        self.slots = slots
    }
}

public struct ActiveApprovalSession: Equatable, Hashable, Sendable, Identifiable {
    public let id: ApprovalSessionID
    public let poolID: PoolID
    public let poolSlug: PoolSlug
    public let grantKey: PeerGrantKey
    public let agentDisplayName: String
    public let grantedAt: Date
    public let expiresAt: Date

    public init(
        id: ApprovalSessionID = ApprovalSessionID(),
        poolID: PoolID,
        poolSlug: PoolSlug,
        grantKey: PeerGrantKey,
        agentDisplayName: String,
        grantedAt: Date,
        expiresAt: Date
    ) {
        self.id = id
        self.poolID = poolID
        self.poolSlug = poolSlug
        self.grantKey = grantKey
        self.agentDisplayName = agentDisplayName
        self.grantedAt = grantedAt
        self.expiresAt = expiresAt
    }

    public func isValid(at now: Date) -> Bool {
        now < expiresAt
    }
}

public struct PendingApprovalNotice: Equatable, Sendable, Identifiable {
    public let id: UUID
    public let poolID: PoolID
    public let poolSlug: PoolSlug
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
        self.peer = peer
        self.operationDescription = operationDescription
        self.reportedKeyHint = reportedKeyHint
        self.exhaustionReason = exhaustionReason
        self.sessionDuration = sessionDuration
        self.requestedAt = requestedAt
    }
}

public enum ApprovalPromptEvent: Equatable, Sendable {
    case promptStarted(PendingApprovalNotice)
    case promptFinished(id: UUID)
    case sessionsChanged([ActiveApprovalSession])
}

public enum BackupRestoreMode: String, Equatable, Hashable, Sendable, Codable, CaseIterable {
    case merge = "merge"
    case replaceAll = "replace_all"
}

public struct BackupImportReport: Equatable, Hashable, Sendable, Codable {
    public let importedPoolCount: Int
    public let importedKeyCount: Int
    public let skippedPoolSlugs: [PoolSlug]
    public let skippedMissingSecretsCount: Int

    public init(
        importedPoolCount: Int,
        importedKeyCount: Int,
        skippedPoolSlugs: [PoolSlug] = [],
        skippedMissingSecretsCount: Int = 0
    ) {
        self.importedPoolCount = importedPoolCount
        self.importedKeyCount = importedKeyCount
        self.skippedPoolSlugs = skippedPoolSlugs
        self.skippedMissingSecretsCount = skippedMissingSecretsCount
    }
}
