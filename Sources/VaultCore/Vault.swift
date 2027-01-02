import Foundation
import VaultDomain

internal protocol VaultClock: Sendable {
    func now() -> Date
}

internal struct SystemClock: VaultClock {
    func now() -> Date { Date() }
}

internal struct VaultDependencies: Sendable {
    let keychain: any KeychainStore
    let stateStore: any StateFileStore
    let envSyncer: any EnvFileSyncer
    let auditLog: any AuditLogStore
    let approvalGate: any ApprovalGate
    let clock: any VaultClock
}

public actor Vault {
    public static let defaultKeychainServiceName = "com.choguun.osx-secret-vault-mcp.key.v1"

    private struct EnvTargetSignature: Equatable, Hashable, Sendable {
        let id: UUID
        let filePath: AbsoluteFilePath
        let variableName: EnvVarName
        let format: EnvFileFormat

        init(_ target: EnvSyncTarget) {
            self.id = target.id
            self.filePath = target.filePath
            self.variableName = target.variableName
            self.format = target.format
        }
    }

    private struct SecretSyncHint: Sendable {
        let epoch: RotationEpoch
        let keyID: KeyID
        let secret: SecretMaterial
    }

    private let dependencies: VaultDependencies
    private var pools: [SecretPool]
    private var reconciliationReport: ReconciliationReport
    private var snapshotSubscribers: [UUID: AsyncStream<VaultSnapshot>.Continuation] = [:]
    private var inFlightEnvSyncPools: Set<PoolID> = []
    private var pendingEnvSyncPools: Set<PoolID> = []

    public static func live(
        appSupportDirectory: URL? = nil,
        keychainService: String = Vault.defaultKeychainServiceName,
        approvalConfirmHandler: ApprovalConfirmHandler? = nil,
        biometricEnabled: Bool = true,
        promptTimeout: Duration = .seconds(60),
        onApprovalEvent: @escaping @Sendable (ApprovalPromptEvent) -> Void = { _ in }
    ) async throws(VaultError) -> Vault {
        let paths = try VaultPaths.resolve(appSupportDirectory: appSupportDirectory, prepareDirectories: true)
        let clock = SystemClock()
        let dependencies = VaultDependencies(
            keychain: LoginKeychainStore(serviceName: keychainService),
            stateStore: AtomicJSONStateStore(filePath: paths.metadataFile),
            envSyncer: AtomicEnvFileSyncer(),
            auditLog: NDJSONAuditLog(filePath: paths.auditLogFile),
            approvalGate: LocalAuthApprovalGate(
                clock: clock,
                promptTimeout: promptTimeout,
                biometricEnabled: biometricEnabled,
                confirmHandler: approvalConfirmHandler,
                onEvent: onApprovalEvent
            ),
            clock: clock
        )
        return try await boot(dependencies: dependencies)
    }

    internal static func boot(dependencies: VaultDependencies) async throws(VaultError) -> Vault {
        let loadedPools = try dependencies.stateStore.load()
        let existingKeychainIDs: Set<KeyID>
        do {
            existingKeychainIDs = try dependencies.keychain.allStoredKeyIDs()
        } catch {
            throw error.asVaultError()
        }

        let now = dependencies.clock.now()
        let (reconciledPools, report) = PoolStateMachine.reconcile(
            pools: loadedPools,
            existingKeychainIDs: existingKeychainIDs,
            at: now
        )

        if reconciledPools != loadedPools {
            try dependencies.stateStore.save(reconciledPools)
        }

        if report.hasFindings {
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: now,
                    caller: .humanApp,
                    action: .startupReconciled,
                    outcome: .succeeded,
                    detail: "missing=\(report.newlyMissingKeys.count),restored=\(report.restoredKeys.count),orphans=\(report.orphanedKeyIDs.count)"
                )
            )
        }

        return Vault(
            dependencies: dependencies,
            initialPools: reconciledPools,
            reconciliationReport: report
        )
    }

    internal init(
        dependencies: VaultDependencies,
        initialPools: [SecretPool] = [],
        reconciliationReport: ReconciliationReport = ReconciliationReport()
    ) {
        self.dependencies = dependencies
        self.pools = initialPools
        self.reconciliationReport = reconciliationReport
    }

    deinit {
        for continuation in snapshotSubscribers.values {
            continuation.finish()
        }
    }

    public func snapshot() -> VaultSnapshot {
        VaultSnapshot(pools: pools, evaluatedAt: dependencies.clock.now())
    }

    public func lastReconciliationReport() -> ReconciliationReport {
        reconciliationReport
    }

    public func updates() -> AsyncStream<VaultSnapshot> {
        let subscriberID = UUID()
        let initial = VaultSnapshot(pools: pools, evaluatedAt: dependencies.clock.now())
        return AsyncStream { continuation in
            snapshotSubscribers[subscriberID] = continuation
            continuation.yield(initial)
            continuation.onTermination = { [weak self] _ in
                guard let self else { return }
                Task {
                    await self.removeSubscriber(subscriberID)
                }
            }
        }
    }

    public nonisolated func makeScreenLockObserver(
        observeDistributedScreenLock: Bool = true,
        distributedCenter: DistributedNotificationCenter = .default()
    ) -> ScreenLockObserver {
        ScreenLockObserver(
            observeDistributedScreenLock: observeDistributedScreenLock,
            distributedCenter: distributedCenter
        ) { [self] in
            Task {
                await self.revokeApprovalSessions(poolID: nil)
            }
        }
    }

    public func deleteOrphanedKeychainItems(_ keyIDs: [KeyID]) async throws(VaultError) -> ReconciliationReport {
        let referenced = Set(pools.flatMap { $0.slots.map(\.id) })
        for keyID in keyIDs where referenced.contains(keyID) {
            throw .keyNotEligible(keyID)
        }
        for keyID in keyIDs {
            do {
                try dependencies.keychain.delete(for: keyID)
            } catch {
                throw error.asVaultError(keyID: keyID)
            }
        }
        let deletedSet = Set(keyIDs)
        reconciliationReport = ReconciliationReport(
            newlyMissingKeys: reconciliationReport.newlyMissingKeys,
            restoredKeys: reconciliationReport.restoredKeys,
            orphanedKeyIDs: reconciliationReport.orphanedKeyIDs.filter { !deletedSet.contains($0) }
        )
        if !keyIDs.isEmpty {
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: dependencies.clock.now(),
                    caller: .humanApp,
                    action: .startupReconciled,
                    outcome: .succeeded,
                    detail: "cleaned_orphans=\(keyIDs.count)"
                )
            )
        }
        return reconciliationReport
    }

    public func createPool(_ input: CreatePoolInput) async throws(VaultError) -> SecretPool {
        let now = dependencies.clock.now()
        let (updatedPools, created) = try PoolStateMachine.createPool(in: pools, input: input, at: now)
        try dependencies.stateStore.save(updatedPools)
        pools = updatedPools

        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: created.id,
                poolSlug: created.slug,
                epoch: created.epoch,
                action: .poolCreated,
                outcome: .succeeded
            )
        )
        broadcastSnapshot()
        return created
    }

    public func updatePool(id: PoolID, _ input: UpdatePoolInput) async throws(VaultError) -> SecretPool {
        let previousPolicy = pools.first(where: { $0.id == id })?.accessPolicy
        let now = dependencies.clock.now()
        let (updatedPools, updated, envTargetsChanged) = try PoolStateMachine.updatePool(
            in: pools,
            id: id,
            input: input,
            at: now
        )
        try dependencies.stateStore.save(updatedPools)
        pools = updatedPools

        if let previousPolicy, policyTightened(from: previousPolicy, to: updated.accessPolicy) {
            await dependencies.approvalGate.revokeSessions(for: id)
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: dependencies.clock.now(),
                    caller: .humanApp,
                    poolID: id,
                    poolSlug: updated.slug,
                    epoch: updated.epoch,
                    action: .approvalSessionsRevoked,
                    outcome: .succeeded,
                    detail: "policy_tightened"
                )
            )
        }

        if envTargetsChanged {
            await syncCurrentActiveKeyToEnvTargets(poolID: id)
        }

        let latestPool = pools.first(where: { $0.id == id }) ?? updated
        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: dependencies.clock.now(),
                caller: .humanApp,
                poolID: latestPool.id,
                poolSlug: latestPool.slug,
                epoch: latestPool.epoch,
                action: .poolUpdated,
                outcome: .succeeded
            )
        )
        broadcastSnapshot()
        return latestPool
    }

    public func deletePool(id: PoolID) async throws(VaultError) {
        let now = dependencies.clock.now()
        let (updatedPools, deleted) = try PoolStateMachine.deletePool(in: pools, id: id)
        try dependencies.stateStore.save(updatedPools)
        pools = updatedPools
        broadcastSnapshot()

        await dependencies.approvalGate.revokeSessions(for: id)
        for slot in deleted.slots {
            try? dependencies.keychain.delete(for: slot.id)
        }

        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: deleted.id,
                poolSlug: deleted.slug,
                epoch: deleted.epoch,
                action: .poolDeleted,
                outcome: .succeeded
            )
        )
    }

    public func addKey(
        poolID: PoolID,
        label: String,
        secret: SecretMaterial
    ) async throws(VaultError) -> KeySlot {
        let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLabel.isEmpty else {
            throw .validation(.emptyLabel)
        }
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }

        let now = dependencies.clock.now()
        let keyID = KeyID()
        let fingerprint = KeyFingerprint.derive(from: secret)
        let newSlot = KeySlot(
            id: keyID,
            label: trimmedLabel,
            fingerprint: fingerprint,
            createdAt: now
        )

        do {
            try dependencies.keychain.save(secret: secret, for: keyID, label: trimmedLabel)
        } catch {
            throw error.asVaultError(keyID: keyID)
        }

        let updatedPool: SecretPool
        let activeKeyChanged: Bool
        do {
            (updatedPool, activeKeyChanged) = try PoolStateMachine.addKey(
                to: pools[poolIndex],
                slot: newSlot,
                at: now
            )
            var nextPools = pools
            nextPools[poolIndex] = updatedPool
            try dependencies.stateStore.save(nextPools)
            pools = nextPools
        } catch {
            try? dependencies.keychain.delete(for: keyID)
            throw error
        }

        if activeKeyChanged && !updatedPool.envSyncTargets.isEmpty {
            await syncEnvTargetsForPool(
                poolID: poolID,
                initialSecretHint: SecretSyncHint(
                    epoch: updatedPool.epoch,
                    keyID: keyID,
                    secret: secret
                )
            )
        }

        let persistedSlot = pools.first(where: { $0.id == poolID })?.slots.first(where: { $0.id == keyID }) ?? newSlot
        let currentEpoch = pools.first(where: { $0.id == poolID })?.epoch ?? updatedPool.epoch
        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: updatedPool.slug,
                keyID: keyID,
                keyFingerprint: fingerprint,
                epoch: currentEpoch,
                action: .keyAdded,
                outcome: .succeeded
            )
        )
        broadcastSnapshot()
        return persistedSlot
    }

    public func updateKeyLabel(
        poolID: PoolID,
        keyID: KeyID,
        label: String
    ) async throws(VaultError) -> KeySlot {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        let now = dependencies.clock.now()
        let updatedPool = try PoolStateMachine.updateKeyLabel(
            in: pools[poolIndex],
            keyID: keyID,
            label: label,
            at: now
        )
        var nextPools = pools
        nextPools[poolIndex] = updatedPool
        try dependencies.stateStore.save(nextPools)
        pools = nextPools

        guard let slot = updatedPool.slots.first(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }

        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: updatedPool.slug,
                keyID: keyID,
                keyFingerprint: slot.fingerprint,
                epoch: updatedPool.epoch,
                action: .keyUpdated,
                outcome: .succeeded,
                detail: "label_updated"
            )
        )
        broadcastSnapshot()
        return slot
    }

    public func replaceKeySecret(
        poolID: PoolID,
        keyID: KeyID,
        secret: SecretMaterial,
        resetAvailability: Bool = true
    ) async throws(VaultError) -> KeySlot {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        guard let existingSlot = pools[poolIndex].slots.first(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }

        let now = dependencies.clock.now()
        let fingerprint = KeyFingerprint.derive(from: secret)
        do {
            try dependencies.keychain.save(secret: secret, for: keyID, label: existingSlot.label)
        } catch {
            throw error.asVaultError(keyID: keyID)
        }

        var candidatePool = pools[poolIndex]
        if let slotIndex = candidatePool.slots.firstIndex(where: { $0.id == keyID }),
           case .missingFromKeychain(_, let prior) = candidatePool.slots[slotIndex].availability {
            switch prior {
            case .coolingDown(_, let until, _, _) where now >= until:
                candidatePool.slots[slotIndex].availability = .healthy
                candidatePool.slots[slotIndex].lastCooldownEndedAt = until
            default:
                candidatePool.slots[slotIndex].availability = prior.keyAvailability
            }
        }

        let (updatedPool, activeKeyChanged) = try PoolStateMachine.replaceKeyFingerprint(
            in: candidatePool,
            keyID: keyID,
            fingerprint: fingerprint,
            resetAvailability: resetAvailability,
            at: now
        )
        var nextPools = pools
        nextPools[poolIndex] = updatedPool
        try dependencies.stateStore.save(nextPools)
        pools = nextPools

        if reconciliationReport.newlyMissingKeys.contains(keyID) {
            reconciliationReport = ReconciliationReport(
                newlyMissingKeys: reconciliationReport.newlyMissingKeys.filter { $0 != keyID },
                restoredKeys: reconciliationReport.restoredKeys,
                orphanedKeyIDs: reconciliationReport.orphanedKeyIDs
            )
        }

        if activeKeyChanged && !updatedPool.envSyncTargets.isEmpty {
            if updatedPool.activeKeyID == keyID {
                await syncEnvTargetsForPool(
                    poolID: poolID,
                    initialSecretHint: SecretSyncHint(
                        epoch: updatedPool.epoch,
                        keyID: keyID,
                        secret: secret
                    )
                )
            } else {
                await syncCurrentActiveKeyToEnvTargets(poolID: poolID)
            }
        }

        guard let persistedSlot = pools.first(where: { $0.id == poolID })?.slots.first(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }

        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: updatedPool.slug,
                keyID: keyID,
                keyFingerprint: fingerprint,
                epoch: updatedPool.epoch,
                action: .keyUpdated,
                outcome: .succeeded,
                detail: "secret_replaced"
            )
        )
        broadcastSnapshot()
        return persistedSlot
    }

    public func deleteKey(poolID: PoolID, keyID: KeyID) async throws(VaultError) {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        guard let deletedSlot = pools[poolIndex].slots.first(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }

        let now = dependencies.clock.now()
        let (updatedPool, activeKeyChanged) = try PoolStateMachine.deleteKey(
            from: pools[poolIndex],
            keyID: keyID,
            at: now
        )
        var nextPools = pools
        nextPools[poolIndex] = updatedPool
        try dependencies.stateStore.save(nextPools)
        pools = nextPools

        if activeKeyChanged && !updatedPool.envSyncTargets.isEmpty {
            await syncCurrentActiveKeyToEnvTargets(poolID: poolID)
        }

        try? dependencies.keychain.delete(for: keyID)

        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: updatedPool.slug,
                keyID: keyID,
                keyFingerprint: deletedSlot.fingerprint,
                epoch: updatedPool.epoch,
                action: .keyDeleted,
                outcome: .succeeded
            )
        )
        broadcastSnapshot()
    }

    public func reorderKeys(poolID: PoolID, orderedIDs: [KeyID]) async throws(VaultError) -> SecretPool {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        let now = dependencies.clock.now()
        let updatedPool = try PoolStateMachine.reorderKeys(
            in: pools[poolIndex],
            orderedIDs: orderedIDs,
            at: now
        )
        var nextPools = pools
        nextPools[poolIndex] = updatedPool
        try dependencies.stateStore.save(nextPools)
        pools = nextPools

        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: updatedPool.slug,
                epoch: updatedPool.epoch,
                action: .keyReordered,
                outcome: .succeeded
            )
        )
        broadcastSnapshot()
        return updatedPool
    }

    public func setKeyDisabled(
        poolID: PoolID,
        keyID: KeyID,
        disabled: Bool
    ) async throws(VaultError) -> SecretPool {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        let now = dependencies.clock.now()
        let (updatedPool, activeKeyChanged) = try PoolStateMachine.setKeyDisabled(
            in: pools[poolIndex],
            keyID: keyID,
            disabled: disabled,
            at: now
        )
        var nextPools = pools
        nextPools[poolIndex] = updatedPool
        try dependencies.stateStore.save(nextPools)
        pools = nextPools

        if activeKeyChanged && !updatedPool.envSyncTargets.isEmpty {
            await syncCurrentActiveKeyToEnvTargets(poolID: poolID)
        }

        let latestPool = pools.first(where: { $0.id == poolID }) ?? updatedPool
        let fingerprint = latestPool.slots.first(where: { $0.id == keyID })?.fingerprint
        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: latestPool.slug,
                keyID: keyID,
                keyFingerprint: fingerprint,
                epoch: latestPool.epoch,
                action: .keyDisabledChanged,
                outcome: .succeeded,
                detail: disabled ? "disabled" : "enabled"
            )
        )
        broadcastSnapshot()
        return latestPool
    }

    public func resetCooldown(poolID: PoolID, keyID: KeyID) async throws(VaultError) -> SecretPool {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        let now = dependencies.clock.now()
        let (updatedPool, activeKeyChanged) = try PoolStateMachine.resetCooldown(
            in: pools[poolIndex],
            keyID: keyID,
            at: now
        )
        var nextPools = pools
        nextPools[poolIndex] = updatedPool
        try dependencies.stateStore.save(nextPools)
        pools = nextPools

        if activeKeyChanged && !updatedPool.envSyncTargets.isEmpty {
            await syncCurrentActiveKeyToEnvTargets(poolID: poolID)
        }

        let latestPool = pools.first(where: { $0.id == poolID }) ?? updatedPool
        let fingerprint = latestPool.slots.first(where: { $0.id == keyID })?.fingerprint
        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: latestPool.slug,
                keyID: keyID,
                keyFingerprint: fingerprint,
                epoch: latestPool.epoch,
                action: .cooldownReset,
                outcome: .succeeded
            )
        )
        broadcastSnapshot()
        return latestPool
    }

    public func resetCircuitBreaker(poolID: PoolID) async throws(VaultError) -> SecretPool {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        let now = dependencies.clock.now()
        let updatedPool = PoolStateMachine.resetCircuitBreaker(
            in: pools[poolIndex],
            at: now
        )
        if updatedPool != pools[poolIndex] {
            var nextPools = pools
            nextPools[poolIndex] = updatedPool
            try dependencies.stateStore.save(nextPools)
            pools = nextPools
        }

        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: updatedPool.slug,
                epoch: updatedPool.epoch,
                action: .cooldownReset,
                outcome: .succeeded,
                detail: "circuit_breaker_reset"
            )
        )
        broadcastSnapshot()
        return updatedPool
    }

    public func manualRotate(
        poolID: PoolID,
        targetKeyID: KeyID? = nil
    ) async throws(VaultError) -> SecretPool {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        let now = dependencies.clock.now()
        let (updatedPool, newActive, activeKeyChanged) = try PoolStateMachine.manualRotate(
            in: pools[poolIndex],
            targetKeyID: targetKeyID,
            at: now
        )
        var nextPools = pools
        nextPools[poolIndex] = updatedPool
        try dependencies.stateStore.save(nextPools)
        pools = nextPools

        if activeKeyChanged && !updatedPool.envSyncTargets.isEmpty {
            await syncCurrentActiveKeyToEnvTargets(poolID: poolID)
        }

        let latestPool = pools.first(where: { $0.id == poolID }) ?? updatedPool
        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: latestPool.slug,
                keyID: newActive.id,
                keyFingerprint: newActive.fingerprint,
                epoch: latestPool.epoch,
                action: .manualRotation,
                outcome: .succeeded
            )
        )
        broadcastSnapshot()
        return latestPool
    }

    public func revealSecret(poolID: PoolID, keyID: KeyID) async throws(VaultError) -> SecretMaterial {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        guard let slot = pools[poolIndex].slots.first(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }

        let now = dependencies.clock.now()
        let secret: SecretMaterial
        do {
            secret = try dependencies.keychain.read(for: keyID)
        } catch .itemNotFound {
            let (markedPool, activeKeyChanged) = PoolStateMachine.markMissingFromKeychain(
                in: pools[poolIndex],
                keyID: keyID,
                at: now
            )
            var nextPools = pools
            nextPools[poolIndex] = markedPool
            try dependencies.stateStore.save(nextPools)
            pools = nextPools
            if activeKeyChanged && !markedPool.envSyncTargets.isEmpty {
                await syncCurrentActiveKeyToEnvTargets(poolID: poolID)
            }
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: now,
                    caller: .humanApp,
                    poolID: poolID,
                    poolSlug: markedPool.slug,
                    keyID: keyID,
                    keyFingerprint: slot.fingerprint,
                    epoch: markedPool.epoch,
                    action: .secretRevealedInApp,
                    outcome: .failed,
                    detail: "missing_from_keychain"
                )
            )
            broadcastSnapshot()
            throw .keychainMissingSecret(keyID)
        } catch {
            throw error.asVaultError(keyID: keyID)
        }

        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: now,
                caller: .humanApp,
                poolID: poolID,
                poolSlug: pools[poolIndex].slug,
                keyID: keyID,
                keyFingerprint: slot.fingerprint,
                epoch: pools[poolIndex].epoch,
                action: .secretRevealedInApp,
                outcome: .succeeded
            )
        )
        return secret
    }

    public func retryEnvSync(poolID: PoolID) async throws(VaultError) -> [EnvSyncStatus] {
        guard let pool = pools.first(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        guard !pool.envSyncTargets.isEmpty else {
            return []
        }

        await syncCurrentActiveKeyToEnvTargets(poolID: poolID)
        broadcastSnapshot()
        return pools.first(where: { $0.id == poolID })?.envSyncTargets.map(\.lastSyncStatus) ?? []
    }

    public func recentAuditEvents(limit: Int = 200, poolID: PoolID? = nil) async throws(VaultError) -> [AuditEvent] {
        try await dependencies.auditLog.recent(limit: limit, poolID: poolID)
    }

    public func activeApprovalSessions() async -> [ActiveApprovalSession] {
        await dependencies.approvalGate.activeSessions()
    }

    public func revokeApprovalSessions(poolID: PoolID? = nil) async {
        await dependencies.approvalGate.revokeSessions(for: poolID)
        let slug = poolID.flatMap { id in pools.first(where: { $0.id == id })?.slug }
        await dependencies.auditLog.append(
            AuditEvent(
                timestamp: dependencies.clock.now(),
                caller: .humanApp,
                poolID: poolID,
                poolSlug: slug,
                action: .approvalSessionsRevoked,
                outcome: .succeeded
            )
        )
    }

    @discardableResult
    public func revokeApprovalSession(id: ApprovalSessionID) async -> Bool {
        let existing = await dependencies.approvalGate.activeSessions().first(where: { $0.id == id })
        let removed = await dependencies.approvalGate.revokeSession(id: id)
        if removed {
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: dependencies.clock.now(),
                    caller: .humanApp,
                    poolID: existing?.poolID,
                    poolSlug: existing?.poolSlug,
                    action: .approvalSessionsRevoked,
                    outcome: .succeeded,
                    detail: "session=\(id.rawValue.uuidString)"
                )
            )
        }
        return removed
    }

    public func listVisiblePools(caller: CallerIdentity) async -> [PoolSummary] {
        let now = dependencies.clock.now()
        return pools
            .filter { $0.accessPolicy.isVisibleToMCP }
            .map { pool in
                PoolSummary(
                    slug: pool.slug,
                    displayName: pool.displayName,
                    note: pool.note,
                    readiness: PoolStateMachine.readiness(of: pool, at: now),
                    totalKeyCount: pool.slots.count,
                    epoch: pool.epoch,
                    accessPolicy: pool.accessPolicy,
                    envSyncTargetCount: pool.envSyncTargets.count,
                    hasEnvSyncError: pool.envSyncTargets.contains { $0.lastSyncStatus.isFailure }
                )
            }
    }

    public func poolStatus(slug: PoolSlug, caller: CallerIdentity) async throws(VaultError) -> PoolDetailedStatus {
        guard let pool = pools.first(where: { $0.slug == slug }),
              pool.accessPolicy.isVisibleToMCP
        else {
            throw .poolNotFound(slug)
        }

        let now = dependencies.clock.now()
        let readiness = PoolStateMachine.readiness(of: pool, at: now)
        let effectiveActiveID: KeyID?
        if case .ready(let active, _, _) = readiness {
            effectiveActiveID = active.id
        } else {
            effectiveActiveID = nil
        }

        let slotStatuses = pool.slots.map { slot in
            KeySlotStatus(
                keyID: slot.id,
                label: slot.label,
                fingerprint: slot.fingerprint,
                effectiveAvailability: PoolStateMachine.effectiveAvailability(of: slot, at: now),
                isActive: slot.id == effectiveActiveID,
                quotaHitCount: slot.quotaHitCount,
                consecutiveStrikes: slot.consecutiveStrikes,
                readCount: slot.readCount,
                lastUsedAt: slot.lastUsedAt
            )
        }

        return PoolDetailedStatus(
            slug: pool.slug,
            displayName: pool.displayName,
            note: pool.note,
            readiness: readiness,
            epoch: pool.epoch,
            accessPolicy: pool.accessPolicy,
            cooldownPolicy: pool.cooldownPolicy,
            envSyncTargetCount: pool.envSyncTargets.count,
            hasEnvSyncError: pool.envSyncTargets.contains { $0.lastSyncStatus.isFailure },
            slots: slotStatuses
        )
    }

    public func fetchActiveSecret(
        slug: PoolSlug,
        caller: CallerIdentity
    ) async throws(VaultError) -> ActiveSecretLease {
        let (postIndex, poolID, _) = try await authorizeAndLocatePool(
            slug: slug,
            caller: caller,
            operationDescription: "get_secret",
            keyID: nil,
            exhaustionReason: nil
        )

        let maxAttempts = max(1, pools[postIndex].slots.count + 1)
        var anyEnvSyncNeeded = false

        for _ in 0..<maxAttempts {
            guard let currentIndex = pools.firstIndex(where: { $0.id == poolID }),
                  pools[currentIndex].accessPolicy.isVisibleToMCP,
                  pools[currentIndex].slug == slug
            else {
                throw .poolNotFound(slug)
            }

            let now = dependencies.clock.now()
            let resolvedPool: SecretPool
            let activeSlot: KeySlot
            let activeKeyChanged: Bool
            do {
                (resolvedPool, activeSlot, activeKeyChanged) = try PoolStateMachine.resolveActiveForRead(
                    pool: pools[currentIndex],
                    at: now
                )
            } catch {
                if anyEnvSyncNeeded, !pools[currentIndex].envSyncTargets.isEmpty {
                    switch error {
                    case .poolAllUnavailable, .poolAllExhausted:
                        try markAllEnvTargetsSkippedExhausted(poolID: poolID)
                        broadcastSnapshot()
                    default:
                        break
                    }
                }
                throw error
            }

            let secret: SecretMaterial
            do {
                secret = try dependencies.keychain.read(for: activeSlot.id)
            } catch .itemNotFound {
                let (markedPool, _) = PoolStateMachine.markMissingFromKeychain(
                    in: pools[currentIndex],
                    keyID: activeSlot.id,
                    at: now
                )
                var nextPools = pools
                nextPools[currentIndex] = markedPool
                try dependencies.stateStore.save(nextPools)
                pools = nextPools
                anyEnvSyncNeeded = true
                broadcastSnapshot()
                continue
            } catch {
                throw error.asVaultError(keyID: activeSlot.id)
            }

            var nextPools = pools
            nextPools[currentIndex] = resolvedPool
            if nextPools != pools {
                try dependencies.stateStore.save(nextPools)
                pools = nextPools
            }

            if (activeKeyChanged || anyEnvSyncNeeded) && !resolvedPool.envSyncTargets.isEmpty {
                await syncEnvTargetsForPool(
                    poolID: poolID,
                    initialSecretHint: SecretSyncHint(
                        epoch: resolvedPool.epoch,
                        keyID: activeSlot.id,
                        secret: secret
                    )
                )
            }

            let currentPool = pools.first(where: { $0.id == poolID }) ?? resolvedPool
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: now,
                    caller: caller,
                    poolID: poolID,
                    poolSlug: currentPool.slug,
                    keyID: activeSlot.id,
                    keyFingerprint: activeSlot.fingerprint,
                    epoch: currentPool.epoch,
                    action: .secretReadByAgent,
                    outcome: .succeeded
                )
            )
            broadcastSnapshot()

            return ActiveSecretLease(
                poolSlug: currentPool.slug,
                keyID: activeSlot.id,
                label: activeSlot.label,
                fingerprint: activeSlot.fingerprint,
                epoch: currentPool.epoch,
                secret: secret,
                envSyncStatuses: currentPool.envSyncTargets.map(\.lastSyncStatus)
            )
        }

        if anyEnvSyncNeeded,
           let finalPool = pools.first(where: { $0.id == poolID }),
           !finalPool.envSyncTargets.isEmpty {
            try markAllEnvTargetsSkippedExhausted(poolID: poolID)
            broadcastSnapshot()
        }
        throw .poolAllUnavailable(slug)
    }

    public func reportQuotaExhausted(
        slug: PoolSlug,
        keyID: KeyID,
        observedEpoch: RotationEpoch? = nil,
        retryAfter: CooldownDuration? = nil,
        resetAt: Date? = nil,
        reason: ExhaustionReason = .quotaExceeded,
        caller: CallerIdentity
    ) async throws(VaultError) -> QuotaRotationOutcome {
        let (postIndex, poolID, capturedKeyHint) = try await authorizeAndLocatePool(
            slug: slug,
            caller: caller,
            operationDescription: "report_quota_exhausted",
            keyID: keyID,
            exhaustionReason: reason
        )

        let now = dependencies.clock.now()
        let decision: PoolStateMachine.RotationDecision
        do {
            decision = try PoolStateMachine.reportQuotaExhausted(
                pool: pools[postIndex],
                reportedKeyID: keyID,
                observedEpoch: observedEpoch,
                retryAfter: retryAfter,
                resetAt: resetAt,
                reason: reason,
                at: now
            )
        } catch let error {
            if case .rotationCircuitBreakerOpen(let trippedSlug, let retryAfterSeconds, let windowLimit) = error {
                let currentPool = pools[postIndex]
                await dependencies.auditLog.append(
                    AuditEvent(
                        timestamp: now,
                        caller: caller,
                        poolID: poolID,
                        poolSlug: trippedSlug,
                        keyID: keyID,
                        keyFingerprint: capturedKeyHint,
                        epoch: currentPool.epoch,
                        action: .quotaCircuitBreakerTripped,
                        outcome: .denied,
                        detail: "limit=\(windowLimit),retry_after=\(retryAfterSeconds)s"
                    )
                )
            }
            throw error
        }

        let poolsBeforeMutation = pools
        if decision.updatedPool != pools[postIndex] {
            var nextPools = pools
            nextPools[postIndex] = decision.updatedPool
            try dependencies.stateStore.save(nextPools)
            pools = nextPools
        }

        do {
            switch decision.kind {
            case .allExhausted(let reportedKeyID, let nextRecoveryAt, let coolingDownCount):
                if decision.activeKeyChanged && !pools[postIndex].envSyncTargets.isEmpty {
                    try markAllEnvTargetsSkippedExhausted(poolID: poolID)
                }
                let currentPool = pools.first(where: { $0.id == poolID }) ?? decision.updatedPool
                await dependencies.auditLog.append(
                    AuditEvent(
                        timestamp: now,
                        caller: caller,
                        poolID: poolID,
                        poolSlug: currentPool.slug,
                        keyID: reportedKeyID,
                        keyFingerprint: capturedKeyHint,
                        epoch: currentPool.epoch,
                        action: .quotaPoolExhausted,
                        outcome: .exhausted,
                        detail: reason.rawValue
                    )
                )
                broadcastSnapshot()
                return .poolExhausted(
                    reportedKeyID: reportedKeyID,
                    nextRecoveryAt: nextRecoveryAt,
                    coolingDownCount: coolingDownCount
                )

            case .rotated(let previousKeyID, let activeKeyID, _):
                return try await completeQuotaOutcomeWithSecret(
                    poolID: poolID,
                    preferredKeyID: activeKeyID,
                    activeKeyChanged: decision.activeKeyChanged,
                    caller: caller,
                    now: now,
                    reportedKeyID: previousKeyID,
                    reason: reason,
                    outcomeKind: .rotated(previousKeyID: previousKeyID)
                )

            case .alreadyRotated(let reportedKeyID, let activeKeyID, _):
                return try await completeQuotaOutcomeWithSecret(
                    poolID: poolID,
                    preferredKeyID: activeKeyID,
                    activeKeyChanged: decision.activeKeyChanged,
                    caller: caller,
                    now: now,
                    reportedKeyID: reportedKeyID,
                    reason: reason,
                    outcomeKind: .alreadyRotated(reportedKeyID: reportedKeyID)
                )

            case .staleEpoch(let reportedKeyID, let activeKeyID, _):
                return try await completeQuotaOutcomeWithSecret(
                    poolID: poolID,
                    preferredKeyID: activeKeyID,
                    activeKeyChanged: decision.activeKeyChanged,
                    caller: caller,
                    now: now,
                    reportedKeyID: reportedKeyID,
                    reason: reason,
                    outcomeKind: .staleEpoch(reportedKeyID: reportedKeyID)
                )
            }
        } catch {
            if pools != poolsBeforeMutation {
                broadcastSnapshot()
            }
            throw error
        }
    }

    private enum PendingQuotaOutcomeKind {
        case rotated(previousKeyID: KeyID)
        case alreadyRotated(reportedKeyID: KeyID)
        case staleEpoch(reportedKeyID: KeyID)
    }

    private func completeQuotaOutcomeWithSecret(
        poolID: PoolID,
        preferredKeyID: KeyID,
        activeKeyChanged: Bool,
        caller: CallerIdentity,
        now: Date,
        reportedKeyID: KeyID,
        reason: ExhaustionReason,
        outcomeKind: PendingQuotaOutcomeKind
    ) async throws(VaultError) -> QuotaRotationOutcome {
        let resolved = try readActiveSecretWithMissingFallback(
            poolID: poolID,
            preferredKeyID: preferredKeyID,
            at: now
        )

        guard let (activeSlot, secret, promotedFallback) = resolved else {
            guard let pool = pools.first(where: { $0.id == poolID }) else {
                throw .poolIDNotFound(poolID)
            }
            if !pool.envSyncTargets.isEmpty {
                try markAllEnvTargetsSkippedExhausted(poolID: poolID)
            }
            let (nextRecoveryAt, coolingDownCount): (Date?, Int)
            switch PoolStateMachine.readiness(of: pool, at: now) {
            case .allExhausted(let next, let count):
                (nextRecoveryAt, coolingDownCount) = (next, count)
            default:
                (nextRecoveryAt, coolingDownCount) = (nil, 0)
            }
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: now,
                    caller: caller,
                    poolID: poolID,
                    poolSlug: pool.slug,
                    keyID: reportedKeyID,
                    epoch: pool.epoch,
                    action: .quotaPoolExhausted,
                    outcome: .exhausted,
                    detail: "replacement_missing_from_keychain"
                )
            )
            broadcastSnapshot()
            return .poolExhausted(
                reportedKeyID: reportedKeyID,
                nextRecoveryAt: nextRecoveryAt,
                coolingDownCount: coolingDownCount
            )
        }

        if (activeKeyChanged || promotedFallback),
           let pool = pools.first(where: { $0.id == poolID }),
           !pool.envSyncTargets.isEmpty {
            await syncEnvTargetsForPool(
                poolID: poolID,
                initialSecretHint: SecretSyncHint(
                    epoch: pool.epoch,
                    keyID: activeSlot.id,
                    secret: secret
                )
            )
        }

        guard let currentPool = pools.first(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        let lease = ActiveSecretLease(
            poolSlug: currentPool.slug,
            keyID: activeSlot.id,
            label: activeSlot.label,
            fingerprint: activeSlot.fingerprint,
            epoch: currentPool.epoch,
            secret: secret,
            envSyncStatuses: currentPool.envSyncTargets.map(\.lastSyncStatus)
        )

        switch outcomeKind {
        case .rotated(let previousKeyID):
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: now,
                    caller: caller,
                    poolID: poolID,
                    poolSlug: currentPool.slug,
                    keyID: activeSlot.id,
                    keyFingerprint: activeSlot.fingerprint,
                    epoch: currentPool.epoch,
                    action: .quotaRotated,
                    outcome: .succeeded,
                    detail: "from=\(previousKeyID.rawValue.uuidString),reason=\(reason.rawValue)"
                )
            )
            broadcastSnapshot()
            return .rotated(previousKeyID: previousKeyID, active: lease)

        case .alreadyRotated(let reported):
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: now,
                    caller: caller,
                    poolID: poolID,
                    poolSlug: currentPool.slug,
                    keyID: activeSlot.id,
                    keyFingerprint: activeSlot.fingerprint,
                    epoch: currentPool.epoch,
                    action: .quotaReportDeduplicated,
                    outcome: .deduplicated,
                    detail: "reported=\(reported.rawValue.uuidString)"
                )
            )
            broadcastSnapshot()
            return .alreadyRotated(reportedKeyID: reported, active: lease)

        case .staleEpoch(let reported):
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: now,
                    caller: caller,
                    poolID: poolID,
                    poolSlug: currentPool.slug,
                    keyID: activeSlot.id,
                    keyFingerprint: activeSlot.fingerprint,
                    epoch: currentPool.epoch,
                    action: .quotaReportStaleEpoch,
                    outcome: .staleEpoch,
                    detail: "reported=\(reported.rawValue.uuidString)"
                )
            )
            broadcastSnapshot()
            return .staleEpoch(reportedKeyID: reported, active: lease)
        }
    }

    private func readActiveSecretWithMissingFallback(
        poolID: PoolID,
        preferredKeyID: KeyID,
        at now: Date
    ) throws(VaultError) -> (slot: KeySlot, secret: SecretMaterial, promotedFallback: Bool)? {
        guard let initialIdx = pools.firstIndex(where: { $0.id == poolID }) else {
            throw .poolIDNotFound(poolID)
        }
        let maxAttempts = max(1, pools[initialIdx].slots.count + 1)
        var candidateID = preferredKeyID
        var promotedFallback = false

        for _ in 0..<maxAttempts {
            guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }),
                  let slot = pools[poolIndex].slots.first(where: { $0.id == candidateID })
            else {
                return nil
            }

            do {
                let secret = try dependencies.keychain.read(for: candidateID)
                return (slot, secret, promotedFallback)
            } catch .itemNotFound {
                let (markedPool, _) = PoolStateMachine.markMissingFromKeychain(
                    in: pools[poolIndex],
                    keyID: candidateID,
                    at: now
                )
                var nextPools = pools
                nextPools[poolIndex] = markedPool
                try dependencies.stateStore.save(nextPools)
                pools = nextPools
                promotedFallback = true

                switch PoolStateMachine.readiness(of: markedPool, at: now) {
                case .ready(let nextActive, _, _):
                    candidateID = nextActive.id
                case .empty, .allExhausted, .allUnavailable:
                    return nil
                }
            } catch {
                throw error.asVaultError(keyID: candidateID)
            }
        }
        return nil
    }

    private func authorizeAndLocatePool(
        slug: PoolSlug,
        caller: CallerIdentity,
        operationDescription: String,
        keyID: KeyID?,
        exhaustionReason: ExhaustionReason?
    ) async throws(VaultError) -> (poolIndex: Int, poolID: PoolID, keyHint: KeyFingerprint?) {
        guard let initialIndex = pools.firstIndex(where: { $0.slug == slug }),
              pools[initialIndex].accessPolicy.isVisibleToMCP
        else {
            throw .poolNotFound(slug)
        }

        let poolID = pools[initialIndex].id
        let initialKeyHint = keyID.flatMap { id in
            pools[initialIndex].slots.first(where: { $0.id == id })?.fingerprint
        }

        guard case .mcpAgent(let peer) = caller else {
            return (initialIndex, poolID, initialKeyHint)
        }

        let maxAuthAttempts = 2
        for attempt in 0..<maxAuthAttempts {
            guard let preIndex = pools.firstIndex(where: { $0.id == poolID }),
                  pools[preIndex].accessPolicy.isVisibleToMCP,
                  pools[preIndex].slug == slug
            else {
                throw .poolNotFound(slug)
            }

            let capturedPool = pools[preIndex]
            let capturedPolicy = capturedPool.accessPolicy
            let currentKeyHint = keyID.flatMap { id in
                capturedPool.slots.first(where: { $0.id == id })?.fingerprint
            }

            let decision = try await authorizeMCPCall(
                request: AccessApprovalRequest(
                    poolID: poolID,
                    poolSlug: capturedPool.slug,
                    poolDisplayName: capturedPool.displayName,
                    policy: capturedPolicy,
                    peer: peer,
                    operationDescription: operationDescription,
                    reportedKeyHint: currentKeyHint,
                    exhaustionReason: exhaustionReason
                ),
                caller: caller,
                keyID: keyID,
                keyFingerprint: currentKeyHint
            )

            guard let postIndex = pools.firstIndex(where: { $0.id == poolID }),
                  pools[postIndex].accessPolicy.isVisibleToMCP,
                  pools[postIndex].slug == slug
            else {
                throw .poolNotFound(slug)
            }

            let currentPolicy = pools[postIndex].accessPolicy
            if isDecisionSatisfying(decision, capturedPolicy: capturedPolicy, currentPolicy: currentPolicy) {
                let latestKeyHint = keyID.flatMap { id in
                    pools[postIndex].slots.first(where: { $0.id == id })?.fingerprint
                }
                return (postIndex, poolID, latestKeyHint)
            }

            if attempt + 1 >= maxAuthAttempts {
                await dependencies.auditLog.append(
                    AuditEvent(
                        timestamp: dependencies.clock.now(),
                        caller: caller,
                        poolID: poolID,
                        poolSlug: pools[postIndex].slug,
                        keyID: keyID,
                        keyFingerprint: currentKeyHint,
                        action: .approvalDenied,
                        outcome: .denied,
                        detail: "policy_tightened_during_approval"
                    )
                )
                throw .approvalDenied(.userRejected)
            }
        }

        throw .approvalDenied(.userRejected)
    }

    private func isDecisionSatisfying(
        _ decision: ApprovalDecision,
        capturedPolicy: MCPAccessPolicy,
        currentPolicy: MCPAccessPolicy
    ) -> Bool {
        switch currentPolicy {
        case .hidden:
            return false
        case .autoApprove:
            switch decision {
            case .approvedAuto, .approvedByCachedSession, .approvedByUser:
                return true
            case .denied:
                return false
            }
        case .requireApprovalPerSession(let currentDuration):
            switch capturedPolicy {
            case .autoApprove, .hidden:
                return false
            case .requireApprovalEachTime:
                if case .approvedByUser = decision {
                    return true
                }
                return false
            case .requireApprovalPerSession(let capturedDuration):
                if currentDuration < capturedDuration {
                    switch decision {
                    case .approvedByUser(session: nil):
                        return true
                    case .approvedByCachedSession, .approvedByUser, .approvedAuto, .denied:
                        return false
                    }
                }
                switch decision {
                case .approvedByCachedSession, .approvedByUser:
                    return true
                case .approvedAuto, .denied:
                    return false
                }
            }
        case .requireApprovalEachTime:
            guard case .requireApprovalEachTime = capturedPolicy,
                  case .approvedByUser = decision
            else {
                return false
            }
            return true
        }
    }

    private func authorizeMCPCall(
        request: AccessApprovalRequest,
        caller: CallerIdentity,
        keyID: KeyID?,
        keyFingerprint: KeyFingerprint?
    ) async throws(VaultError) -> ApprovalDecision {
        let decision = await dependencies.approvalGate.authorize(request)
        switch decision {
        case .approvedAuto, .approvedByCachedSession:
            return decision
        case .approvedByUser(let session):
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: dependencies.clock.now(),
                    caller: caller,
                    poolID: request.poolID,
                    poolSlug: request.poolSlug,
                    keyID: keyID,
                    keyFingerprint: keyFingerprint,
                    action: .approvalGranted,
                    outcome: .succeeded,
                    detail: session == nil ? "once" : "session"
                )
            )
            return decision
        case .denied(let reason):
            await dependencies.auditLog.append(
                AuditEvent(
                    timestamp: dependencies.clock.now(),
                    caller: caller,
                    poolID: request.poolID,
                    poolSlug: request.poolSlug,
                    keyID: keyID,
                    keyFingerprint: keyFingerprint,
                    action: .approvalDenied,
                    outcome: .denied,
                    detail: approvalDenialDetail(reason)
                )
            )
            throw .approvalDenied(reason)
        }
    }

    private func syncCurrentActiveKeyToEnvTargets(poolID: PoolID) async {
        await syncEnvTargetsForPool(poolID: poolID, initialSecretHint: nil)
    }

    private func syncEnvTargetsForPool(
        poolID: PoolID,
        initialSecretHint: SecretSyncHint?
    ) async {
        if inFlightEnvSyncPools.contains(poolID) {
            pendingEnvSyncPools.insert(poolID)
            return
        }

        inFlightEnvSyncPools.insert(poolID)
        defer {
            inFlightEnvSyncPools.remove(poolID)
            pendingEnvSyncPools.remove(poolID)
        }

        var secretHint = initialSecretHint

        while true {
            pendingEnvSyncPools.remove(poolID)

            guard let pool = pools.first(where: { $0.id == poolID }),
                  !pool.envSyncTargets.isEmpty
            else {
                return
            }

            let now = dependencies.clock.now()
            let syncedEpoch: RotationEpoch
            let syncedActiveKeyID: KeyID?
            let syncedKeyID: KeyID
            let secret: SecretMaterial
            let targets: [EnvSyncTarget]

            if let hint = secretHint,
               pool.epoch == hint.epoch,
               pool.activeKeyID == hint.keyID {
                secretHint = nil
                syncedEpoch = pool.epoch
                syncedActiveKeyID = pool.activeKeyID
                syncedKeyID = hint.keyID
                secret = hint.secret
                targets = pool.envSyncTargets
            } else {
                secretHint = nil
                switch PoolStateMachine.readiness(of: pool, at: now) {
                case .ready(let active, _, _):
                    let poolsBeforeRead = pools
                    do {
                        guard let resolved = try readActiveSecretWithMissingFallback(
                            poolID: poolID,
                            preferredKeyID: active.id,
                            at: now
                        ) else {
                            await markSkippedExhaustedOrAuditPersistenceFailure(poolID: poolID)
                            if !pendingEnvSyncPools.contains(poolID) {
                                return
                            }
                            continue
                        }
                        guard let latestPool = pools.first(where: { $0.id == poolID }),
                              !latestPool.envSyncTargets.isEmpty
                        else {
                            return
                        }
                        syncedEpoch = latestPool.epoch
                        syncedActiveKeyID = latestPool.activeKeyID
                        syncedKeyID = resolved.slot.id
                        secret = resolved.secret
                        targets = latestPool.envSyncTargets
                    } catch {
                        if pools != poolsBeforeRead {
                            broadcastSnapshot()
                        }
                        return
                    }
                case .empty, .allExhausted, .allUnavailable:
                    await markSkippedExhaustedOrAuditPersistenceFailure(poolID: poolID)
                    if !pendingEnvSyncPools.contains(poolID) {
                        return
                    }
                    continue
                }
            }

            let syncedSignatures = targets.map(EnvTargetSignature.init)
            var updatedStatuses: [(EnvTargetSignature, EnvSyncStatus)] = []
            updatedStatuses.reserveCapacity(targets.count)
            var supersededMidBatch = false

            for target in targets {
                guard let currentPool = pools.first(where: { $0.id == poolID }) else {
                    return
                }
                if currentPool.epoch != syncedEpoch
                    || currentPool.activeKeyID != syncedActiveKeyID
                    || currentPool.envSyncTargets.map(EnvTargetSignature.init) != syncedSignatures {
                    supersededMidBatch = true
                    break
                }
                let status = await dependencies.envSyncer.sync(
                    target: target,
                    keyID: syncedKeyID,
                    secret: secret,
                    at: now
                )
                updatedStatuses.append((EnvTargetSignature(target), status))
            }

            if supersededMidBatch {
                continue
            }

            guard let postIndex = pools.firstIndex(where: { $0.id == poolID }) else {
                return
            }

            let postPool = pools[postIndex]
            let postSignatures = postPool.envSyncTargets.map(EnvTargetSignature.init)
            if postPool.epoch != syncedEpoch
                || postPool.activeKeyID != syncedActiveKeyID
                || postSignatures != syncedSignatures {
                continue
            }

            var workingPool = postPool
            for (signature, status) in updatedStatuses {
                guard let matchingTarget = workingPool.envSyncTargets.first(where: { $0.id == signature.id }),
                      EnvTargetSignature(matchingTarget) == signature
                else {
                    continue
                }
                workingPool = PoolStateMachine.recordEnvSyncStatus(
                    in: workingPool,
                    targetID: signature.id,
                    status: status
                )
            }

            var persisted = true
            if workingPool != pools[postIndex] {
                var nextPools = pools
                nextPools[postIndex] = workingPool
                do {
                    try dependencies.stateStore.save(nextPools)
                    pools = nextPools
                } catch {
                    persisted = false
                    await dependencies.auditLog.append(
                        AuditEvent(
                            timestamp: dependencies.clock.now(),
                            caller: .humanApp,
                            poolID: poolID,
                            poolSlug: workingPool.slug,
                            keyID: syncedKeyID,
                            epoch: workingPool.epoch,
                            action: .envSyncFailed,
                            outcome: .failed,
                            detail: "state_persist_failed:\(error.localizedDescription)"
                        )
                    )
                }
            }

            if persisted {
                for (signature, status) in updatedStatuses {
                    switch status {
                    case .synced:
                        await dependencies.auditLog.append(
                            AuditEvent(
                                timestamp: now,
                                caller: .humanApp,
                                poolID: poolID,
                                poolSlug: workingPool.slug,
                                keyID: syncedKeyID,
                                epoch: workingPool.epoch,
                                action: .envSynced,
                                outcome: .succeeded,
                                detail: signature.variableName.rawValue
                            )
                        )
                    case .failed(_, let reason):
                        await dependencies.auditLog.append(
                            AuditEvent(
                                timestamp: now,
                                caller: .humanApp,
                                poolID: poolID,
                                poolSlug: workingPool.slug,
                                keyID: syncedKeyID,
                                epoch: workingPool.epoch,
                                action: .envSyncFailed,
                                outcome: .failed,
                                detail: "\(signature.variableName.rawValue):\(envFailureDetail(reason))"
                            )
                        )
                    case .unchanged, .pending, .skippedAllExhausted:
                        break
                    }
                }
            }

            guard let afterPool = pools.first(where: { $0.id == poolID }) else {
                return
            }
            if pendingEnvSyncPools.contains(poolID)
                || afterPool.epoch != syncedEpoch
                || afterPool.activeKeyID != syncedActiveKeyID
                || afterPool.envSyncTargets.map(EnvTargetSignature.init) != syncedSignatures {
                continue
            }

            return
        }
    }

    private func markSkippedExhaustedOrAuditPersistenceFailure(poolID: PoolID) async {
        do {
            try markAllEnvTargetsSkippedExhausted(poolID: poolID)
        } catch {
            if let pool = pools.first(where: { $0.id == poolID }) {
                await dependencies.auditLog.append(
                    AuditEvent(
                        timestamp: dependencies.clock.now(),
                        caller: .humanApp,
                        poolID: poolID,
                        poolSlug: pool.slug,
                        epoch: pool.epoch,
                        action: .envSyncFailed,
                        outcome: .failed,
                        detail: "state_persist_failed:\(error.localizedDescription)"
                    )
                )
            }
        }
    }

    private func markAllEnvTargetsSkippedExhausted(poolID: PoolID) throws(VaultError) {
        guard let poolIndex = pools.firstIndex(where: { $0.id == poolID }) else {
            return
        }
        var workingPool = pools[poolIndex]
        for target in workingPool.envSyncTargets {
            workingPool = PoolStateMachine.recordEnvSyncStatus(
                in: workingPool,
                targetID: target.id,
                status: .skippedAllExhausted
            )
        }
        if workingPool != pools[poolIndex] {
            var nextPools = pools
            nextPools[poolIndex] = workingPool
            try dependencies.stateStore.save(nextPools)
            pools = nextPools
        }
    }

    private func policyTightened(from oldPolicy: MCPAccessPolicy, to newPolicy: MCPAccessPolicy) -> Bool {
        if oldPolicy == newPolicy {
            return false
        }
        switch newPolicy {
        case .hidden, .requireApprovalEachTime:
            return true
        case .requireApprovalPerSession(let newDuration):
            switch oldPolicy {
            case .autoApprove:
                return true
            case .requireApprovalPerSession(let oldDuration):
                return newDuration < oldDuration
            case .hidden, .requireApprovalEachTime:
                return false
            }
        case .autoApprove:
            return false
        }
    }

    private func approvalDenialDetail(_ reason: ApprovalDenialReason) -> String {
        switch reason {
        case .userRejected:
            return "user_rejected"
        case .timedOut:
            return "timed_out"
        case .authenticationUnavailable(let msg):
            return "auth_unavailable:\(msg)"
        }
    }

    private func envFailureDetail(_ reason: EnvSyncFailureReason) -> String {
        switch reason {
        case .parentDirectoryMissing:
            return "parent_directory_missing"
        case .symlinkTargetRejected:
            return "symlink_target_rejected"
        case .unsupportedMultilineSecret:
            return "unsupported_multiline_secret"
        case .permissionDenied:
            return "permission_denied"
        case .ioError:
            return "io_error"
        }
    }

    private func broadcastSnapshot() {
        let current = VaultSnapshot(pools: pools, evaluatedAt: dependencies.clock.now())
        for continuation in snapshotSubscribers.values {
            continuation.yield(current)
        }
    }

    private func removeSubscriber(_ id: UUID) {
        snapshotSubscribers.removeValue(forKey: id)
    }
}
