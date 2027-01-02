import Foundation

public enum PoolStateMachine {
    public struct RotationDecision: Equatable, Sendable {
        public enum Kind: Equatable, Sendable {
            case rotated(previousKeyID: KeyID, newActiveKeyID: KeyID, newEpoch: RotationEpoch)
            case alreadyRotated(
                reportedKeyID: KeyID,
                currentActiveKeyID: KeyID,
                currentEpoch: RotationEpoch
            )
            case staleEpoch(
                reportedKeyID: KeyID,
                activeKeyID: KeyID,
                currentEpoch: RotationEpoch
            )
            case allExhausted(
                reportedKeyID: KeyID,
                nextRecoveryAt: Date?,
                coolingDownCount: Int
            )
        }

        public let updatedPool: SecretPool
        public let kind: Kind
        public let activeKeyChanged: Bool
    }

    public static func effectiveAvailability(of slot: KeySlot, at now: Date) -> KeyAvailability {
        switch slot.availability {
        case .coolingDown(_, let until, _, _) where now >= until:
            return .healthy
        default:
            return slot.availability
        }
    }

    public static func isEligible(_ slot: KeySlot, at now: Date) -> Bool {
        effectiveAvailability(of: slot, at: now) == .healthy
    }

    public static func readiness(of pool: SecretPool, at now: Date) -> PoolReadiness {
        guard !pool.slots.isEmpty else {
            return .empty
        }

        var healthyCount = 0
        var coolingDownCount = 0
        var earliestCooldownUntil: Date?
        var firstHealthySlot: KeySlot?
        var activeHealthySlot: KeySlot?

        for slot in pool.slots {
            switch effectiveAvailability(of: slot, at: now) {
            case .healthy:
                healthyCount += 1
                if firstHealthySlot == nil {
                    firstHealthySlot = slot
                }
                if pool.activeKeyID == slot.id {
                    activeHealthySlot = slot
                }
            case .coolingDown(_, let until, _, _):
                coolingDownCount += 1
                if let earliest = earliestCooldownUntil {
                    if until < earliest {
                        earliestCooldownUntil = until
                    }
                } else {
                    earliestCooldownUntil = until
                }
            case .exhausted, .disabled, .missingFromKeychain:
                break
            }
        }

        if let active = activeHealthySlot ?? firstHealthySlot {
            return .ready(
                active: active,
                healthyCount: healthyCount,
                coolingDownCount: coolingDownCount
            )
        }

        if let nextRecoveryAt = earliestCooldownUntil {
            return .allExhausted(
                nextRecoveryAt: nextRecoveryAt,
                coolingDownCount: coolingDownCount
            )
        }

        return .allUnavailable
    }

    public static func circuitBreakerStatus(
        of pool: SecretPool,
        at now: Date
    ) -> CircuitBreakerStatus {
        guard let breaker = pool.circuitBreaker else {
            return .disabled
        }
        let pruned = prunedRotationTimestamps(
            pool.recentRotationTimestamps,
            windowSeconds: breaker.windowSeconds,
            at: now
        )
        if pruned.count >= breaker.maxRotations {
            let retryAfterSeconds = circuitBreakerRetryAfterSeconds(
                prunedTimestamps: pruned,
                policy: breaker,
                at: now
            )
            return .open(
                retryAfterSeconds: retryAfterSeconds,
                limit: breaker.maxRotations,
                windowSeconds: breaker.windowSeconds
            )
        }
        return .closed(
            recentCount: pruned.count,
            limit: breaker.maxRotations,
            windowSeconds: breaker.windowSeconds
        )
    }

    public static func resetCircuitBreaker(
        in pool: SecretPool,
        at now: Date
    ) -> SecretPool {
        var working = pool
        if !working.recentRotationTimestamps.isEmpty {
            working.recentRotationTimestamps = []
            working.updatedAt = now
        }
        return working
    }

    public static func reportQuotaExhausted(
        pool: SecretPool,
        reportedKeyID: KeyID,
        observedEpoch: RotationEpoch? = nil,
        retryAfter: CooldownDuration? = nil,
        resetAt: Date? = nil,
        reason: ExhaustionReason = .quotaExceeded,
        at now: Date
    ) throws(VaultError) -> RotationDecision {
        guard let reportedIndex = pool.slots.firstIndex(where: { $0.id == reportedKeyID }) else {
            throw .keyNotFound(reportedKeyID)
        }

        var working = pool
        normalizeExpiredCooldowns(in: &working, at: now)

        if working.activeKeyID != reportedKeyID {
            let currentReadiness = readiness(of: working, at: now)
            switch currentReadiness {
            case .ready(let active, _, _):
                if active.id != reportedKeyID {
                    return resolveNonMutatingDecision(
                        working: &working,
                        readiness: currentReadiness,
                        reportedKeyID: reportedKeyID,
                        isStaleEpoch: false,
                        at: now
                    )
                }
                if let observedEpoch, observedEpoch < working.epoch {
                    return resolveNonMutatingDecision(
                        working: &working,
                        readiness: currentReadiness,
                        reportedKeyID: reportedKeyID,
                        isStaleEpoch: true,
                        at: now
                    )
                }
            case .allExhausted, .allUnavailable, .empty:
                return resolveNonMutatingDecision(
                    working: &working,
                    readiness: currentReadiness,
                    reportedKeyID: reportedKeyID,
                    isStaleEpoch: false,
                    at: now
                )
            }
        } else {
            if let observedEpoch, observedEpoch < working.epoch {
                return resolveNonMutatingDecision(
                    working: &working,
                    readiness: readiness(of: working, at: now),
                    reportedKeyID: reportedKeyID,
                    isStaleEpoch: true,
                    at: now
                )
            }
            if !isEligible(working.slots[reportedIndex], at: now) {
                return resolveNonMutatingDecision(
                    working: &working,
                    readiness: readiness(of: working, at: now),
                    reportedKeyID: reportedKeyID,
                    isStaleEpoch: false,
                    at: now
                )
            }
        }

        if let breaker = working.circuitBreaker {
            let pruned = prunedRotationTimestamps(
                working.recentRotationTimestamps,
                windowSeconds: breaker.windowSeconds,
                at: now
            )
            if pruned.count >= breaker.maxRotations {
                let retryAfterSeconds = circuitBreakerRetryAfterSeconds(
                    prunedTimestamps: pruned,
                    policy: breaker,
                    at: now
                )
                throw .rotationCircuitBreakerOpen(
                    pool: working.slug,
                    retryAfterSeconds: retryAfterSeconds,
                    windowLimit: breaker.maxRotations
                )
            }
            working.recentRotationTimestamps = pruned + [now]
        }

        var reportedSlot = working.slots[reportedIndex]
        if reason.isPermanentByDefault {
            reportedSlot.availability = .exhausted(since: now, reason: reason)
            reportedSlot.quotaHitCount = saturatingIncrement(reportedSlot.quotaHitCount)
            reportedSlot.consecutiveStrikes = saturatingIncrement(reportedSlot.consecutiveStrikes)
            reportedSlot.lastExhaustedAt = now
        } else {
            let resolved = working.cooldownPolicy.resolveCooldownUntil(
                now: now,
                previousStrikes: reportedSlot.consecutiveStrikes,
                lastCooldownEndedAt: reportedSlot.lastCooldownEndedAt,
                callerRetryAfter: retryAfter,
                callerResetAt: resetAt
            )
            reportedSlot.availability = .coolingDown(
                since: now,
                until: resolved.until,
                reason: reason,
                strikes: resolved.nextStrikes
            )
            reportedSlot.quotaHitCount = saturatingIncrement(reportedSlot.quotaHitCount)
            reportedSlot.consecutiveStrikes = resolved.nextStrikes
            reportedSlot.lastExhaustedAt = now
        }
        working.slots[reportedIndex] = reportedSlot

        let slotCount = working.slots.count
        for offset in 1..<slotCount {
            let candidateIndex = (reportedIndex + offset) % slotCount
            if isEligible(working.slots[candidateIndex], at: now) {
                let newActiveID = working.slots[candidateIndex].id
                working.slots[candidateIndex].lastActivatedAt = now
                working.activeKeyID = newActiveID
                working.epoch = working.epoch.next
                working.updatedAt = now
                return RotationDecision(
                    updatedPool: working,
                    kind: .rotated(
                        previousKeyID: reportedKeyID,
                        newActiveKeyID: newActiveID,
                        newEpoch: working.epoch
                    ),
                    activeKeyChanged: true
                )
            }
        }

        working.activeKeyID = nil
        working.epoch = working.epoch.next
        working.updatedAt = now
        let (nextRecoveryAt, coolingDownCount) = earliestCooldown(in: working.slots, at: now)
        return RotationDecision(
            updatedPool: working,
            kind: .allExhausted(
                reportedKeyID: reportedKeyID,
                nextRecoveryAt: nextRecoveryAt,
                coolingDownCount: coolingDownCount
            ),
            activeKeyChanged: true
        )
    }

    public static func resolveActiveForRead(
        pool: SecretPool,
        at now: Date
    ) throws(VaultError) -> (updatedPool: SecretPool, activeSlot: KeySlot, activeKeyChanged: Bool) {
        var working = pool
        let normalized = normalizeExpiredCooldowns(in: &working, at: now)

        switch readiness(of: working, at: now) {
        case .empty:
            throw .poolEmpty(working.slug)
        case .allExhausted(let nextRecoveryAt, let coolingDownCount):
            throw .poolAllExhausted(
                working.slug,
                nextRecoveryAt: nextRecoveryAt,
                coolingDownCount: coolingDownCount
            )
        case .allUnavailable:
            throw .poolAllUnavailable(working.slug)
        case .ready(let active, _, _):
            guard let activeIndex = working.slots.firstIndex(where: { $0.id == active.id }) else {
                throw .keyNotFound(active.id)
            }
            let activeKeyChanged = (working.activeKeyID != active.id)
            working.slots[activeIndex].readCount = saturatingIncrement(working.slots[activeIndex].readCount)
            working.slots[activeIndex].lastUsedAt = now
            if activeKeyChanged {
                working.activeKeyID = active.id
                working.slots[activeIndex].lastActivatedAt = now
                working.epoch = working.epoch.next
                working.updatedAt = now
            } else if normalized {
                working.updatedAt = now
            }
            return (working, working.slots[activeIndex], activeKeyChanged)
        }
    }

    public static func createPool(
        in pools: [SecretPool],
        id: PoolID = PoolID(),
        input: CreatePoolInput,
        at now: Date
    ) throws(VaultError) -> (updatedPools: [SecretPool], created: SecretPool) {
        let trimmedName = input.displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw .validation(.emptyDisplayName)
        }
        if pools.contains(where: { $0.id == id }) {
            throw .duplicatePoolID(id)
        }
        if pools.contains(where: { $0.slug == input.slug }) {
            throw .duplicatePoolSlug(input.slug)
        }
        try validateEnvSyncTargets(
            input.envSyncTargets,
            ownerSlug: input.slug,
            against: pools,
            ignoringPoolID: nil
        )

        let created = SecretPool(
            id: id,
            slug: input.slug,
            displayName: trimmedName,
            note: input.note,
            accessPolicy: input.accessPolicy,
            cooldownPolicy: input.cooldownPolicy,
            circuitBreaker: input.circuitBreaker,
            recentRotationTimestamps: [],
            envSyncTargets: input.envSyncTargets,
            slots: [],
            activeKeyID: nil,
            epoch: .initial,
            createdAt: now,
            updatedAt: now
        )
        return (pools + [created], created)
    }

    public static func updatePool(
        in pools: [SecretPool],
        id: PoolID,
        input: UpdatePoolInput,
        at now: Date
    ) throws(VaultError) -> (updatedPools: [SecretPool], updated: SecretPool, envTargetsChanged: Bool) {
        guard let index = pools.firstIndex(where: { $0.id == id }) else {
            throw .poolIDNotFound(id)
        }
        let trimmedName = input.displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw .validation(.emptyDisplayName)
        }
        if pools.contains(where: { $0.id != id && $0.slug == input.slug }) {
            throw .duplicatePoolSlug(input.slug)
        }
        try validateEnvSyncTargets(
            input.envSyncTargets,
            ownerSlug: input.slug,
            against: pools,
            ignoringPoolID: id
        )

        var updated = pools[index]
        let oldConfig = updated.envSyncTargets.map { ($0.filePath, $0.variableName, $0.format) }
        let newConfig = input.envSyncTargets.map { ($0.filePath, $0.variableName, $0.format) }
        let envTargetsChanged = oldConfig.count != newConfig.count || !zip(oldConfig, newConfig).allSatisfy { $0 == $1 }

        updated.slug = input.slug
        updated.displayName = trimmedName
        updated.note = input.note
        updated.accessPolicy = input.accessPolicy
        updated.cooldownPolicy = input.cooldownPolicy
        updated.circuitBreaker = input.circuitBreaker
        if input.circuitBreaker == nil {
            updated.recentRotationTimestamps = []
        }
        updated.envSyncTargets = input.envSyncTargets
        updated.updatedAt = now

        var updatedPools = pools
        updatedPools[index] = updated
        return (updatedPools, updated, envTargetsChanged)
    }

    public static func deletePool(
        in pools: [SecretPool],
        id: PoolID
    ) throws(VaultError) -> (updatedPools: [SecretPool], deleted: SecretPool) {
        guard let index = pools.firstIndex(where: { $0.id == id }) else {
            throw .poolIDNotFound(id)
        }
        var updatedPools = pools
        let deleted = updatedPools.remove(at: index)
        return (updatedPools, deleted)
    }

    public static func addKey(
        to pool: SecretPool,
        slot: KeySlot,
        at now: Date
    ) throws(VaultError) -> (updatedPool: SecretPool, activeKeyChanged: Bool) {
        let trimmedLabel = slot.label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLabel.isEmpty else {
            throw .validation(.emptyLabel)
        }
        if pool.slots.contains(where: { $0.id == slot.id }) {
            throw .duplicateKeyID(slot.id)
        }

        var working = pool
        normalizeExpiredCooldowns(in: &working, at: now)

        let hasEligibleActive = hasEligibleActiveKey(in: working, at: now)
        var newSlot = slot
        newSlot.label = trimmedLabel

        if !hasEligibleActive && isEligible(newSlot, at: now) {
            newSlot.lastActivatedAt = now
            working.slots.append(newSlot)
            working.activeKeyID = newSlot.id
            working.epoch = working.epoch.next
            working.updatedAt = now
            return (working, true)
        }

        working.slots.append(newSlot)
        working.updatedAt = now
        return (working, false)
    }

    public static func updateKeyLabel(
        in pool: SecretPool,
        keyID: KeyID,
        label: String,
        at now: Date
    ) throws(VaultError) -> SecretPool {
        let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLabel.isEmpty else {
            throw .validation(.emptyLabel)
        }
        guard let index = pool.slots.firstIndex(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }
        var working = pool
        working.slots[index].label = trimmedLabel
        working.updatedAt = now
        return working
    }

    public static func replaceKeyFingerprint(
        in pool: SecretPool,
        keyID: KeyID,
        fingerprint: KeyFingerprint,
        resetAvailability: Bool = true,
        at now: Date
    ) throws(VaultError) -> (updatedPool: SecretPool, activeKeyChanged: Bool) {
        guard let index = pool.slots.firstIndex(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }
        var working = pool
        normalizeExpiredCooldowns(in: &working, at: now)
        working.slots[index].fingerprint = fingerprint
        if resetAvailability {
            working.slots[index].availability = .healthy
            working.slots[index].consecutiveStrikes = 0
            working.slots[index].lastCooldownEndedAt = now
        }
        var activeKeyChanged = false
        if working.activeKeyID == keyID {
            if isEligible(working.slots[index], at: now) {
                working.slots[index].lastActivatedAt = now
            } else {
                promoteNextEligible(in: &working, afterIndex: index, at: now)
            }
            working.epoch = working.epoch.next
            activeKeyChanged = true
        } else if !hasEligibleActiveKey(in: working, at: now) && isEligible(working.slots[index], at: now) {
            working.activeKeyID = keyID
            working.slots[index].lastActivatedAt = now
            working.epoch = working.epoch.next
            activeKeyChanged = true
        }
        working.updatedAt = now
        return (working, activeKeyChanged)
    }

    public static func deleteKey(
        from pool: SecretPool,
        keyID: KeyID,
        at now: Date
    ) throws(VaultError) -> (updatedPool: SecretPool, activeKeyChanged: Bool) {
        guard let index = pool.slots.firstIndex(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }

        var working = pool
        normalizeExpiredCooldowns(in: &working, at: now)

        let wasActive = (working.activeKeyID == keyID)
        working.slots.remove(at: index)

        if wasActive {
            if let nextIndex = working.slots.firstIndex(where: { isEligible($0, at: now) }) {
                working.activeKeyID = working.slots[nextIndex].id
                working.slots[nextIndex].lastActivatedAt = now
            } else {
                working.activeKeyID = nil
            }
            working.epoch = working.epoch.next
            working.updatedAt = now
            return (working, true)
        }

        working.updatedAt = now
        return (working, false)
    }

    public static func reorderKeys(
        in pool: SecretPool,
        orderedIDs: [KeyID],
        at now: Date
    ) throws(VaultError) -> SecretPool {
        guard orderedIDs.count == pool.slots.count else {
            throw .invalidKeyReorder
        }
        var byID: [KeyID: KeySlot] = Dictionary(minimumCapacity: pool.slots.count)
        for slot in pool.slots {
            byID[slot.id] = slot
        }

        var reordered: [KeySlot] = []
        reordered.reserveCapacity(orderedIDs.count)
        var seen: Set<KeyID> = Set(minimumCapacity: orderedIDs.count)
        for keyID in orderedIDs {
            guard seen.insert(keyID).inserted, let slot = byID[keyID] else {
                throw .invalidKeyReorder
            }
            reordered.append(slot)
        }

        var working = pool
        working.slots = reordered
        working.updatedAt = now
        return working
    }

    public static func manualRotate(
        in pool: SecretPool,
        targetKeyID: KeyID? = nil,
        at now: Date
    ) throws(VaultError) -> (updatedPool: SecretPool, newActive: KeySlot, activeKeyChanged: Bool) {
        var working = pool
        normalizeExpiredCooldowns(in: &working, at: now)

        guard !working.slots.isEmpty else {
            throw .poolEmpty(working.slug)
        }

        if let targetKeyID {
            guard let index = working.slots.firstIndex(where: { $0.id == targetKeyID }) else {
                throw .keyNotFound(targetKeyID)
            }
            guard isEligible(working.slots[index], at: now) else {
                throw .keyNotEligible(targetKeyID)
            }
            let changed = (working.activeKeyID != targetKeyID)
            if changed {
                working.activeKeyID = targetKeyID
                working.slots[index].lastActivatedAt = now
                working.epoch = working.epoch.next
                working.updatedAt = now
            }
            return (working, working.slots[index], changed)
        }

        let slotCount = working.slots.count
        if let currentID = working.activeKeyID,
           let currentIndex = working.slots.firstIndex(where: { $0.id == currentID }) {
            for offset in 1..<slotCount {
                let candidateIndex = (currentIndex + offset) % slotCount
                if isEligible(working.slots[candidateIndex], at: now) {
                    working.activeKeyID = working.slots[candidateIndex].id
                    working.slots[candidateIndex].lastActivatedAt = now
                    working.epoch = working.epoch.next
                    working.updatedAt = now
                    return (working, working.slots[candidateIndex], true)
                }
            }
            if isEligible(working.slots[currentIndex], at: now) {
                return (working, working.slots[currentIndex], false)
            }
        } else if let firstIndex = working.slots.firstIndex(where: { isEligible($0, at: now) }) {
            working.activeKeyID = working.slots[firstIndex].id
            working.slots[firstIndex].lastActivatedAt = now
            working.epoch = working.epoch.next
            working.updatedAt = now
            return (working, working.slots[firstIndex], true)
        }

        switch readiness(of: working, at: now) {
        case .allExhausted(let nextRecoveryAt, let coolingDownCount):
            throw .poolAllExhausted(
                working.slug,
                nextRecoveryAt: nextRecoveryAt,
                coolingDownCount: coolingDownCount
            )
        default:
            throw .poolAllUnavailable(working.slug)
        }
    }

    public static func setKeyDisabled(
        in pool: SecretPool,
        keyID: KeyID,
        disabled: Bool,
        at now: Date
    ) throws(VaultError) -> (updatedPool: SecretPool, activeKeyChanged: Bool) {
        guard let index = pool.slots.firstIndex(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }

        var working = pool
        normalizeExpiredCooldowns(in: &working, at: now)

        if disabled {
            working.slots[index].availability = .disabled(since: now)
            if working.activeKeyID == keyID {
                promoteNextEligible(in: &working, afterIndex: index, at: now)
                working.epoch = working.epoch.next
                working.updatedAt = now
                return (working, true)
            }
            working.updatedAt = now
            return (working, false)
        }

        guard case .disabled = working.slots[index].availability else {
            return (working, false)
        }

        working.slots[index].availability = .healthy
        if !hasEligibleActiveKey(in: working, at: now) {
            working.activeKeyID = keyID
            working.slots[index].lastActivatedAt = now
            working.epoch = working.epoch.next
            working.updatedAt = now
            return (working, true)
        }

        working.updatedAt = now
        return (working, false)
    }

    public static func resetCooldown(
        in pool: SecretPool,
        keyID: KeyID,
        at now: Date
    ) throws(VaultError) -> (updatedPool: SecretPool, activeKeyChanged: Bool) {
        guard let index = pool.slots.firstIndex(where: { $0.id == keyID }) else {
            throw .keyNotFound(keyID)
        }

        var working = pool
        normalizeExpiredCooldowns(in: &working, at: now)

        switch working.slots[index].availability {
        case .coolingDown, .exhausted:
            working.slots[index].availability = .healthy
            working.slots[index].consecutiveStrikes = 0
            working.slots[index].lastCooldownEndedAt = now
            working.epoch = working.epoch.next
            working.updatedAt = now
            if !hasEligibleActiveKey(in: working, at: now) {
                working.activeKeyID = keyID
                working.slots[index].lastActivatedAt = now
                return (working, true)
            }
            return (working, false)
        case .healthy:
            working.slots[index].consecutiveStrikes = 0
            working.updatedAt = now
            if !hasEligibleActiveKey(in: working, at: now) {
                working.activeKeyID = keyID
                working.slots[index].lastActivatedAt = now
                working.epoch = working.epoch.next
                return (working, true)
            }
            return (working, false)
        case .disabled, .missingFromKeychain:
            throw .keyNotEligible(keyID)
        }
    }

    public static func markMissingFromKeychain(
        in pool: SecretPool,
        keyID: KeyID,
        at now: Date
    ) -> (updatedPool: SecretPool, activeKeyChanged: Bool) {
        var working = pool
        guard let index = working.slots.firstIndex(where: { $0.id == keyID }) else {
            return (working, false)
        }

        normalizeExpiredCooldowns(in: &working, at: now)
        if case .missingFromKeychain = working.slots[index].availability {
            if working.activeKeyID == keyID {
                promoteNextEligible(in: &working, afterIndex: index, at: now)
                working.epoch = working.epoch.next
                working.updatedAt = now
                return (working, true)
            }
            return (working, false)
        }

        let prior = working.slots[index].availability.logicalAvailability
        working.slots[index].availability = .missingFromKeychain(detectedAt: now, prior: prior)

        if working.activeKeyID == keyID {
            promoteNextEligible(in: &working, afterIndex: index, at: now)
            working.epoch = working.epoch.next
            working.updatedAt = now
            return (working, true)
        }

        working.updatedAt = now
        return (working, false)
    }

    public static func recordEnvSyncStatus(
        in pool: SecretPool,
        targetID: UUID,
        status: EnvSyncStatus
    ) -> SecretPool {
        guard let index = pool.envSyncTargets.firstIndex(where: { $0.id == targetID }) else {
            return pool
        }
        var working = pool
        working.envSyncTargets[index].lastSyncStatus = status
        return working
    }

    public static func reconcile(
        pools: [SecretPool],
        existingKeychainIDs: Set<KeyID>,
        at now: Date
    ) -> (updatedPools: [SecretPool], report: ReconciliationReport) {
        var newlyMissing: [KeyID] = []
        var restored: [KeyID] = []
        var referenced: Set<KeyID> = []
        var updatedPools: [SecretPool] = []
        updatedPools.reserveCapacity(pools.count)

        for var pool in pools {
            normalizeExpiredCooldowns(in: &pool, at: now)
            var mutated = false

            for index in pool.slots.indices {
                let keyID = pool.slots[index].id
                referenced.insert(keyID)

                if !existingKeychainIDs.contains(keyID) {
                    if case .missingFromKeychain = pool.slots[index].availability {
                        continue
                    }
                    let prior = pool.slots[index].availability.logicalAvailability
                    pool.slots[index].availability = .missingFromKeychain(detectedAt: now, prior: prior)
                    newlyMissing.append(keyID)
                    mutated = true
                } else if case .missingFromKeychain(_, let prior) = pool.slots[index].availability {
                    switch prior {
                    case .coolingDown(_, let until, _, _) where now >= until:
                        pool.slots[index].availability = .healthy
                        pool.slots[index].lastCooldownEndedAt = until
                    default:
                        pool.slots[index].availability = prior.keyAvailability
                    }
                    restored.append(keyID)
                    mutated = true
                }
            }

            if !hasEligibleActiveKey(in: pool, at: now) {
                if let firstEligible = pool.slots.firstIndex(where: { isEligible($0, at: now) }) {
                    let promotedID = pool.slots[firstEligible].id
                    if pool.activeKeyID != promotedID {
                        pool.activeKeyID = promotedID
                        pool.slots[firstEligible].lastActivatedAt = now
                        pool.epoch = pool.epoch.next
                        mutated = true
                    }
                } else if pool.activeKeyID != nil {
                    pool.activeKeyID = nil
                    pool.epoch = pool.epoch.next
                    mutated = true
                }
            }

            if mutated {
                pool.updatedAt = now
            }
            updatedPools.append(pool)
        }

        let orphans = existingKeychainIDs
            .subtracting(referenced)
            .sorted { $0.rawValue.uuidString < $1.rawValue.uuidString }

        let report = ReconciliationReport(
            newlyMissingKeys: newlyMissing,
            restoredKeys: restored,
            orphanedKeyIDs: orphans
        )
        return (updatedPools, report)
    }

    public static func validateAllPoolInvariants(_ pools: [SecretPool]) throws(VaultError) {
        var seenPoolIDs: Set<PoolID> = []
        var seenSlugs: Set<PoolSlug> = []
        var seenKeyIDs: Set<KeyID> = []
        var envOwners: [EnvSyncOwnershipKey: PoolSlug] = [:]

        for pool in pools {
            guard seenPoolIDs.insert(pool.id).inserted else {
                throw .duplicatePoolID(pool.id)
            }
            guard seenSlugs.insert(pool.slug).inserted else {
                throw .duplicatePoolSlug(pool.slug)
            }
            for slot in pool.slots {
                guard seenKeyIDs.insert(slot.id).inserted else {
                    throw .duplicateKeyID(slot.id)
                }
            }
            for target in pool.envSyncTargets {
                let key = target.ownershipKey
                if let existingOwner = envOwners[key] {
                    throw .duplicateEnvSyncTarget(
                        filePath: key.filePath,
                        variableName: key.variableName,
                        conflictingPool: existingOwner
                    )
                }
                envOwners[key] = pool.slug
            }
        }
    }

    private static func saturatingIncrement(_ value: Int) -> Int {
        min(max(value, 0), Int.max - 1) + 1
    }

    private static func prunedRotationTimestamps(
        _ timestamps: [Date],
        windowSeconds: Int,
        at now: Date
    ) -> [Date] {
        guard !timestamps.isEmpty else { return [] }
        let windowStart = now.addingTimeInterval(-TimeInterval(windowSeconds))
        return timestamps.filter { $0 > windowStart && $0 <= now }
    }

    private static func circuitBreakerRetryAfterSeconds(
        prunedTimestamps: [Date],
        policy: RotationCircuitBreakerPolicy,
        at now: Date
    ) -> Int {
        let sorted = prunedTimestamps.sorted()
        let thresholdIndex = max(0, sorted.count - policy.maxRotations)
        let thresholdTimestamp = sorted[thresholdIndex]
        let expiry = thresholdTimestamp.addingTimeInterval(TimeInterval(policy.windowSeconds))
        return max(1, Int(ceil(expiry.timeIntervalSince(now))))
    }

    @discardableResult
    private static func normalizeExpiredCooldowns(in pool: inout SecretPool, at now: Date) -> Bool {
        var changed = false
        for index in pool.slots.indices {
            if case .coolingDown(_, let until, _, _) = pool.slots[index].availability, now >= until {
                pool.slots[index].availability = .healthy
                pool.slots[index].lastCooldownEndedAt = until
                changed = true
            }
        }
        return changed
    }

    private static func resolveNonMutatingDecision(
        working: inout SecretPool,
        readiness: PoolReadiness,
        reportedKeyID: KeyID,
        isStaleEpoch: Bool,
        at now: Date
    ) -> RotationDecision {
        switch readiness {
        case .ready(let active, _, _):
            var activeKeyChanged = false
            if working.activeKeyID != active.id,
               let activeIndex = working.slots.firstIndex(where: { $0.id == active.id }) {
                working.activeKeyID = active.id
                working.slots[activeIndex].lastActivatedAt = now
                working.epoch = working.epoch.next
                working.updatedAt = now
                activeKeyChanged = true
            }
            let kind: RotationDecision.Kind = isStaleEpoch
                ? .staleEpoch(
                    reportedKeyID: reportedKeyID,
                    activeKeyID: active.id,
                    currentEpoch: working.epoch
                )
                : .alreadyRotated(
                    reportedKeyID: reportedKeyID,
                    currentActiveKeyID: active.id,
                    currentEpoch: working.epoch
                )
            return RotationDecision(
                updatedPool: working,
                kind: kind,
                activeKeyChanged: activeKeyChanged
            )
        case .allExhausted(let nextRecoveryAt, let coolingDownCount):
            let activeKeyChanged = working.activeKeyID != nil
            if activeKeyChanged {
                working.activeKeyID = nil
                working.epoch = working.epoch.next
                working.updatedAt = now
            }
            return RotationDecision(
                updatedPool: working,
                kind: .allExhausted(
                    reportedKeyID: reportedKeyID,
                    nextRecoveryAt: nextRecoveryAt,
                    coolingDownCount: coolingDownCount
                ),
                activeKeyChanged: activeKeyChanged
            )
        case .allUnavailable, .empty:
            let activeKeyChanged = working.activeKeyID != nil
            if activeKeyChanged {
                working.activeKeyID = nil
                working.epoch = working.epoch.next
                working.updatedAt = now
            }
            return RotationDecision(
                updatedPool: working,
                kind: .allExhausted(
                    reportedKeyID: reportedKeyID,
                    nextRecoveryAt: nil,
                    coolingDownCount: 0
                ),
                activeKeyChanged: activeKeyChanged
            )
        }
    }

    private static func hasEligibleActiveKey(in pool: SecretPool, at now: Date) -> Bool {
        guard let activeKeyID = pool.activeKeyID,
              let slot = pool.slots.first(where: { $0.id == activeKeyID })
        else {
            return false
        }
        return isEligible(slot, at: now)
    }

    private static func promoteNextEligible(
        in pool: inout SecretPool,
        afterIndex index: Int,
        at now: Date
    ) {
        let count = pool.slots.count
        for offset in 1..<count {
            let candidate = (index + offset) % count
            if isEligible(pool.slots[candidate], at: now) {
                pool.activeKeyID = pool.slots[candidate].id
                pool.slots[candidate].lastActivatedAt = now
                return
            }
        }
        pool.activeKeyID = nil
    }

    private static func earliestCooldown(
        in slots: [KeySlot],
        at now: Date
    ) -> (nextRecoveryAt: Date?, coolingDownCount: Int) {
        var earliest: Date?
        var count = 0
        for slot in slots {
            if case .coolingDown(_, let until, _, _) = effectiveAvailability(of: slot, at: now) {
                count += 1
                if let currentEarliest = earliest {
                    if until < currentEarliest {
                        earliest = until
                    }
                } else {
                    earliest = until
                }
            }
        }
        return (earliest, count)
    }

    private static func validateEnvSyncTargets(
        _ targets: [EnvSyncTarget],
        ownerSlug: PoolSlug,
        against pools: [SecretPool],
        ignoringPoolID: PoolID?
    ) throws(VaultError) {
        var seenInSelf: Set<EnvSyncOwnershipKey> = []
        for target in targets {
            let key = target.ownershipKey
            guard seenInSelf.insert(key).inserted else {
                throw .duplicateEnvSyncTarget(
                    filePath: key.filePath,
                    variableName: key.variableName,
                    conflictingPool: ownerSlug
                )
            }
        }

        for pool in pools where pool.id != ignoringPoolID {
            for existing in pool.envSyncTargets {
                let key = existing.ownershipKey
                if seenInSelf.contains(key) {
                    throw .duplicateEnvSyncTarget(
                        filePath: key.filePath,
                        variableName: key.variableName,
                        conflictingPool: pool.slug
                    )
                }
            }
        }
    }
}
