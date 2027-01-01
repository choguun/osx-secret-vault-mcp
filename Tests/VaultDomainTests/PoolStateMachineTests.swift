import Foundation
import XCTest
@testable import VaultDomain

final class PoolStateMachineTests: XCTestCase {
    private let baseTime = Date(timeIntervalSince1970: 1_700_000_000)

    private func makePool(
        slug: String = "openai-coding",
        keyCount: Int = 3,
        cooldownPolicy: CooldownPolicy = .default
    ) throws -> (SecretPool, [KeyID]) {
        let poolSlug = try PoolSlug(slug)
        let input = CreatePoolInput(
            slug: poolSlug,
            displayName: "OpenAI Coding",
            accessPolicy: .autoApprove,
            cooldownPolicy: cooldownPolicy
        )
        var (_, pool) = try PoolStateMachine.createPool(in: [], input: input, at: baseTime)
        var ids: [KeyID] = []
        for idx in 1...keyCount {
            let secret = try SecretMaterial("sk-test-key-\(idx)-abcdef123456")
            let keyID = KeyID()
            let slot = KeySlot(
                id: keyID,
                label: "Key \(idx)",
                fingerprint: .derive(from: secret),
                createdAt: baseTime
            )
            let result = try PoolStateMachine.addKey(to: pool, slot: slot, at: baseTime)
            pool = result.updatedPool
            ids.append(keyID)
        }
        return (pool, ids)
    }

    func testDuplicateExhaustionReportConvergesToAlreadyRotatedWithoutDoubleSkipping() throws {
        let (pool, keys) = try makePool(keyCount: 3)
        XCTAssertEqual(pool.activeKeyID, keys[0])
        let initialEpoch = pool.epoch

        let first = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[0],
            reason: .rateLimit429,
            at: baseTime
        )
        XCTAssertTrue(first.activeKeyChanged)
        XCTAssertEqual(
            first.kind,
            .rotated(previousKeyID: keys[0], newActiveKeyID: keys[1], newEpoch: initialEpoch.next)
        )
        XCTAssertEqual(first.updatedPool.activeKeyID, keys[1])

        let second = try PoolStateMachine.reportQuotaExhausted(
            pool: first.updatedPool,
            reportedKeyID: keys[0],
            reason: .rateLimit429,
            at: baseTime.addingTimeInterval(1)
        )
        XCTAssertFalse(second.activeKeyChanged)
        XCTAssertEqual(
            second.kind,
            .alreadyRotated(
                reportedKeyID: keys[0],
                currentActiveKeyID: keys[1],
                currentEpoch: initialEpoch.next
            )
        )
        XCTAssertEqual(second.updatedPool.activeKeyID, keys[1])
        XCTAssertEqual(second.updatedPool.epoch, initialEpoch.next)
        XCTAssertEqual(second.updatedPool.slots[1].availability, .healthy)
        XCTAssertEqual(second.updatedPool.slots[2].availability, .healthy)
    }

    func testStaleObservedEpochAfterHumanResetIsRejectedWithoutMutatingKey() throws {
        let (pool, keys) = try makePool(keyCount: 2)
        let observedEpochBeforeFailover = pool.epoch

        let rotated = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[0],
            observedEpoch: observedEpochBeforeFailover,
            reason: .quotaExceeded,
            at: baseTime
        )
        XCTAssertEqual(rotated.updatedPool.activeKeyID, keys[1])

        let reset = try PoolStateMachine.resetCooldown(
            in: rotated.updatedPool,
            keyID: keys[0],
            at: baseTime.addingTimeInterval(5)
        )
        let reactivated = try PoolStateMachine.manualRotate(
            in: reset.updatedPool,
            targetKeyID: keys[0],
            at: baseTime.addingTimeInterval(6)
        )
        XCTAssertEqual(reactivated.updatedPool.activeKeyID, keys[0])
        XCTAssertGreaterThan(reactivated.updatedPool.epoch, observedEpochBeforeFailover)

        let stale = try PoolStateMachine.reportQuotaExhausted(
            pool: reactivated.updatedPool,
            reportedKeyID: keys[0],
            observedEpoch: observedEpochBeforeFailover,
            reason: .quotaExceeded,
            at: baseTime.addingTimeInterval(7)
        )
        XCTAssertFalse(stale.activeKeyChanged)
        XCTAssertEqual(
            stale.kind,
            .staleEpoch(
                reportedKeyID: keys[0],
                activeKeyID: keys[0],
                currentEpoch: reactivated.updatedPool.epoch
            )
        )
        XCTAssertEqual(stale.updatedPool.activeKeyID, keys[0])
        XCTAssertEqual(stale.updatedPool.slots[0].availability, .healthy)
        XCTAssertEqual(stale.updatedPool.slots[0].quotaHitCount, 1)
    }

    func testReportingHealthyNonActiveKeyDoesNotPoisonItOrAdvanceActive() throws {
        let (pool, keys) = try makePool(keyCount: 3)
        XCTAssertEqual(pool.activeKeyID, keys[0])

        let decision = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[1],
            reason: .rateLimit429,
            at: baseTime
        )
        XCTAssertFalse(decision.activeKeyChanged)
        XCTAssertEqual(
            decision.kind,
            .alreadyRotated(
                reportedKeyID: keys[1],
                currentActiveKeyID: keys[0],
                currentEpoch: pool.epoch
            )
        )
        XCTAssertEqual(decision.updatedPool.activeKeyID, keys[0])
        XCTAssertEqual(decision.updatedPool.slots[1].availability, .healthy)
        XCTAssertEqual(decision.updatedPool.slots[1].quotaHitCount, 0)
    }

    func testLazyWallClockCooldownRecoveryWithoutTimers() throws {
        let (pool, keys) = try makePool(keyCount: 2)
        let first = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[0],
            reason: .rateLimit429,
            at: baseTime
        )
        let second = try PoolStateMachine.reportQuotaExhausted(
            pool: first.updatedPool,
            reportedKeyID: keys[1],
            reason: .rateLimit429,
            at: baseTime.addingTimeInterval(10)
        )
        guard case .allExhausted(let reported, let nextRecoveryAt, let coolingCount) = second.kind else {
            return XCTFail("expected allExhausted, got \(second.kind)")
        }
        XCTAssertEqual(reported, keys[1])
        XCTAssertEqual(nextRecoveryAt, baseTime.addingTimeInterval(60))
        XCTAssertEqual(coolingCount, 2)
        XCTAssertNil(second.updatedPool.activeKeyID)

        let stillCooling = PoolStateMachine.readiness(
            of: second.updatedPool,
            at: baseTime.addingTimeInterval(59)
        )
        XCTAssertEqual(
            stillCooling,
            .allExhausted(nextRecoveryAt: baseTime.addingTimeInterval(60), coolingDownCount: 2)
        )

        let recoveredAt = baseTime.addingTimeInterval(60)
        let recoveredReadiness = PoolStateMachine.readiness(of: second.updatedPool, at: recoveredAt)
        guard case .ready(let active, let healthyCount, let remainingCooling) = recoveredReadiness else {
            return XCTFail("expected ready after deadline, got \(recoveredReadiness)")
        }
        XCTAssertEqual(active.id, keys[0])
        XCTAssertEqual(healthyCount, 1)
        XCTAssertEqual(remainingCooling, 1)

        let readResolution = try PoolStateMachine.resolveActiveForRead(
            pool: second.updatedPool,
            at: recoveredAt
        )
        XCTAssertTrue(readResolution.activeKeyChanged)
        XCTAssertEqual(readResolution.activeSlot.id, keys[0])
        XCTAssertEqual(readResolution.activeSlot.availability, .healthy)
        XCTAssertEqual(readResolution.activeSlot.readCount, 1)
        XCTAssertEqual(readResolution.updatedPool.activeKeyID, keys[0])
    }

    func testPermanentExhaustionForBillingDisabledAndInvalidAuthNeverAutoRecovers() throws {
        let (pool, keys) = try makePool(keyCount: 2)
        XCTAssertTrue(ExhaustionReason.billingDisabled.isPermanentByDefault)
        XCTAssertTrue(ExhaustionReason.invalidAuth401.isPermanentByDefault)
        XCTAssertFalse(ExhaustionReason.rateLimit429.isPermanentByDefault)
        XCTAssertFalse(ExhaustionReason.quotaExceeded.isPermanentByDefault)
        XCTAssertFalse(ExhaustionReason.manual.isPermanentByDefault)

        let first = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[0],
            reason: .billingDisabled,
            at: baseTime
        )
        XCTAssertEqual(
            first.updatedPool.slots[0].availability,
            .exhausted(since: baseTime, reason: .billingDisabled)
        )
        XCTAssertEqual(first.updatedPool.activeKeyID, keys[1])

        let second = try PoolStateMachine.reportQuotaExhausted(
            pool: first.updatedPool,
            reportedKeyID: keys[1],
            reason: .invalidAuth401,
            at: baseTime.addingTimeInterval(1)
        )
        XCTAssertEqual(
            second.kind,
            .allExhausted(reportedKeyID: keys[1], nextRecoveryAt: nil, coolingDownCount: 0)
        )
        XCTAssertEqual(
            second.updatedPool.slots[1].availability,
            .exhausted(since: baseTime.addingTimeInterval(1), reason: .invalidAuth401)
        )

        let thirtyDaysLater = baseTime.addingTimeInterval(30 * 24 * 3600)
        XCTAssertEqual(
            PoolStateMachine.effectiveAvailability(of: second.updatedPool.slots[0], at: thirtyDaysLater),
            .exhausted(since: baseTime, reason: .billingDisabled)
        )
        XCTAssertEqual(
            PoolStateMachine.effectiveAvailability(of: second.updatedPool.slots[1], at: thirtyDaysLater),
            .exhausted(since: baseTime.addingTimeInterval(1), reason: .invalidAuth401)
        )
        XCTAssertEqual(
            PoolStateMachine.readiness(of: second.updatedPool, at: thirtyDaysLater),
            .allUnavailable
        )

        let manualReset = try PoolStateMachine.resetCooldown(
            in: second.updatedPool,
            keyID: keys[0],
            at: thirtyDaysLater
        )
        XCTAssertTrue(manualReset.activeKeyChanged)
        XCTAssertEqual(manualReset.updatedPool.activeKeyID, keys[0])
        XCTAssertEqual(manualReset.updatedPool.slots[0].availability, .healthy)
    }

    func testExponentialBackoffAcrossStrikesAndStrikeDecay() throws {
        let policy = CooldownPolicy.default
        let (initialPool, keys) = try makePool(keyCount: 2, cooldownPolicy: policy)
        var pool = initialPool
        var now = baseTime

        let strike1 = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[0],
            reason: .rateLimit429,
            at: now
        )
        guard case .coolingDown(_, let until1, _, let count1) = strike1.updatedPool.slots[0].availability else {
            return XCTFail("expected coolingDown after strike 1")
        }
        XCTAssertEqual(until1.timeIntervalSince(now), 60, accuracy: 0.001)
        XCTAssertEqual(count1, 1)

        now = until1.addingTimeInterval(5)
        pool = try PoolStateMachine.manualRotate(in: strike1.updatedPool, targetKeyID: keys[0], at: now).updatedPool
        let strike2 = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[0],
            reason: .rateLimit429,
            at: now
        )
        guard case .coolingDown(_, let until2, _, let count2) = strike2.updatedPool.slots[0].availability else {
            return XCTFail("expected coolingDown after strike 2")
        }
        XCTAssertEqual(until2.timeIntervalSince(now), 120, accuracy: 0.001)
        XCTAssertEqual(count2, 2)

        now = until2.addingTimeInterval(5)
        pool = try PoolStateMachine.manualRotate(in: strike2.updatedPool, targetKeyID: keys[0], at: now).updatedPool
        let strike3 = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[0],
            reason: .rateLimit429,
            at: now
        )
        guard case .coolingDown(_, let until3, _, let count3) = strike3.updatedPool.slots[0].availability else {
            return XCTFail("expected coolingDown after strike 3")
        }
        XCTAssertEqual(until3.timeIntervalSince(now), 240, accuracy: 0.001)
        XCTAssertEqual(count3, 3)

        now = until3.addingTimeInterval(TimeInterval(policy.strikeDecaySeconds))
        pool = try PoolStateMachine.manualRotate(in: strike3.updatedPool, targetKeyID: keys[0], at: now).updatedPool
        let afterDecay = try PoolStateMachine.reportQuotaExhausted(
            pool: pool,
            reportedKeyID: keys[0],
            reason: .rateLimit429,
            at: now
        )
        guard case .coolingDown(_, let untilDecayed, _, let countDecayed) = afterDecay.updatedPool.slots[0].availability else {
            return XCTFail("expected coolingDown after decay")
        }
        XCTAssertEqual(untilDecayed.timeIntervalSince(now), 60, accuracy: 0.001)
        XCTAssertEqual(countDecayed, 1)
    }

    func testCooldownPolicyClampsRetryAfterAndResetAtAndCapsMaxBackoff() throws {
        let policy = CooldownPolicy.default

        let shortRetry = policy.resolveCooldownUntil(
            now: baseTime,
            previousStrikes: 0,
            lastCooldownEndedAt: nil,
            callerRetryAfter: try CooldownDuration(seconds: 5),
            callerResetAt: nil
        )
        XCTAssertEqual(shortRetry.until.timeIntervalSince(baseTime), 10, accuracy: 0.001)

        let farReset = policy.resolveCooldownUntil(
            now: baseTime,
            previousStrikes: 0,
            lastCooldownEndedAt: nil,
            callerRetryAfter: try CooldownDuration(seconds: 300),
            callerResetAt: baseTime.addingTimeInterval(90 * 24 * 3600)
        )
        XCTAssertEqual(
            farReset.until.timeIntervalSince(baseTime),
            TimeInterval(policy.maxClampSeconds),
            accuracy: 0.001
        )

        let pastResetFallsBackToRetryAfter = policy.resolveCooldownUntil(
            now: baseTime,
            previousStrikes: 0,
            lastCooldownEndedAt: nil,
            callerRetryAfter: try CooldownDuration(seconds: 120),
            callerResetAt: baseTime.addingTimeInterval(-30)
        )
        XCTAssertEqual(pastResetFallsBackToRetryAfter.until.timeIntervalSince(baseTime), 120, accuracy: 0.001)

        let cappedBackoff = policy.resolveCooldownUntil(
            now: baseTime,
            previousStrikes: 40,
            lastCooldownEndedAt: nil,
            callerRetryAfter: nil,
            callerResetAt: nil
        )
        XCTAssertEqual(
            cappedBackoff.until.timeIntervalSince(baseTime),
            TimeInterval(policy.maxBackoffSeconds),
            accuracy: 0.001
        )
    }

    func testKeyLifecycleOperationsReorderDisableDeleteAndManualRotate() throws {
        let (pool, keys) = try makePool(keyCount: 3)

        let reordered = try PoolStateMachine.reorderKeys(
            in: pool,
            orderedIDs: [keys[2], keys[0], keys[1]],
            at: baseTime.addingTimeInterval(1)
        )
        XCTAssertEqual(reordered.slots.map(\.id), [keys[2], keys[0], keys[1]])
        XCTAssertEqual(reordered.activeKeyID, keys[0])

        XCTAssertThrowsError(
            try PoolStateMachine.reorderKeys(in: pool, orderedIDs: [keys[0], keys[0], keys[1]], at: baseTime)
        ) { error in
            XCTAssertEqual(error as? VaultError, .invalidKeyReorder)
        }

        let disabledActive = try PoolStateMachine.setKeyDisabled(
            in: reordered,
            keyID: keys[0],
            disabled: true,
            at: baseTime.addingTimeInterval(2)
        )
        XCTAssertTrue(disabledActive.activeKeyChanged)
        XCTAssertEqual(disabledActive.updatedPool.activeKeyID, keys[1])

        let rotated = try PoolStateMachine.manualRotate(
            in: disabledActive.updatedPool,
            targetKeyID: nil,
            at: baseTime.addingTimeInterval(3)
        )
        XCTAssertTrue(rotated.activeKeyChanged)
        XCTAssertEqual(rotated.newActive.id, keys[2])

        XCTAssertThrowsError(
            try PoolStateMachine.manualRotate(in: rotated.updatedPool, targetKeyID: keys[0], at: baseTime.addingTimeInterval(4))
        ) { error in
            XCTAssertEqual(error as? VaultError, .keyNotEligible(keys[0]))
        }

        let deletedActive = try PoolStateMachine.deleteKey(
            from: rotated.updatedPool,
            keyID: keys[2],
            at: baseTime.addingTimeInterval(5)
        )
        XCTAssertTrue(deletedActive.activeKeyChanged)
        XCTAssertEqual(deletedActive.updatedPool.activeKeyID, keys[1])
        XCTAssertEqual(deletedActive.updatedPool.slots.count, 2)
    }

    func testNonDestructiveReconcileMarksMissingRestoresReappearedAndReportsOrphans() throws {
        var (pool, keys) = try makePool(keyCount: 3)
        pool = PoolStateMachine.markMissingFromKeychain(
            in: pool,
            keyID: keys[1],
            at: baseTime
        ).updatedPool
        XCTAssertEqual(pool.slots[1].availability, .missingFromKeychain(detectedAt: baseTime))

        let orphanA = KeyID()
        let orphanB = KeyID()
        let reconcileTime = baseTime.addingTimeInterval(30)
        let existingKeychainIDs: Set<KeyID> = [keys[1], keys[2], orphanA, orphanB]

        let (reconciledPools, report) = PoolStateMachine.reconcile(
            pools: [pool],
            existingKeychainIDs: existingKeychainIDs,
            at: reconcileTime
        )
        let updated = try XCTUnwrap(reconciledPools.first)

        XCTAssertEqual(report.newlyMissingKeys, [keys[0]])
        XCTAssertEqual(report.restoredKeys, [keys[1]])
        XCTAssertEqual(Set(report.orphanedKeyIDs), Set([orphanA, orphanB]))
        XCTAssertTrue(report.hasFindings)

        XCTAssertEqual(updated.slots.count, 3)
        XCTAssertEqual(updated.slots[0].availability, .missingFromKeychain(detectedAt: reconcileTime))
        XCTAssertEqual(updated.slots[1].availability, .healthy)
        XCTAssertEqual(updated.slots[2].availability, .healthy)
        XCTAssertEqual(updated.activeKeyID, keys[1])
    }

    func testResolveActiveForReadReportsEmptyExhaustedAndUnavailableErrors() throws {
        let (_, emptyPool) = try PoolStateMachine.createPool(
            in: [],
            input: CreatePoolInput(
                slug: try PoolSlug("empty-pool"),
                displayName: "Empty",
                accessPolicy: .autoApprove
            ),
            at: baseTime
        )
        XCTAssertThrowsError(try PoolStateMachine.resolveActiveForRead(pool: emptyPool, at: baseTime)) { error in
            XCTAssertEqual(error as? VaultError, .poolEmpty(emptyPool.slug))
        }

        let (singlePool, keys) = try makePool(slug: "single-pool", keyCount: 1)
        let cooled = try PoolStateMachine.reportQuotaExhausted(
            pool: singlePool,
            reportedKeyID: keys[0],
            reason: .rateLimit429,
            at: baseTime
        )
        XCTAssertThrowsError(
            try PoolStateMachine.resolveActiveForRead(pool: cooled.updatedPool, at: baseTime.addingTimeInterval(10))
        ) { error in
            XCTAssertEqual(
                error as? VaultError,
                .poolAllExhausted(
                    singlePool.slug,
                    nextRecoveryAt: baseTime.addingTimeInterval(60),
                    coolingDownCount: 1
                )
            )
        }

        let disabled = try PoolStateMachine.setKeyDisabled(
            in: singlePool,
            keyID: keys[0],
            disabled: true,
            at: baseTime
        )
        XCTAssertThrowsError(
            try PoolStateMachine.resolveActiveForRead(pool: disabled.updatedPool, at: baseTime)
        ) { error in
            XCTAssertEqual(error as? VaultError, .poolAllUnavailable(singlePool.slug))
        }
    }

    func testUpdateAndDeletePoolPreserveCrossPoolUniqueness() throws {
        let target1 = EnvSyncTarget(
            filePath: try AbsoluteFilePath("/tmp/app/.env"),
            variableName: try EnvVarName("KEY_ONE"),
            format: .dotenv
        )
        let target2 = EnvSyncTarget(
            filePath: try AbsoluteFilePath("/tmp/app/.env"),
            variableName: try EnvVarName("KEY_TWO"),
            format: .dotenv
        )
        let (pools1, poolA) = try PoolStateMachine.createPool(
            in: [],
            input: CreatePoolInput(
                slug: try PoolSlug("pool-a"),
                displayName: "Pool A",
                accessPolicy: .autoApprove,
                envSyncTargets: [target1]
            ),
            at: baseTime
        )
        let (pools2, poolB) = try PoolStateMachine.createPool(
            in: pools1,
            input: CreatePoolInput(
                slug: try PoolSlug("pool-b"),
                displayName: "Pool B",
                accessPolicy: .autoApprove,
                envSyncTargets: [target2]
            ),
            at: baseTime
        )

        XCTAssertThrowsError(
            try PoolStateMachine.updatePool(
                in: pools2,
                id: poolB.id,
                input: UpdatePoolInput(
                    slug: poolB.slug,
                    displayName: "Pool B",
                    accessPolicy: .autoApprove,
                    cooldownPolicy: .default,
                    envSyncTargets: [target1]
                ),
                at: baseTime.addingTimeInterval(1)
            )
        ) { error in
            XCTAssertEqual(
                error as? VaultError,
                .duplicateEnvSyncTarget(
                    filePath: target1.filePath,
                    variableName: target1.variableName,
                    conflictingPool: poolA.slug
                )
            )
        }

        let (pools3, updatedB, envChanged) = try PoolStateMachine.updatePool(
            in: pools2,
            id: poolB.id,
            input: UpdatePoolInput(
                slug: try PoolSlug("pool-b-renamed"),
                displayName: "Pool B Renamed",
                accessPolicy: .requireApprovalEachTime,
                cooldownPolicy: .default,
                envSyncTargets: [target2]
            ),
            at: baseTime.addingTimeInterval(2)
        )
        XCTAssertFalse(envChanged)
        XCTAssertEqual(updatedB.slug, try PoolSlug("pool-b-renamed"))

        let (poolsAfterDelete, deleted) = try PoolStateMachine.deletePool(in: pools3, id: poolA.id)
        XCTAssertEqual(deleted.id, poolA.id)
        XCTAssertEqual(poolsAfterDelete.map(\.id), [poolB.id])
    }

    func testRotationThroughput() throws {
        let iterations = 10_000
        let (initialPool, _) = try makePool(keyCount: 10, cooldownPolicy: .default)
        var pool = initialPool
        var simulatedNow = baseTime
        var samplesNanoseconds: [Double] = []
        samplesNanoseconds.reserveCapacity(iterations)
        var rotatedCount = 0

        let clock = ContinuousClock()
        for _ in 0..<iterations {
            guard let activeID = pool.activeKeyID else {
                XCTFail("pool unexpectedly lost activeKeyID during cyclic throughput benchmark")
                return
            }
            let start = clock.now
            let decision = try PoolStateMachine.reportQuotaExhausted(
                pool: pool,
                reportedKeyID: activeID,
                observedEpoch: pool.epoch,
                reason: .rateLimit429,
                at: simulatedNow
            )
            let elapsed = start.duration(to: clock.now)
            let nanos = Double(elapsed.components.seconds) * 1_000_000_000.0
                + Double(elapsed.components.attoseconds) / 1_000_000_000.0
            samplesNanoseconds.append(nanos)

            if case .rotated = decision.kind {
                rotatedCount += 1
            }
            pool = decision.updatedPool
            simulatedNow = simulatedNow.addingTimeInterval(400)
        }

        XCTAssertEqual(rotatedCount, iterations)
        samplesNanoseconds.sort()
        let medianMs = samplesNanoseconds[iterations / 2] / 1_000_000.0
        let p95Ms = samplesNanoseconds[Int(Double(iterations) * 0.95)] / 1_000_000.0
        let meanMs = (samplesNanoseconds.reduce(0, +) / Double(iterations)) / 1_000_000.0

        print(
            String(
                format: "ROTATION_THROUGHPUT iterations=%d median_ms=%.6f p95_ms=%.6f mean_ms=%.6f",
                iterations,
                medianMs,
                p95Ms,
                meanMs
            )
        )
        XCTAssertLessThan(medianMs, 0.050, "median rotation latency exceeded 0.050 ms budget")
    }
}
