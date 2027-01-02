import AppKit
import Foundation
import XCTest
@testable import SecretVaultApp
@testable import VaultCore
import VaultDomain

@MainActor
final class ApprovalCoordinatorTests: XCTestCase {
    private func makePeer(
        pid: Int32,
        path: String = "/usr/local/bin/claude",
        displayName: String = "Claude",
        reportedClientName: String? = "claude-code"
    ) -> AgentPeer {
        AgentPeer(
            pid: pid,
            executablePath: path,
            displayName: displayName,
            viaSelfRelay: true,
            uid: 501,
            reportedClientName: reportedClientName
        )
    }

    private func makeRequest(
        poolID: PoolID = PoolID(),
        slug: String = "prod-openai",
        displayName: String = "Prod OpenAI",
        policy: MCPAccessPolicy = .requireApprovalEachTime,
        peer: AgentPeer,
        operationDescription: String = "get_secret",
        reportedKeyHint: KeyFingerprint? = nil,
        exhaustionReason: ExhaustionReason? = nil,
        sessionDuration: SessionDuration? = nil
    ) throws -> ApprovalConfirmationRequest {
        let resolvedSessionDuration: SessionDuration?
        if let sessionDuration {
            resolvedSessionDuration = sessionDuration
        } else if case .requireApprovalPerSession(let duration) = policy {
            resolvedSessionDuration = duration
        } else {
            resolvedSessionDuration = nil
        }

        return ApprovalConfirmationRequest(
            poolID: poolID,
            poolSlug: try PoolSlug(slug),
            poolDisplayName: displayName,
            policy: policy,
            peer: peer,
            operationDescription: operationDescription,
            reportedKeyHint: reportedKeyHint,
            exhaustionReason: exhaustionReason,
            sessionDuration: resolvedSessionDuration,
            requestedAt: Date()
        )
    }

    private func waitUntil(
        timeout: Duration = .seconds(2),
        condition: @MainActor () -> Bool
    ) async -> Bool {
        let deadline = ContinuousClock().now + timeout
        while ContinuousClock().now < deadline {
            if condition() {
                return true
            }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return condition()
    }

    private func makeIsolatedVaultWithCoordinator(
        promptTimeout: Duration = .seconds(60)
    ) async throws -> (
        vault: Vault,
        coordinator: ApprovalCoordinator,
        model: VaultAppModel,
        serviceName: String,
        tempDir: URL,
        cleanup: @MainActor () -> Void
    ) {
        let runID = UUID().uuidString.lowercased()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("secret-vault-approval-tests-\(runID)", isDirectory: true)
        let serviceName = "com.choguun.osx-secret-vault-mcp.approvaltest.\(runID)"

        let timeoutSeconds = Double(promptTimeout.components.seconds)
            + Double(promptTimeout.components.attoseconds) / 1e18
        let coordinator = ApprovalCoordinator(
            promptTimeoutSeconds: max(0.1, timeoutSeconds),
            isTouchIDSimulated: true
        )

        final class ModelBox: @unchecked Sendable {
            private let lock = NSLock()
            private var model: VaultAppModel?

            func set(_ model: VaultAppModel) {
                lock.lock()
                self.model = model
                lock.unlock()
            }

            func get() -> VaultAppModel? {
                lock.lock()
                defer { lock.unlock() }
                return model
            }
        }
        let modelBox = ModelBox()
        let eventRelay = ApprovalEventRelay { [weak coordinator] event in
            coordinator?.handlePromptEvent(event)
            if case .sessionsChanged(let sessions) = event {
                modelBox.get()?.applyActiveSessions(sessions)
            }
        }

        let vault = try await Vault.live(
            appSupportDirectory: tempDir,
            keychainService: serviceName,
            approvalConfirmHandler: coordinator.makeConfirmHandler(),
            biometricEnabled: false,
            promptTimeout: promptTimeout,
            onApprovalEvent: eventRelay.makeCallback()
        )

        let bridgePath = try AbsoluteFilePath("/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp")
        let model = VaultAppModel(
            vault: vault,
            bridgePath: bridgePath,
            approvalCoordinator: coordinator
        )
        modelBox.set(model)
        await model.refreshFromVault()

        let cleanup: @MainActor () -> Void = {
            eventRelay.stop()
            try? LoginKeychainStore(serviceName: serviceName).deleteAllForService()
            try? FileManager.default.removeItem(at: tempDir)
        }
        return (vault, coordinator, model, serviceName, tempDir, cleanup)
    }

    func testFIFOSerializationOfTwoConcurrentPromptsFromDistinctAgents() async throws {
        let coordinator = ApprovalCoordinator(promptTimeoutSeconds: 30, isTouchIDSimulated: true)
        defer { coordinator.cancelAll() }

        let reqA = try makeRequest(
            slug: "pool-alpha",
            displayName: "Pool Alpha",
            policy: .requireApprovalEachTime,
            peer: makePeer(pid: 1001, path: "/usr/local/bin/claude", displayName: "Claude")
        )
        let reqB = try makeRequest(
            slug: "pool-beta",
            displayName: "Pool Beta",
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: makePeer(pid: 2002, path: "/usr/local/bin/codex", displayName: "Codex")
        )

        let taskA = Task { await coordinator.requestConfirmation(reqA) }
        let firstPresented = await waitUntil { coordinator.activePrompt?.id == reqA.id }
        XCTAssertTrue(firstPresented)
        XCTAssertEqual(coordinator.queuedCount, 0)
        XCTAssertEqual(coordinator.totalPendingCount, 1)

        let taskB = Task { await coordinator.requestConfirmation(reqB) }
        let secondQueued = await waitUntil { coordinator.queuedCount == 1 }
        XCTAssertTrue(secondQueued)
        XCTAssertEqual(coordinator.activePrompt?.id, reqA.id)
        XCTAssertEqual(coordinator.totalPendingCount, 2)

        XCTAssertTrue(coordinator.resolveActive(with: .approveOnce))
        let decisionA = await taskA.value
        XCTAssertEqual(decisionA, .approveOnce)

        let secondPromoted = await waitUntil { coordinator.activePrompt?.id == reqB.id }
        XCTAssertTrue(secondPromoted)
        XCTAssertEqual(coordinator.queuedCount, 0)
        XCTAssertEqual(coordinator.totalPendingCount, 1)
        XCTAssertEqual(coordinator.activePrompt?.allowsSessionApproval, true)

        XCTAssertTrue(coordinator.resolveActive(with: .deny(.userRejected)))
        let decisionB = await taskB.value
        XCTAssertEqual(decisionB, .deny(.userRejected))
        XCTAssertNil(coordinator.activePrompt)
        XCTAssertEqual(coordinator.queuedCount, 0)
        XCTAssertEqual(coordinator.totalPendingCount, 0)
    }

    func testCoalescingOfTwoIdenticalConcurrentPerSessionPromptsThroughVault() async throws {
        let (vault, coordinator, model, _, _, cleanup) = try await makeIsolatedVaultWithCoordinator()
        defer {
            coordinator.cancelAll()
            model.stopObserving()
            cleanup()
        }

        let slug = try PoolSlug("session-coalesce")
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: slug,
                displayName: "Session Coalesce",
                accessPolicy: .requireApprovalPerSession(duration: .fifteenMinutes)
            )
        )
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-coalesce-primary-111122223333")
        )

        let peerA = makePeer(pid: 4101, path: "/usr/local/bin/claude", displayName: "Claude")
        let task1 = Task {
            try await vault.fetchActiveSecret(slug: slug, caller: .mcpAgent(peerA))
        }
        let task2 = Task {
            try await vault.fetchActiveSecret(slug: slug, caller: .mcpAgent(peerA))
        }

        let promptAppeared = await waitUntil { coordinator.activePrompt != nil }
        XCTAssertTrue(promptAppeared)
        try await Task.sleep(for: .milliseconds(60))
        XCTAssertEqual(coordinator.queuedCount, 0)
        XCTAssertEqual(coordinator.totalPendingCount, 1)
        XCTAssertEqual(coordinator.activePrompt?.allowsSessionApproval, true)

        XCTAssertTrue(coordinator.resolveActive(with: .approveForSession))

        let lease1 = try await task1.value
        let lease2 = try await task2.value
        XCTAssertEqual(lease1.secret.exposeUTF8(), "sk-coalesce-primary-111122223333")
        XCTAssertEqual(lease2.secret.exposeUTF8(), "sk-coalesce-primary-111122223333")
        XCTAssertNil(coordinator.activePrompt)

        let sessionSynced = await waitUntil { model.activeSessions.count == 1 }
        XCTAssertTrue(sessionSynced)

        let cachedLease = try await vault.fetchActiveSecret(slug: slug, caller: .mcpAgent(peerA))
        XCTAssertEqual(cachedLease.secret.exposeUTF8(), "sk-coalesce-primary-111122223333")
        XCTAssertNil(coordinator.activePrompt)

        let peerB = makePeer(pid: 4102, path: "/usr/local/bin/claude", displayName: "Claude")
        let taskB = Task {
            try await vault.fetchActiveSecret(slug: slug, caller: .mcpAgent(peerB))
        }
        let secondPeerPrompted = await waitUntil { coordinator.activePrompt?.request.peer.pid == 4102 }
        XCTAssertTrue(secondPeerPrompted)
        XCTAssertTrue(coordinator.resolveActive(with: .approveOnce))
        let leaseB = try await taskB.value
        XCTAssertEqual(leaseB.secret.exposeUTF8(), "sk-coalesce-primary-111122223333")
    }

    func testTimeoutDismissalUnblocksVaultAndAdvancesQueuedPrompt() async throws {
        let (vault, coordinator, model, _, _, cleanup) = try await makeIsolatedVaultWithCoordinator(
            promptTimeout: .milliseconds(160)
        )
        defer {
            coordinator.cancelAll()
            model.stopObserving()
            cleanup()
        }

        let slug = try PoolSlug("timeout-pool")
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: slug,
                displayName: "Timeout Pool",
                accessPolicy: .requireApprovalEachTime
            )
        )
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-timeout-primary-111122223333")
        )

        let peer = makePeer(pid: 5101)
        do {
            _ = try await vault.fetchActiveSecret(slug: slug, caller: .mcpAgent(peer))
            XCTFail("Expected approval timeout error")
        } catch VaultError.approvalDenied(.timedOut) {
        }

        let clearedAfterTimeout = await waitUntil { coordinator.activePrompt == nil }
        XCTAssertTrue(clearedAfterTimeout)

        let retryTask = Task {
            try await vault.fetchActiveSecret(slug: slug, caller: .mcpAgent(peer))
        }
        let retryPrompted = await waitUntil { coordinator.activePrompt != nil }
        XCTAssertTrue(retryPrompted)
        XCTAssertTrue(coordinator.resolveActive(with: .approveOnce))
        let retryLease = try await retryTask.value
        XCTAssertEqual(retryLease.secret.exposeUTF8(), "sk-timeout-primary-111122223333")

        let directCoordinator = ApprovalCoordinator(promptTimeoutSeconds: 30, isTouchIDSimulated: true)
        defer { directCoordinator.cancelAll() }

        let req1 = try makeRequest(slug: "q1", peer: makePeer(pid: 5201))
        let req2 = try makeRequest(slug: "q2", peer: makePeer(pid: 5202))
        let first = Task { await directCoordinator.requestConfirmation(req1) }
        let firstShown = await waitUntil { directCoordinator.activePrompt?.id == req1.id }
        XCTAssertTrue(firstShown)

        let second = Task { await directCoordinator.requestConfirmation(req2) }
        let secondEnqueued = await waitUntil { directCoordinator.queuedCount == 1 }
        XCTAssertTrue(secondEnqueued)

        directCoordinator.handlePromptFinished(id: req1.id)
        let firstResult = await first.value
        XCTAssertEqual(firstResult, .deny(.timedOut))

        let advancedToSecond = await waitUntil { directCoordinator.activePrompt?.id == req2.id }
        XCTAssertTrue(advancedToSecond)
        XCTAssertEqual(directCoordinator.queuedCount, 0)
        XCTAssertTrue(directCoordinator.resolveActive(with: .approveOnce))
        let secondResult = await second.value
        XCTAssertEqual(secondResult, .approveOnce)
    }

    func testTaskCancellationCleansActiveAndQueuedEntriesWithoutLeakingContinuations() async throws {
        let coordinator = ApprovalCoordinator(promptTimeoutSeconds: 30, isTouchIDSimulated: true)
        defer { coordinator.cancelAll() }

        let reqA = try makeRequest(slug: "cancel-a", peer: makePeer(pid: 6001))
        let reqB = try makeRequest(slug: "cancel-b", peer: makePeer(pid: 6002))
        let reqC = try makeRequest(slug: "cancel-c", peer: makePeer(pid: 6003))

        let taskA = Task { await coordinator.requestConfirmation(reqA) }
        let shownA = await waitUntil { coordinator.activePrompt?.id == reqA.id }
        XCTAssertTrue(shownA)

        let taskB = Task { await coordinator.requestConfirmation(reqB) }
        let queuedB = await waitUntil { coordinator.queuedCount == 1 }
        XCTAssertTrue(queuedB)

        let taskC = Task { await coordinator.requestConfirmation(reqC) }
        let queuedC = await waitUntil { coordinator.queuedCount == 2 }
        XCTAssertTrue(queuedC)

        taskB.cancel()
        let resultB = await taskB.value
        XCTAssertEqual(resultB, .deny(.userRejected))
        XCTAssertEqual(coordinator.activePrompt?.id, reqA.id)
        XCTAssertEqual(coordinator.queuedCount, 1)

        taskA.cancel()
        let resultA = await taskA.value
        XCTAssertEqual(resultA, .deny(.userRejected))

        let promotedC = await waitUntil { coordinator.activePrompt?.id == reqC.id }
        XCTAssertTrue(promotedC)
        XCTAssertEqual(coordinator.queuedCount, 0)

        XCTAssertTrue(coordinator.resolveActive(with: .approveOnce))
        let resultC = await taskC.value
        XCTAssertEqual(resultC, .approveOnce)
        XCTAssertNil(coordinator.activePrompt)

        let preCancelledTask = Task { () -> ApprovalConfirmationDecision in
            withUnsafeCurrentTask { $0?.cancel() }
            return await coordinator.requestConfirmation(reqA)
        }
        let preCancelledResult = await preCancelledTask.value
        XCTAssertEqual(preCancelledResult, .deny(.userRejected))
        XCTAssertNil(coordinator.activePrompt)
    }

    func testScreenLockObserverRevocationClearsModelActiveSessionsAndInFlightPrompts() async throws {
        let (vault, coordinator, model, _, _, cleanup) = try await makeIsolatedVaultWithCoordinator()
        defer {
            coordinator.cancelAll()
            model.stopObserving()
            cleanup()
        }

        let center = NotificationCenter()
        let observer = vault.makeScreenLockObserver(observeDistributedScreenLock: false)
        observer.observe(
            center: center,
            notificationNames: [
                NSWorkspace.screensDidSleepNotification,
                NSWorkspace.willSleepNotification,
            ]
        )
        defer { observer.stop() }

        let slug = try PoolSlug("screen-lock-pool")
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: slug,
                displayName: "Screen Lock Pool",
                accessPolicy: .requireApprovalPerSession(duration: .fifteenMinutes)
            )
        )
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-lock-primary-111122223333")
        )

        let peerA = makePeer(pid: 7101)
        let grantTask = Task {
            try await vault.fetchActiveSecret(slug: slug, caller: .mcpAgent(peerA))
        }
        let promptedA = await waitUntil { coordinator.activePrompt != nil }
        XCTAssertTrue(promptedA)
        XCTAssertTrue(coordinator.resolveActive(with: .approveForSession))
        _ = try await grantTask.value

        let hasSession = await waitUntil { model.activeSessions.count == 1 }
        XCTAssertTrue(hasSession)

        let peerB = makePeer(pid: 7102)
        let pendingTaskB = Task {
            try await vault.fetchActiveSecret(slug: slug, caller: .mcpAgent(peerB))
        }
        let promptedB = await waitUntil { coordinator.activePrompt?.request.peer.pid == 7102 }
        XCTAssertTrue(promptedB)

        center.post(name: NSWorkspace.screensDidSleepNotification, object: nil)

        let sessionsCleared = await waitUntil {
            model.activeSessions.isEmpty && coordinator.activePrompt == nil
        }
        XCTAssertTrue(sessionsCleared)

        do {
            _ = try await pendingTaskB.value
            XCTFail("Expected in-flight prompt to be cancelled on screen lock")
        } catch VaultError.approvalDenied(.userRejected) {
        }

        let remainingVaultSessions = await vault.activeApprovalSessions()
        XCTAssertTrue(remainingVaultSessions.isEmpty)
    }

    func testLaunchOptionsRestrictsTouchIDSimulationAndCustomTimeoutToTestDriverMode() {
        let productionParsed = LaunchOptions.parse(
            arguments: [
                "--simulate-touch-id",
                "--approval-timeout-seconds", "2",
            ],
            environment: [:]
        )
        XCTAssertTrue(productionParsed.effectiveBiometricEnabled)
        XCTAssertEqual(productionParsed.effectiveApprovalTimeoutSeconds, 60)

        let testDriverParsed = LaunchOptions.parse(
            arguments: [
                "--test-driver-socket", "/tmp/sv-driver.sock",
                "--simulate-touch-id",
                "--approval-timeout-seconds", "2",
            ],
            environment: [:]
        )
        XCTAssertFalse(testDriverParsed.effectiveBiometricEnabled)
        XCTAssertEqual(testDriverParsed.effectiveApprovalTimeoutSeconds, 2)

        let clampedOverflow = LaunchOptions.parse(
            arguments: [
                "--test-driver-socket", "/tmp/sv-driver.sock",
                "--approval-timeout-seconds", "1e300",
            ],
            environment: [:]
        )
        XCTAssertEqual(clampedOverflow.effectiveApprovalTimeoutSeconds, LaunchOptions.maxApprovalTimeoutSeconds)

        let nonFiniteTimeout = LaunchOptions.parse(
            arguments: [
                "--test-driver-socket", "/tmp/sv-driver.sock",
                "--approval-timeout-seconds", "inf",
            ],
            environment: [:]
        )
        XCTAssertEqual(nonFiniteTimeout.effectiveApprovalTimeoutSeconds, LaunchOptions.defaultApprovalTimeoutSeconds)

        let nonPositiveTimeout = LaunchOptions.parse(
            arguments: [
                "--test-driver-socket", "/tmp/sv-driver.sock",
                "--approval-timeout-seconds", "0",
            ],
            environment: [:]
        )
        XCTAssertEqual(nonPositiveTimeout.effectiveApprovalTimeoutSeconds, LaunchOptions.defaultApprovalTimeoutSeconds)
    }

    func testResolvePromptRejectsStalePromptIDAfterNextPromptPromotes() async throws {
        let coordinator = ApprovalCoordinator(promptTimeoutSeconds: 30, isTouchIDSimulated: true)
        defer { coordinator.cancelAll() }

        let reqA = try makeRequest(
            slug: "pool-a",
            displayName: "Pool A",
            policy: .requireApprovalEachTime,
            peer: makePeer(pid: 8101, path: "/usr/local/bin/claude", displayName: "Claude")
        )
        let reqB = try makeRequest(
            slug: "pool-b",
            displayName: "Pool B",
            policy: .requireApprovalEachTime,
            peer: makePeer(pid: 8102, path: "/usr/local/bin/codex", displayName: "Codex")
        )

        let taskA = Task { await coordinator.requestConfirmation(reqA) }
        let shownA = await waitUntil { coordinator.activePrompt?.id == reqA.id }
        XCTAssertTrue(shownA)

        let taskB = Task { await coordinator.requestConfirmation(reqB) }
        let queuedB = await waitUntil { coordinator.queuedCount == 1 }
        XCTAssertTrue(queuedB)

        XCTAssertFalse(coordinator.resolvePrompt(id: reqB.id, with: .approveOnce))
        XCTAssertEqual(coordinator.activePrompt?.id, reqA.id)
        XCTAssertEqual(coordinator.queuedCount, 1)

        coordinator.handlePromptFinished(id: reqA.id)
        let decisionA = await taskA.value
        XCTAssertEqual(decisionA, .deny(.timedOut))

        let promotedB = await waitUntil { coordinator.activePrompt?.id == reqB.id }
        XCTAssertTrue(promotedB)
        XCTAssertEqual(coordinator.queuedCount, 0)

        XCTAssertFalse(coordinator.resolvePrompt(id: reqA.id, with: .approveOnce))
        XCTAssertEqual(coordinator.activePrompt?.id, reqB.id)
        XCTAssertEqual(coordinator.totalPendingCount, 1)

        XCTAssertTrue(coordinator.resolvePrompt(id: reqB.id, with: .deny(.userRejected)))
        let decisionB = await taskB.value
        XCTAssertEqual(decisionB, .deny(.userRejected))
        XCTAssertNil(coordinator.activePrompt)
        XCTAssertEqual(coordinator.totalPendingCount, 0)
    }

    func testApprovalEventRelayDeliversEventsStrictlyInFIFOOrder() async throws {
        var observed: [ApprovalPromptEvent] = []
        let relay = ApprovalEventRelay { event in
            observed.append(event)
        }
        defer { relay.stop() }

        let callback = relay.makeCallback()
        let poolID = PoolID()
        let slug = try PoolSlug("fifo-pool")
        let expectedIDs = (0..<40).map { _ in UUID() }
        var expectedEvents: [ApprovalPromptEvent] = []
        expectedEvents.reserveCapacity(expectedIDs.count + 2)

        for id in expectedIDs {
            expectedEvents.append(.promptFinished(id: id))
        }
        let session = ActiveApprovalSession(
            poolID: poolID,
            poolSlug: slug,
            grantKey: PeerGrantKey(
                pid: 9001,
                executablePath: "/usr/local/bin/claude"
            ),
            agentDisplayName: "Claude",
            grantedAt: Date(),
            expiresAt: Date().addingTimeInterval(300)
        )
        expectedEvents.append(.sessionsChanged([session]))
        expectedEvents.append(.sessionsChanged([]))

        let eventsToSend = expectedEvents
        await Task.detached {
            for event in eventsToSend {
                callback(event)
            }
        }.value

        let drained = await waitUntil { observed.count == eventsToSend.count }
        XCTAssertTrue(drained)
        XCTAssertEqual(observed, eventsToSend)

        relay.stop()
        callback(.promptFinished(id: UUID()))
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertEqual(observed.count, eventsToSend.count)
    }
}
