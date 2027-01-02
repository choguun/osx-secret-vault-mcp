import Foundation
import XCTest
@testable import VaultCore
import VaultDomain

private final class TestClock: VaultClock, @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    init(_ initial: Date) {
        self.current = initial
    }

    func now() -> Date {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    func advance(by seconds: TimeInterval) {
        lock.lock()
        current = current.addingTimeInterval(seconds)
        lock.unlock()
    }
}

private final class CountingBiometricAuthenticator: BiometricAuthenticator, @unchecked Sendable {
    private let lock = NSLock()
    private var _callCount = 0
    private var _cancelledCount = 0
    private let delay: Duration
    private let result: BiometricAuthResult

    init(delay: Duration = .zero, result: BiometricAuthResult = .authenticated) {
        self.delay = delay
        self.result = result
    }

    var callCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _callCount
    }

    var cancelledCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _cancelledCount
    }

    func evaluate(reason: String) async -> BiometricAuthResult {
        lock.withLock {
            _callCount += 1
        }

        if delay > .zero {
            do {
                try await Task.sleep(for: delay)
            } catch {
                lock.withLock {
                    _cancelledCount += 1
                }
                return .denied(.userRejected)
            }
        }
        return result
    }
}

private final class AtomicCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0

    func increment() -> Int {
        lock.lock()
        defer { lock.unlock() }
        value += 1
        return value
    }

    var current: Int {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

final class ApprovalGateTests: XCTestCase {
    private func makePeer(pid: Int32, path: String = "/usr/local/bin/claude") -> AgentPeer {
        AgentPeer(
            pid: pid,
            executablePath: path,
            displayName: "Claude",
            viaSelfRelay: true,
            uid: 501
        )
    }

    private func makeRequest(
        poolID: PoolID = PoolID(),
        slug: String = "openai",
        policy: MCPAccessPolicy,
        peer: AgentPeer,
        operationDescription: String = "get_secret",
        reportedKeyHint: KeyFingerprint? = nil,
        exhaustionReason: ExhaustionReason? = nil
    ) throws -> AccessApprovalRequest {
        AccessApprovalRequest(
            poolID: poolID,
            poolSlug: try PoolSlug(slug),
            poolDisplayName: "OpenAI",
            policy: policy,
            peer: peer,
            operationDescription: operationDescription,
            reportedKeyHint: reportedKeyHint,
            exhaustionReason: exhaustionReason
        )
    }

    func testHiddenAndAutoApprovePoliciesSkipPrompts() async throws {
        let auth = CountingBiometricAuthenticator()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(clock: clock, biometricEnabled: true, authenticator: auth)
        let peer = makePeer(pid: 100)

        let hiddenDecision = await gate.authorize(try makeRequest(policy: .hidden, peer: peer))
        XCTAssertEqual(hiddenDecision, .denied(.userRejected))

        let autoDecision = await gate.authorize(try makeRequest(policy: .autoApprove, peer: peer))
        XCTAssertEqual(autoDecision, .approvedAuto)
        XCTAssertEqual(auth.callCount, 0)
    }

    func testInFlightCoalescingCallsConfirmAndBiometricOnceForSameSessionKey() async throws {
        let auth = CountingBiometricAuthenticator(delay: .milliseconds(40))
        let confirmCounter = AtomicCounter()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(5),
            biometricEnabled: true,
            authenticator: auth,
            confirmHandler: { _ in
                _ = confirmCounter.increment()
                try? await Task.sleep(for: .milliseconds(40))
                return .approveForSession
            }
        )

        let poolID = PoolID()
        let peer = makePeer(pid: 4242)
        let request = try makeRequest(
            poolID: poolID,
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: peer
        )

        let decisions = await withTaskGroup(of: ApprovalDecision.self) { group in
            for _ in 0..<4 {
                group.addTask {
                    await gate.authorize(request)
                }
            }
            var collected: [ApprovalDecision] = []
            for await decision in group {
                collected.append(decision)
            }
            return collected
        }

        XCTAssertEqual(confirmCounter.current, 1)
        XCTAssertEqual(auth.callCount, 1)
        XCTAssertEqual(decisions.count, 4)
        for decision in decisions {
            guard case .approvedByUser(let session) = decision, let session else {
                XCTFail("Expected .approvedByUser with session, got \(decision)")
                return
            }
            XCTAssertEqual(session.poolID, poolID)
            XCTAssertEqual(session.grantKey, peer.grantKey)
        }

        let cached = await gate.authorize(request)
        guard case .approvedByCachedSession = cached else {
            XCTFail("Expected cached session on follow-up call, got \(cached)")
            return
        }
        XCTAssertEqual(confirmCounter.current, 1)
        XCTAssertEqual(auth.callCount, 1)
    }

    func testSessionGrantsAreIsolatedAcrossPIDsExecutablePathsAndPools() async throws {
        let auth = CountingBiometricAuthenticator()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(clock: clock, biometricEnabled: true, authenticator: auth)

        let poolA = PoolID()
        let poolB = PoolID()
        let peerA1 = makePeer(pid: 101, path: "/usr/bin/node")
        let peerA2 = makePeer(pid: 202, path: "/usr/bin/node")
        let peerOtherBinary = makePeer(pid: 101, path: "/usr/bin/python3")

        let policy = MCPAccessPolicy.requireApprovalPerSession(duration: .fifteenMinutes)

        _ = await gate.authorize(try makeRequest(poolID: poolA, policy: policy, peer: peerA1))
        XCTAssertEqual(auth.callCount, 1)

        let cachedSamePeer = await gate.authorize(try makeRequest(poolID: poolA, policy: policy, peer: peerA1))
        if case .approvedByCachedSession = cachedSamePeer {} else {
            XCTFail("Expected cached grant for identical (poolID, pid, path)")
        }
        XCTAssertEqual(auth.callCount, 1)

        _ = await gate.authorize(try makeRequest(poolID: poolA, policy: policy, peer: peerA2))
        XCTAssertEqual(auth.callCount, 2, "Different PID with same executable must not share grant")

        _ = await gate.authorize(try makeRequest(poolID: poolA, policy: policy, peer: peerOtherBinary))
        XCTAssertEqual(auth.callCount, 3, "Different executable path must not share grant")

        _ = await gate.authorize(try makeRequest(poolID: poolB, slug: "anthropic", policy: policy, peer: peerA1))
        XCTAssertEqual(auth.callCount, 4, "Different pool must not share grant")
    }

    func testSessionTTLExpirationAndApproveOnceBehavior() async throws {
        let auth = CountingBiometricAuthenticator()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            biometricEnabled: true,
            authenticator: auth,
            confirmHandler: { _ in .approveForSession }
        )

        let poolID = PoolID()
        let peer = makePeer(pid: 77)
        let request = try makeRequest(
            poolID: poolID,
            policy: .requireApprovalPerSession(duration: try SessionDuration(seconds: 60)),
            peer: peer
        )

        _ = await gate.authorize(request)
        XCTAssertEqual(auth.callCount, 1)

        clock.advance(by: 59)
        let stillValid = await gate.authorize(request)
        if case .approvedByCachedSession = stillValid {} else {
            XCTFail("Expected valid session before TTL expires")
        }
        XCTAssertEqual(auth.callCount, 1)

        clock.advance(by: 2)
        let sessionsAfterExpiry = await gate.activeSessions()
        XCTAssertTrue(sessionsAfterExpiry.isEmpty)

        let rePrompted = await gate.authorize(request)
        if case .approvedByUser(let session) = rePrompted, session != nil {} else {
            XCTFail("Expected fresh user approval after TTL expired")
        }
        XCTAssertEqual(auth.callCount, 2)

        let onceGate = LocalAuthApprovalGate(
            clock: clock,
            biometricEnabled: false,
            confirmHandler: { _ in .approveOnce }
        )
        let onceFirst = await onceGate.authorize(request)
        XCTAssertEqual(onceFirst, .approvedByUser(session: nil))
        let onceSessions = await onceGate.activeSessions()
        XCTAssertTrue(onceSessions.isEmpty)
    }

    func testScreenLockObserverWipesActiveSessionsImmediately() async throws {
        let auth = CountingBiometricAuthenticator()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(clock: clock, biometricEnabled: true, authenticator: auth)
        let customCenter = NotificationCenter()
        let expectation = expectation(description: "screen lock revoked sessions")

        let observer = ScreenLockObserver(observeDistributedScreenLock: false) {
            Task {
                await gate.revokeSessions(for: nil)
                expectation.fulfill()
            }
        }
        observer.observe(
            center: customCenter,
            notificationNames: [ScreenLockObserver.screensDidSleepNotificationName]
        )
        defer { observer.stop() }

        let poolID = PoolID()
        let peer = makePeer(pid: 888)
        let request = try makeRequest(
            poolID: poolID,
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: peer
        )

        _ = await gate.authorize(request)
        let beforeLock = await gate.activeSessions()
        XCTAssertEqual(beforeLock.count, 1)

        customCenter.post(name: ScreenLockObserver.screensDidSleepNotificationName, object: nil)
        await fulfillment(of: [expectation], timeout: 2.0)

        let afterLock = await gate.activeSessions()
        XCTAssertTrue(afterLock.isEmpty)
        XCTAssertEqual(auth.callCount, 1)

        _ = await gate.authorize(request)
        XCTAssertEqual(auth.callCount, 2)
    }

    func testPromptTimeoutReturnsTimedOutAndCancelsAuthenticator() async throws {
        let slowAuth = CountingBiometricAuthenticator(delay: .seconds(5))
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .milliseconds(80),
            biometricEnabled: true,
            authenticator: slowAuth
        )

        let request = try makeRequest(
            policy: .requireApprovalEachTime,
            peer: makePeer(pid: 999)
        )
        let decision = await gate.authorize(request)
        XCTAssertEqual(decision, .denied(.timedOut))

        try await Task.sleep(for: .milliseconds(30))
        XCTAssertEqual(slowAuth.cancelledCount, 1)
    }

    func testAutoApproveDoesNotBlockBehindPendingSensitivePrompt() async throws {
        let slowAuth = CountingBiometricAuthenticator(delay: .milliseconds(300))
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(5),
            biometricEnabled: true,
            authenticator: slowAuth
        )

        let sensitiveRequest = try makeRequest(
            slug: "sensitive-pool",
            policy: .requireApprovalEachTime,
            peer: makePeer(pid: 1)
        )
        let autoRequest = try makeRequest(
            slug: "auto-pool",
            policy: .autoApprove,
            peer: makePeer(pid: 2)
        )

        let sensitiveTask = Task { await gate.authorize(sensitiveRequest) }
        try await Task.sleep(for: .milliseconds(20))

        let start = ContinuousClock().now
        let autoDecision = await gate.authorize(autoRequest)
        let elapsed = ContinuousClock().now - start

        XCTAssertEqual(autoDecision, .approvedAuto)
        XCTAssertLessThan(elapsed, .milliseconds(100))

        _ = await sensitiveTask.value
    }

    func testRevocationDuringInFlightPromptDeniesAndDoesNotCacheSession() async throws {
        let slowAuth = CountingBiometricAuthenticator(delay: .milliseconds(80))
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(5),
            biometricEnabled: true,
            authenticator: slowAuth
        )
        let poolID = PoolID()
        let request = try makeRequest(
            poolID: poolID,
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: makePeer(pid: 31337)
        )

        let task = Task { await gate.authorize(request) }
        try await Task.sleep(for: .milliseconds(20))
        await gate.revokeSessions(for: nil)

        let decision = await task.value
        XCTAssertEqual(decision, .denied(.userRejected))
        let sessions = await gate.activeSessions()
        XCTAssertTrue(sessions.isEmpty)
    }

    func testFailClosedWhenInteractiveConfirmAndBiometricsBothDisabled() async throws {
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(clock: clock, biometricEnabled: false, confirmHandler: nil)
        let request = try makeRequest(
            policy: .requireApprovalEachTime,
            peer: makePeer(pid: 55)
        )

        let decision = await gate.authorize(request)
        guard case .denied(.authenticationUnavailable) = decision else {
            XCTFail("Expected fail-closed authenticationUnavailable, got \(decision)")
            return
        }
    }

    func testRequireApprovalEachTimeNeverCoalescesConcurrentRequests() async throws {
        actor ConcurrentBarrier {
            private let expected: Int
            private var arrived = 0
            private var waiters: [CheckedContinuation<Void, Never>] = []

            init(expected: Int) {
                self.expected = expected
            }

            func arriveAndWait() async {
                arrived += 1
                if arrived >= expected {
                    let toResume = waiters
                    waiters.removeAll()
                    for waiter in toResume {
                        waiter.resume()
                    }
                    return
                }
                await withCheckedContinuation { continuation in
                    waiters.append(continuation)
                }
            }
        }

        let barrier = ConcurrentBarrier(expected: 2)
        let confirmCounter = AtomicCounter()
        let auth = CountingBiometricAuthenticator()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(2),
            biometricEnabled: true,
            authenticator: auth,
            confirmHandler: { _ in
                _ = confirmCounter.increment()
                await barrier.arriveAndWait()
                return .approveOnce
            }
        )

        let poolID = PoolID()
        let peer = makePeer(pid: 7001)
        let request = try makeRequest(
            poolID: poolID,
            policy: .requireApprovalEachTime,
            peer: peer
        )

        async let first = gate.authorize(request)
        async let second = gate.authorize(request)
        let decisions = await [first, second]

        XCTAssertEqual(confirmCounter.current, 2)
        XCTAssertEqual(auth.callCount, 2)
        XCTAssertEqual(decisions, [.approvedByUser(session: nil), .approvedByUser(session: nil)])
    }

    func testRequireApprovalPerSessionDoesNotCoalesceDistinctOperations() async throws {
        actor OperationBarrier {
            private var seenOperations: Set<String> = []
            private var waiters: [CheckedContinuation<Void, Never>] = []

            func arrive(operation: String) async {
                seenOperations.insert(operation)
                if seenOperations.count >= 2 {
                    let toResume = waiters
                    waiters.removeAll()
                    for waiter in toResume {
                        waiter.resume()
                    }
                    return
                }
                await withCheckedContinuation { continuation in
                    waiters.append(continuation)
                }
            }

            func allSeen() -> Set<String> {
                seenOperations
            }
        }

        let barrier = OperationBarrier()
        let confirmCounter = AtomicCounter()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(2),
            biometricEnabled: false,
            confirmHandler: { request in
                _ = confirmCounter.increment()
                await barrier.arrive(operation: request.operationDescription)
                if request.operationDescription == "report_quota_exhausted" {
                    return .deny(.userRejected)
                }
                return .approveOnce
            }
        )

        let poolID = PoolID()
        let peer = makePeer(pid: 7002)
        let policy = MCPAccessPolicy.requireApprovalPerSession(duration: .fifteenMinutes)
        let hint = KeyFingerprint.derive(from: try SecretMaterial("sk-billing-test-111122223333"))

        let readRequest = try makeRequest(
            poolID: poolID,
            policy: policy,
            peer: peer,
            operationDescription: "get_secret"
        )
        let reportRequest = try makeRequest(
            poolID: poolID,
            policy: policy,
            peer: peer,
            operationDescription: "report_quota_exhausted",
            reportedKeyHint: hint,
            exhaustionReason: .billingDisabled
        )

        async let readDecision = gate.authorize(readRequest)
        async let reportDecision = gate.authorize(reportRequest)
        let (r1, r2) = await (readDecision, reportDecision)

        let seen = await barrier.allSeen()
        XCTAssertEqual(seen, Set(["get_secret", "report_quota_exhausted"]))
        XCTAssertEqual(confirmCounter.current, 2)
        XCTAssertEqual(r1, .approvedByUser(session: nil))
        XCTAssertEqual(r2, .denied(.userRejected))
    }

    func testApproveOnceOnCoalescedPerSessionPromptGrantsOnlyPrimaryAndRePromptsSecondary() async throws {
        actor FirstPromptGate {
            private var callNumber = 0
            private var enteredFirst: CheckedContinuation<Void, Never>?
            private var releaseFirst: CheckedContinuation<Void, Never>?
            private var firstHasEntered = false

            func nextConfirmDecision() async -> ApprovalConfirmationDecision {
                callNumber += 1
                let current = callNumber
                if current == 1 {
                    firstHasEntered = true
                    enteredFirst?.resume()
                    enteredFirst = nil
                    await withCheckedContinuation { continuation in
                        releaseFirst = continuation
                    }
                    return .approveOnce
                }
                return .deny(.userRejected)
            }

            func waitForFirstEntry() async {
                if firstHasEntered {
                    return
                }
                await withCheckedContinuation { continuation in
                    enteredFirst = continuation
                }
            }

            func releaseFirstPrompt() {
                releaseFirst?.resume()
                releaseFirst = nil
            }

            func totalCalls() -> Int {
                callNumber
            }
        }

        let promptGate = FirstPromptGate()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(5),
            biometricEnabled: false,
            confirmHandler: { _ in
                await promptGate.nextConfirmDecision()
            }
        )

        let poolID = PoolID()
        let peer = makePeer(pid: 7003)
        let request = try makeRequest(
            poolID: poolID,
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: peer
        )

        let firstTask = Task { await gate.authorize(request) }
        await promptGate.waitForFirstEntry()

        let secondTask = Task { await gate.authorize(request) }
        try await Task.sleep(for: .milliseconds(30))
        await promptGate.releaseFirstPrompt()

        let firstDecision = await firstTask.value
        let secondDecision = await secondTask.value
        let totalPrompts = await promptGate.totalCalls()

        XCTAssertEqual(totalPrompts, 2)
        XCTAssertEqual(firstDecision, .approvedByUser(session: nil))
        XCTAssertEqual(secondDecision, .denied(.userRejected))
        let sessions = await gate.activeSessions()
        XCTAssertTrue(sessions.isEmpty)
    }

    func testPromptTimeoutEmitsPromptFinishedImmediatelyWithoutDeadlockingConfirmHandler() async throws {
        final class UncancellableSheetCoordinator: @unchecked Sendable {
            private let lock = NSLock()
            private var startedID: UUID?
            private var finishedCounts: [UUID: Int] = [:]
            private var waitingContinuations: [UUID: CheckedContinuation<Void, Never>] = [:]
            private var finishedIDs: Set<UUID> = []

            func recordPromptStarted(id: UUID) {
                lock.lock()
                startedID = id
                lock.unlock()
            }

            func lastStartedID() -> UUID? {
                lock.lock()
                defer { lock.unlock() }
                return startedID
            }

            func recordPromptFinished(id: UUID) {
                let continuation: CheckedContinuation<Void, Never>?
                lock.lock()
                finishedCounts[id, default: 0] += 1
                finishedIDs.insert(id)
                continuation = waitingContinuations.removeValue(forKey: id)
                lock.unlock()
                continuation?.resume()
            }

            func waitForPromptFinished(id: UUID) async {
                await withCheckedContinuation { continuation in
                    let alreadyFinished: Bool
                    lock.lock()
                    if finishedIDs.contains(id) {
                        alreadyFinished = true
                    } else {
                        waitingContinuations[id] = continuation
                        alreadyFinished = false
                    }
                    lock.unlock()
                    if alreadyFinished {
                        continuation.resume()
                    }
                }
            }

            func finishedCount(for id: UUID) -> Int {
                lock.lock()
                defer { lock.unlock() }
                return finishedCounts[id, default: 0]
            }
        }

        let coordinator = UncancellableSheetCoordinator()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .milliseconds(80),
            biometricEnabled: false,
            confirmHandler: { request in
                await coordinator.waitForPromptFinished(id: request.id)
                try? await Task.sleep(for: .milliseconds(250))
                return .approveOnce
            },
            onEvent: { event in
                switch event {
                case .promptStarted(let notice):
                    coordinator.recordPromptStarted(id: notice.id)
                case .promptFinished(let id):
                    coordinator.recordPromptFinished(id: id)
                case .sessionsChanged:
                    break
                }
            }
        )

        let request = try makeRequest(
            policy: .requireApprovalEachTime,
            peer: makePeer(pid: 7004)
        )

        let start = ContinuousClock().now
        let decision = await gate.authorize(request)
        let elapsed = ContinuousClock().now - start

        XCTAssertEqual(decision, .denied(.timedOut))
        XCTAssertLessThan(elapsed, .milliseconds(250))

        try await Task.sleep(for: .milliseconds(300))
        let unwrappedID = try XCTUnwrap(coordinator.lastStartedID())
        XCTAssertEqual(coordinator.finishedCount(for: unwrappedID), 1)
    }

    func testRevokeSessionsCancelsSupersededInFlightPromptsAndEmitsPromptFinished() async throws {
        final class PromptEventTracker: @unchecked Sendable {
            private let lock = NSLock()
            private var startedByPool: [PoolID: UUID] = [:]
            private var finishedCounts: [UUID: Int] = [:]
            private var startWaiters: [PoolID: CheckedContinuation<UUID, Never>] = [:]

            func record(_ event: ApprovalPromptEvent) {
                switch event {
                case .promptStarted(let notice):
                    let waiter: CheckedContinuation<UUID, Never>?
                    lock.lock()
                    startedByPool[notice.poolID] = notice.id
                    waiter = startWaiters.removeValue(forKey: notice.poolID)
                    lock.unlock()
                    waiter?.resume(returning: notice.id)
                case .promptFinished(let id):
                    lock.lock()
                    finishedCounts[id, default: 0] += 1
                    lock.unlock()
                case .sessionsChanged:
                    break
                }
            }

            func waitForPromptStart(poolID: PoolID) async -> UUID {
                await withCheckedContinuation { continuation in
                    let existing: UUID?
                    lock.lock()
                    existing = startedByPool[poolID]
                    if existing == nil {
                        startWaiters[poolID] = continuation
                    }
                    lock.unlock()
                    if let existing {
                        continuation.resume(returning: existing)
                    }
                }
            }

            func finishedCount(for id: UUID) -> Int {
                lock.lock()
                defer { lock.unlock() }
                return finishedCounts[id, default: 0]
            }
        }

        let tracker = PromptEventTracker()
        let slowAuth = CountingBiometricAuthenticator(delay: .seconds(5))
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(5),
            biometricEnabled: true,
            authenticator: slowAuth,
            onEvent: { event in
                tracker.record(event)
            }
        )

        let poolA = PoolID()
        let poolB = PoolID()
        let reqA = try makeRequest(
            poolID: poolA,
            slug: "pool-a",
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: makePeer(pid: 7010)
        )
        let reqB = try makeRequest(
            poolID: poolB,
            slug: "pool-b",
            policy: .requireApprovalEachTime,
            peer: makePeer(pid: 7011)
        )

        let taskA = Task { await gate.authorize(reqA) }
        let taskB = Task { await gate.authorize(reqB) }

        let promptIDA = await tracker.waitForPromptStart(poolID: poolA)
        let promptIDB = await tracker.waitForPromptStart(poolID: poolB)

        let startA = ContinuousClock().now
        await gate.revokeSessions(for: poolA)
        let decisionA = await taskA.value
        let elapsedA = ContinuousClock().now - startA

        XCTAssertEqual(decisionA, .denied(.userRejected))
        XCTAssertLessThan(elapsedA, .milliseconds(500))
        XCTAssertEqual(tracker.finishedCount(for: promptIDA), 1)
        XCTAssertEqual(tracker.finishedCount(for: promptIDB), 0)

        let startB = ContinuousClock().now
        await gate.revokeSessions(for: nil)
        let decisionB = await taskB.value
        let elapsedB = ContinuousClock().now - startB

        XCTAssertEqual(decisionB, .denied(.userRejected))
        XCTAssertLessThan(elapsedB, .milliseconds(500))
        XCTAssertEqual(tracker.finishedCount(for: promptIDB), 1)

        try await Task.sleep(for: .milliseconds(30))
        XCTAssertEqual(slowAuth.cancelledCount, 2)
    }

    func testRevokeSingleSessionByIDLeavesOtherPIDOnSamePoolAndCancelsOnlyMatchingPrompts() async throws {
        final class SessionEventLog: @unchecked Sendable {
            private let lock = NSLock()
            private var snapshots: [[ActiveApprovalSession]] = []
            private var startedByPID: [Int32: UUID] = [:]
            private var finishedIDs: Set<UUID> = []

            func record(_ event: ApprovalPromptEvent) {
                lock.lock()
                switch event {
                case .sessionsChanged(let sessions):
                    snapshots.append(sessions)
                case .promptStarted(let notice):
                    startedByPID[notice.peer.pid] = notice.id
                case .promptFinished(let id):
                    finishedIDs.insert(id)
                }
                lock.unlock()
            }

            func lastSnapshot() -> [ActiveApprovalSession]? {
                lock.lock()
                defer { lock.unlock() }
                return snapshots.last
            }

            func changeCount() -> Int {
                lock.lock()
                defer { lock.unlock() }
                return snapshots.count
            }

            func startedPromptID(for pid: Int32) -> UUID? {
                lock.lock()
                defer { lock.unlock() }
                return startedByPID[pid]
            }

            func isFinished(_ id: UUID) -> Bool {
                lock.lock()
                defer { lock.unlock() }
                return finishedIDs.contains(id)
            }
        }

        let eventLog = SessionEventLog()
        let auth = CountingBiometricAuthenticator()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            biometricEnabled: true,
            authenticator: auth,
            confirmHandler: { _ in .approveForSession },
            onEvent: { event in
                eventLog.record(event)
            }
        )

        let poolX = PoolID()
        let peerA = makePeer(pid: 101, path: "/usr/local/bin/claude")
        let peerB = makePeer(pid: 202, path: "/usr/local/bin/claude")
        let policy = MCPAccessPolicy.requireApprovalPerSession(duration: .fifteenMinutes)

        let reqA = try makeRequest(poolID: poolX, slug: "pool-x", policy: policy, peer: peerA)
        let reqB = try makeRequest(poolID: poolX, slug: "pool-x", policy: policy, peer: peerB)

        guard case .approvedByUser(let sessionA?) = await gate.authorize(reqA),
              case .approvedByUser(let sessionB?) = await gate.authorize(reqB)
        else {
            XCTFail("Expected both PIDs to receive session grants")
            return
        }
        XCTAssertEqual(auth.callCount, 2)

        let changesBefore = eventLog.changeCount()
        let unknownRemoved = await gate.revokeSession(id: ApprovalSessionID())
        XCTAssertFalse(unknownRemoved)
        XCTAssertEqual(eventLog.changeCount(), changesBefore)

        let removedA = await gate.revokeSession(id: sessionA.id)
        XCTAssertTrue(removedA)
        XCTAssertEqual(eventLog.changeCount(), changesBefore + 1)
        XCTAssertEqual(eventLog.lastSnapshot()?.map(\.id), [sessionB.id])

        let remaining = await gate.activeSessions()
        XCTAssertEqual(remaining.map(\.id), [sessionB.id])

        let decisionB = await gate.authorize(reqB)
        guard case .approvedByCachedSession(let cachedID, _) = decisionB else {
            XCTFail("Expected PID 202 session to remain cached, got \(decisionB)")
            return
        }
        XCTAssertEqual(cachedID, sessionB.id)
        XCTAssertEqual(auth.callCount, 2)

        let decisionA = await gate.authorize(reqA)
        guard case .approvedByUser(let renewedA?) = decisionA else {
            XCTFail("Expected PID 101 to re-authenticate after revocation, got \(decisionA)")
            return
        }
        XCTAssertNotEqual(renewedA.id, sessionA.id)
        XCTAssertEqual(auth.callCount, 3)

        actor ToggleDelayAuth: BiometricAuthenticator {
            private var delayNext = false

            func setDelayNext(_ value: Bool) {
                delayNext = value
            }

            func evaluate(reason: String) async -> BiometricAuthResult {
                if !delayNext {
                    return .authenticated
                }
                do {
                    try await Task.sleep(for: .seconds(5))
                    return .authenticated
                } catch {
                    return .denied(.userRejected)
                }
            }
        }
        let toggleAuth = ToggleDelayAuth()
        let finishedTracker = SessionEventLog()
        let mixedClock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let cancelGate = LocalAuthApprovalGate(
            clock: mixedClock,
            promptTimeout: .seconds(5),
            biometricEnabled: true,
            authenticator: toggleAuth,
            onEvent: { event in
                finishedTracker.record(event)
            }
        )

        guard case .approvedByUser(let grantA?) = await cancelGate.authorize(reqA),
              case .approvedByUser(let grantB?) = await cancelGate.authorize(reqB)
        else {
            XCTFail("Expected both initial grants")
            return
        }

        await toggleAuth.setDelayNext(true)
        let eachTimeA = try makeRequest(
            poolID: poolX,
            slug: "pool-x",
            policy: .requireApprovalEachTime,
            peer: peerA
        )
        let eachTimeB = try makeRequest(
            poolID: poolX,
            slug: "pool-x",
            policy: .requireApprovalEachTime,
            peer: peerB
        )
        let inFlightA = Task { await cancelGate.authorize(eachTimeA) }
        let inFlightB = Task { await cancelGate.authorize(eachTimeB) }
        try await Task.sleep(for: .milliseconds(40))
        let promptIDA = try XCTUnwrap(finishedTracker.startedPromptID(for: 101))
        let promptIDB = try XCTUnwrap(finishedTracker.startedPromptID(for: 202))

        let revokedGrantA = await cancelGate.revokeSession(id: grantA.id)
        XCTAssertTrue(revokedGrantA)

        let resA = await inFlightA.value
        XCTAssertEqual(resA, .denied(.userRejected))
        XCTAssertTrue(finishedTracker.isFinished(promptIDA))
        XCTAssertFalse(finishedTracker.isFinished(promptIDB))

        let stillActive = await cancelGate.activeSessions()
        XCTAssertEqual(stillActive.map(\.id), [grantB.id])
        XCTAssertEqual(finishedTracker.lastSnapshot()?.map(\.id), [grantB.id])

        await cancelGate.revokeSessions(for: nil)
        let resB = await inFlightB.value
        XCTAssertEqual(resB, .denied(.userRejected))
        XCTAssertTrue(finishedTracker.isFinished(promptIDB))
    }

    func testTaskCancellationCancelsConfirmHandlerAndPreservesCoalescedSibling() async throws {
        actor CancellationProbe {
            private var started = false
            private var cancelled = false
            private var startWaiters: [CheckedContinuation<Void, Never>] = []
            private var cancelWaiters: [CheckedContinuation<Void, Never>] = []

            func markStarted() {
                started = true
                let waiters = startWaiters
                startWaiters.removeAll()
                for waiter in waiters { waiter.resume() }
            }

            func markCancelled() {
                cancelled = true
                let waiters = cancelWaiters
                cancelWaiters.removeAll()
                for waiter in waiters { waiter.resume() }
            }

            func waitUntilStarted() async {
                if started { return }
                await withCheckedContinuation { startWaiters.append($0) }
            }

            func waitUntilCancelled() async {
                if cancelled { return }
                await withCheckedContinuation { cancelWaiters.append($0) }
            }

            func wasCancelled() -> Bool { cancelled }
        }

        let singleProbe = CancellationProbe()
        let finishedFlag = AtomicCounter()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let singleGate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(30),
            biometricEnabled: false,
            confirmHandler: { _ in
                await singleProbe.markStarted()
                return await withTaskCancellationHandler {
                    do {
                        try await Task.sleep(for: .seconds(30))
                        return .approveOnce
                    } catch {
                        await singleProbe.markCancelled()
                        return .deny(.userRejected)
                    }
                } onCancel: {
                    Task { await singleProbe.markCancelled() }
                }
            },
            onEvent: { event in
                if case .promptFinished = event {
                    _ = finishedFlag.increment()
                }
            }
        )

        let req = try makeRequest(policy: .requireApprovalEachTime, peer: makePeer(pid: 9101))
        let task = Task { await singleGate.authorize(req) }
        await singleProbe.waitUntilStarted()

        let start = ContinuousClock.now
        task.cancel()
        let decision = await task.value
        await singleProbe.waitUntilCancelled()
        let elapsed = ContinuousClock.now - start

        XCTAssertEqual(decision, .denied(.userRejected))
        let singleCancelled = await singleProbe.wasCancelled()
        XCTAssertTrue(singleCancelled)
        XCTAssertLessThan(elapsed, .seconds(2))
        XCTAssertEqual(finishedFlag.current, 1)

        actor CoalesceGate {
            private var started = false
            private var cancelled = false
            private var startWaiters: [CheckedContinuation<Void, Never>] = []
            private var releaseContinuation: CheckedContinuation<ApprovalConfirmationDecision, Never>?

            func enter() async -> ApprovalConfirmationDecision {
                started = true
                let waiters = startWaiters
                startWaiters.removeAll()
                for waiter in waiters { waiter.resume() }
                return await withTaskCancellationHandler {
                    await withCheckedContinuation { continuation in
                        releaseContinuation = continuation
                    }
                } onCancel: {
                    Task { await self.recordCancel() }
                }
            }

            private func recordCancel() {
                cancelled = true
                let cont = releaseContinuation
                releaseContinuation = nil
                cont?.resume(returning: .deny(.userRejected))
            }

            func waitUntilStarted() async {
                if started { return }
                await withCheckedContinuation { startWaiters.append($0) }
            }

            func approve() {
                let cont = releaseContinuation
                releaseContinuation = nil
                cont?.resume(returning: .approveForSession)
            }

            func wasCancelled() -> Bool { cancelled }
        }

        let coalesceProbe = CoalesceGate()
        let coalesceGate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(30),
            biometricEnabled: false,
            confirmHandler: { _ in await coalesceProbe.enter() }
        )
        let sessionReq = try makeRequest(
            poolID: PoolID(),
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: makePeer(pid: 9102)
        )
        let t1 = Task { await coalesceGate.authorize(sessionReq) }
        await coalesceProbe.waitUntilStarted()
        let t2 = Task { await coalesceGate.authorize(sessionReq) }
        try await Task.sleep(for: .milliseconds(40))

        t1.cancel()
        let d1 = await t1.value
        XCTAssertEqual(d1, .denied(.userRejected))
        let cancelledDuringSibling = await coalesceProbe.wasCancelled()
        XCTAssertFalse(cancelledDuringSibling)

        await coalesceProbe.approve()
        let d2 = await t2.value
        guard case .approvedByUser(let session) = d2, session != nil else {
            XCTFail("Expected second coalesced waiter to succeed after first cancelled, got \(d2)")
            return
        }
    }

    func testCancellingLastWaiterOnPerSessionPromptNeverReusesCancelledPromptForNextCaller() async throws {
        actor SequencedConfirmController {
            private var enteredIDs: [UUID] = []
            private var entryWaiters: [Int: [CheckedContinuation<Void, Never>]] = [:]
            private var releaseContinuations: [Int: CheckedContinuation<ApprovalConfirmationDecision, Never>] = [:]
            private var pendingDecisions: [Int: ApprovalConfirmationDecision] = [:]

            func handle(_ request: ApprovalConfirmationRequest) async -> ApprovalConfirmationDecision {
                enteredIDs.append(request.id)
                let index = enteredIDs.count
                if let waiters = entryWaiters.removeValue(forKey: index) {
                    for waiter in waiters {
                        waiter.resume()
                    }
                }
                if let preDecision = pendingDecisions.removeValue(forKey: index) {
                    return preDecision
                }
                return await withCheckedContinuation { continuation in
                    releaseContinuations[index] = continuation
                }
            }

            func waitForEntry(callIndex: Int) async {
                if enteredIDs.count >= callIndex {
                    return
                }
                await withCheckedContinuation { continuation in
                    entryWaiters[callIndex, default: []].append(continuation)
                }
            }

            func release(callIndex: Int, with decision: ApprovalConfirmationDecision) {
                if let cont = releaseContinuations.removeValue(forKey: callIndex) {
                    cont.resume(returning: decision)
                } else {
                    pendingDecisions[callIndex] = decision
                }
            }

            func recordedPromptIDs() -> [UUID] {
                enteredIDs
            }
        }

        actor FinishedEventWaiter {
            private var finishedIDs: Set<UUID> = []
            private var waiters: [UUID: [CheckedContinuation<Void, Never>]] = [:]

            func recordFinished(_ id: UUID) {
                finishedIDs.insert(id)
                if let list = waiters.removeValue(forKey: id) {
                    for waiter in list {
                        waiter.resume()
                    }
                }
            }

            func waitForFinished(_ id: UUID) async {
                if finishedIDs.contains(id) {
                    return
                }
                await withCheckedContinuation { continuation in
                    waiters[id, default: []].append(continuation)
                }
            }
        }

        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let controller = SequencedConfirmController()
        let finishedEvents = FinishedEventWaiter()
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(5),
            biometricEnabled: false,
            confirmHandler: { request in
                await controller.handle(request)
            },
            onEvent: { event in
                if case .promptFinished(let id) = event {
                    Task { await finishedEvents.recordFinished(id) }
                }
            }
        )

        let request = try makeRequest(
            poolID: PoolID(),
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: makePeer(pid: 9201)
        )

        let firstCaller = Task { await gate.authorize(request) }
        await controller.waitForEntry(callIndex: 1)
        let recordedInitialIDs = await controller.recordedPromptIDs()
        let firstPromptID = try XCTUnwrap(recordedInitialIDs.first)

        firstCaller.cancel()
        let firstDecision = await firstCaller.value
        await finishedEvents.waitForFinished(firstPromptID)
        XCTAssertEqual(firstDecision, .denied(.userRejected))

        let secondCaller = Task { await gate.authorize(request) }
        await controller.waitForEntry(callIndex: 2)

        await controller.release(callIndex: 1, with: .approveForSession)
        try await Task.sleep(for: .milliseconds(25))
        let sessionsBeforeSecondApproval = await gate.activeSessions()
        XCTAssertTrue(sessionsBeforeSecondApproval.isEmpty)

        await controller.release(callIndex: 2, with: .approveForSession)
        let secondDecision = await secondCaller.value
        guard case .approvedByUser(let session) = secondDecision, session != nil else {
            XCTFail("Expected fresh per-session approval for second caller, got \(secondDecision)")
            return
        }

        let promptIDs = await controller.recordedPromptIDs()
        XCTAssertEqual(promptIDs.count, 2)
        XCTAssertNotEqual(promptIDs[0], promptIDs[1])

        actor CancelRaceLatch {
            private var callCount = 0
            private var firstEntered = false
            private var firstReleased = false
            private var entryWaiters: [CheckedContinuation<Void, Never>] = []
            private var releaseWaiters: [CheckedContinuation<Void, Never>] = []

            func handleConfirm() async -> ApprovalConfirmationDecision {
                callCount += 1
                guard callCount == 1 else {
                    return .approveForSession
                }
                firstEntered = true
                let waiters = entryWaiters
                entryWaiters.removeAll()
                for waiter in waiters {
                    waiter.resume()
                }
                return await withTaskCancellationHandler {
                    await waitForFirstRelease()
                    return .approveForSession
                } onCancel: {
                    Task { await self.releaseFirst() }
                }
            }

            private func waitForFirstRelease() async {
                if firstReleased { return }
                await withCheckedContinuation { releaseWaiters.append($0) }
            }

            func waitForFirstEntry() async {
                if firstEntered { return }
                await withCheckedContinuation { entryWaiters.append($0) }
            }

            func releaseFirst() {
                firstReleased = true
                let waiters = releaseWaiters
                releaseWaiters.removeAll()
                for waiter in waiters {
                    waiter.resume()
                }
            }
        }

        for iteration in 0..<25 {
            let latch = CancelRaceLatch()
            let raceGate = LocalAuthApprovalGate(
                clock: clock,
                promptTimeout: .seconds(5),
                biometricEnabled: false,
                confirmHandler: { _ in
                    await latch.handleConfirm()
                }
            )
            let raceRequest = try makeRequest(
                poolID: PoolID(),
                slug: "race-cancel-\(iteration)",
                policy: .requireApprovalPerSession(duration: .fifteenMinutes),
                peer: makePeer(pid: Int32(9300 + iteration))
            )

            let caller1 = Task { await raceGate.authorize(raceRequest) }
            await latch.waitForFirstEntry()

            caller1.cancel()
            let caller2 = Task { await raceGate.authorize(raceRequest) }

            let raceDecision1 = await caller1.value
            await latch.releaseFirst()
            let raceDecision2 = await caller2.value
            XCTAssertEqual(raceDecision1, .denied(.userRejected))
            guard case .approvedByUser(let raceSession) = raceDecision2, raceSession != nil else {
                XCTFail("Iteration \(iteration): expected second caller to succeed, got \(raceDecision2)")
                return
            }
        }
    }

    func testApproveOnceOnPerSessionPoolNeverCoalescesConcurrentOrFollowUpWaiters() async throws {
        actor OncePromptCoordinator {
            private var promptIDs: [UUID] = []
            private var entryWaiters: [Int: [CheckedContinuation<Void, Never>]] = [:]
            private var releaseContinuations: [Int: CheckedContinuation<ApprovalConfirmationDecision, Never>] = [:]
            private var preDecisions: [Int: ApprovalConfirmationDecision] = [:]

            func handle(_ request: ApprovalConfirmationRequest) async -> ApprovalConfirmationDecision {
                promptIDs.append(request.id)
                let index = promptIDs.count
                if let list = entryWaiters.removeValue(forKey: index) {
                    for waiter in list {
                        waiter.resume()
                    }
                }
                if let pre = preDecisions.removeValue(forKey: index) {
                    return pre
                }
                return await withCheckedContinuation { continuation in
                    releaseContinuations[index] = continuation
                }
            }

            func waitForEntry(callIndex: Int) async {
                if promptIDs.count >= callIndex { return }
                await withCheckedContinuation { continuation in
                    entryWaiters[callIndex, default: []].append(continuation)
                }
            }

            func release(callIndex: Int, with decision: ApprovalConfirmationDecision) {
                if let cont = releaseContinuations.removeValue(forKey: callIndex) {
                    cont.resume(returning: decision)
                } else {
                    preDecisions[callIndex] = decision
                }
            }

            func recordedPromptIDs() -> [UUID] {
                promptIDs
            }
        }

        let coordinator = OncePromptCoordinator()
        let auth = CountingBiometricAuthenticator()
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let gate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(5),
            biometricEnabled: true,
            authenticator: auth,
            confirmHandler: { request in
                await coordinator.handle(request)
            }
        )

        let request = try makeRequest(
            poolID: PoolID(),
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: makePeer(pid: 9401)
        )

        let firstTask = Task { await gate.authorize(request) }
        await coordinator.waitForEntry(callIndex: 1)

        let concurrentTask = Task { await gate.authorize(request) }
        try await Task.sleep(for: .milliseconds(25))

        await coordinator.release(callIndex: 1, with: .approveOnce)
        let firstDecision = await firstTask.value
        XCTAssertEqual(firstDecision, .approvedByUser(session: nil))

        await coordinator.waitForEntry(callIndex: 2)
        await coordinator.release(callIndex: 2, with: .approveOnce)
        let concurrentDecision = await concurrentTask.value
        XCTAssertEqual(concurrentDecision, .approvedByUser(session: nil))

        await coordinator.release(callIndex: 3, with: .approveOnce)
        let followUpDecision = await gate.authorize(request)
        XCTAssertEqual(followUpDecision, .approvedByUser(session: nil))

        let promptIDs = await coordinator.recordedPromptIDs()
        XCTAssertEqual(promptIDs.count, 3)
        XCTAssertEqual(Set(promptIDs).count, 3)
        XCTAssertEqual(auth.callCount, 3)
        let sessions = await gate.activeSessions()
        XCTAssertTrue(sessions.isEmpty)

        let raceConfirmCount = AtomicCounter()
        let raceAuth = CountingBiometricAuthenticator()
        let raceGate = LocalAuthApprovalGate(
            clock: clock,
            promptTimeout: .seconds(5),
            biometricEnabled: true,
            authenticator: raceAuth,
            confirmHandler: { _ in
                _ = raceConfirmCount.increment()
                try? await Task.sleep(for: .milliseconds(2))
                return .approveOnce
            }
        )
        let raceRequest = try makeRequest(
            poolID: PoolID(),
            slug: "approve-once-race",
            policy: .requireApprovalPerSession(duration: .fifteenMinutes),
            peer: makePeer(pid: 9402)
        )
        let batchSize = 6
        let batchDecisions = await withTaskGroup(of: ApprovalDecision.self) { group in
            for _ in 0..<batchSize {
                group.addTask {
                    await raceGate.authorize(raceRequest)
                }
            }
            var collected: [ApprovalDecision] = []
            for await decision in group {
                collected.append(decision)
            }
            return collected
        }
        XCTAssertEqual(batchDecisions, Array(repeating: .approvedByUser(session: nil), count: batchSize))
        XCTAssertEqual(raceConfirmCount.current, batchSize)
        XCTAssertEqual(raceAuth.callCount, batchSize)
        let raceSessions = await raceGate.activeSessions()
        XCTAssertTrue(raceSessions.isEmpty)
    }
}
