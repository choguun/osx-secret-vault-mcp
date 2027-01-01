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
        peer: AgentPeer
    ) throws -> AccessApprovalRequest {
        AccessApprovalRequest(
            poolID: poolID,
            poolSlug: try PoolSlug(slug),
            poolDisplayName: "OpenAI",
            policy: policy,
            peer: peer,
            operationDescription: "get_secret",
            reportedKeyHint: nil,
            exhaustionReason: nil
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
}
