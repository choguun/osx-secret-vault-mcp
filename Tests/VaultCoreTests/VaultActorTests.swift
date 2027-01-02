import Darwin
import Foundation
import XCTest
@testable import VaultCore
import VaultDomain

private final class MutableClock: VaultClock, @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    init(_ initial: Date = Date(timeIntervalSince1970: 1_700_000_000)) {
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

private final class OperationRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var ops: [String] = []

    func record(_ op: String) {
        lock.lock()
        ops.append(op)
        lock.unlock()
    }

    func all() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return ops
    }
}

private final class InMemoryKeychainStore: KeychainStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [KeyID: SecretMaterial] = [:]
    private let recorder: OperationRecorder?
    var failNextSave = false
    var readErrorForKey: [KeyID: KeychainStoreError] = [:]

    init(recorder: OperationRecorder? = nil, initial: [KeyID: SecretMaterial] = [:]) {
        self.recorder = recorder
        self.items = initial
    }

    func save(secret: SecretMaterial, for keyID: KeyID, label: String) throws(KeychainStoreError) {
        recorder?.record("keychain.save")
        lock.lock()
        defer { lock.unlock() }
        if failNextSave {
            failNextSave = false
            throw .osStatus(-25308, operation: "SecItemAdd")
        }
        items[keyID] = secret
    }

    func read(for keyID: KeyID) throws(KeychainStoreError) -> SecretMaterial {
        recorder?.record("keychain.read")
        lock.lock()
        defer { lock.unlock() }
        if let injectedError = readErrorForKey.removeValue(forKey: keyID) {
            throw injectedError
        }
        guard let secret = items[keyID] else {
            throw .itemNotFound
        }
        return secret
    }

    func failNextRead(for keyID: KeyID, with error: KeychainStoreError) {
        lock.lock()
        readErrorForKey[keyID] = error
        lock.unlock()
    }

    func delete(for keyID: KeyID) throws(KeychainStoreError) {
        recorder?.record("keychain.delete")
        lock.lock()
        defer { lock.unlock() }
        items.removeValue(forKey: keyID)
    }

    func allStoredKeyIDs() throws(KeychainStoreError) -> Set<KeyID> {
        lock.lock()
        defer { lock.unlock() }
        return Set(items.keys)
    }

    func removeExternally(_ keyID: KeyID) {
        lock.lock()
        items.removeValue(forKey: keyID)
        lock.unlock()
    }

    func insertExternally(_ keyID: KeyID, secret: SecretMaterial) {
        lock.lock()
        items[keyID] = secret
        lock.unlock()
    }

    func contains(_ keyID: KeyID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return items[keyID] != nil
    }
}

private final class InMemoryStateStore: StateFileStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [SecretPool]
    private let recorder: OperationRecorder?
    var failNextSave = false

    init(recorder: OperationRecorder? = nil, initial: [SecretPool] = []) {
        self.recorder = recorder
        self.stored = initial
    }

    func load() throws(VaultError) -> [SecretPool] {
        lock.lock()
        defer { lock.unlock() }
        return stored
    }

    func save(_ pools: [SecretPool]) throws(VaultError) {
        recorder?.record("state.save")
        lock.lock()
        defer { lock.unlock() }
        if failNextSave {
            failNextSave = false
            throw .storageError("injected state persistence failure")
        }
        stored = pools
    }
}

private actor InMemoryEnvSyncer: EnvFileSyncer {
    var syncedHistory: [(targetID: UUID, keyID: KeyID, value: String)] = []
    var failWith: EnvSyncFailureReason?

    func sync(target: EnvSyncTarget, keyID: KeyID, secret: SecretMaterial, at now: Date) async -> EnvSyncStatus {
        if let failWith {
            return .failed(at: now, reason: failWith)
        }
        syncedHistory.append((target.id, keyID, secret.exposeUTF8()))
        return .synced(keyID: keyID, at: now)
    }
}

private actor InMemoryAuditLog: AuditLogStore {
    private var events: [AuditEvent] = []

    func append(_ event: AuditEvent) async {
        events.append(event)
    }

    func recent(limit: Int, poolID: PoolID?) async throws(VaultError) -> [AuditEvent] {
        let filtered = poolID == nil ? events : events.filter { $0.poolID == poolID }
        return Array(filtered.reversed().prefix(max(0, limit)))
    }
}

private actor ControllableApprovalGate: ApprovalGate {
    var nextDecision: ApprovalDecision = .approvedAuto
    var nextHumanAuthResult: BiometricAuthResult = .authenticated
    private let humanAuthEnabled: Bool
    private var pendingContinuation: CheckedContinuation<ApprovalDecision, Never>?
    private var waitingForEnterContinuation: CheckedContinuation<Void, Never>?
    private var pendingHumanAuthContinuation: CheckedContinuation<BiometricAuthResult, Never>?
    private var waitingForHumanAuthEnterContinuation: CheckedContinuation<Void, Never>?
    var suspendNextAuthorize = false
    var suspendNextHumanAuth = false
    var revokedPoolIDs: [PoolID?] = []
    var revokedSessionIDs: [ApprovalSessionID] = []
    var recordedPolicies: [MCPAccessPolicy] = []
    var recordedHumanReasons: [String] = []

    init(humanAuthEnabled: Bool = false) {
        self.humanAuthEnabled = humanAuthEnabled
    }

    nonisolated var requiresHumanAuthentication: Bool {
        humanAuthEnabled
    }

    func setNextHumanAuthResult(_ result: BiometricAuthResult) {
        nextHumanAuthResult = result
    }

    func enableSuspendOnNextHumanAuth() {
        suspendNextHumanAuth = true
    }

    func waitUntilHumanAuthSuspends() async {
        if pendingHumanAuthContinuation != nil {
            return
        }
        await withCheckedContinuation { continuation in
            waitingForHumanAuthEnterContinuation = continuation
        }
    }

    func resumeSuspendedHumanAuth(with result: BiometricAuthResult) {
        let continuation = pendingHumanAuthContinuation
        pendingHumanAuthContinuation = nil
        continuation?.resume(returning: result)
    }

    func authenticateHuman(reason: String) async -> BiometricAuthResult {
        recordedHumanReasons.append(reason)
        if suspendNextHumanAuth {
            suspendNextHumanAuth = false
            return await withCheckedContinuation { continuation in
                pendingHumanAuthContinuation = continuation
                waitingForHumanAuthEnterContinuation?.resume()
                waitingForHumanAuthEnterContinuation = nil
            }
        }
        return nextHumanAuthResult
    }

    func setNextDecision(_ decision: ApprovalDecision) {
        nextDecision = decision
    }

    func resetRecordedPolicies() {
        recordedPolicies.removeAll()
    }

    func enableSuspendOnNextAuthorize() {
        suspendNextAuthorize = true
    }

    func waitUntilAuthorizeSuspends() async {
        if pendingContinuation != nil {
            return
        }
        await withCheckedContinuation { continuation in
            waitingForEnterContinuation = continuation
        }
    }

    func resumeSuspendedAuthorize(with decision: ApprovalDecision) {
        let continuation = pendingContinuation
        pendingContinuation = nil
        continuation?.resume(returning: decision)
    }

    func authorize(_ request: AccessApprovalRequest) async -> ApprovalDecision {
        recordedPolicies.append(request.policy)
        if suspendNextAuthorize {
            suspendNextAuthorize = false
            return await withCheckedContinuation { continuation in
                pendingContinuation = continuation
                waitingForEnterContinuation?.resume()
                waitingForEnterContinuation = nil
            }
        }
        return nextDecision
    }

    func activeSessions() async -> [ActiveApprovalSession] { [] }

    func revokeSessions(for poolID: PoolID?) async {
        revokedPoolIDs.append(poolID)
    }

    func revokeSession(id: ApprovalSessionID) async -> Bool {
        revokedSessionIDs.append(id)
        return true
    }
}

private actor ControllableEnvSyncer: EnvFileSyncer {
    private let underlying = AtomicEnvFileSyncer()
    private var shouldBlockNext = false
    private var blockedContinuation: CheckedContinuation<Void, Never>?
    private var waitForBlockContinuation: CheckedContinuation<Void, Never>?
    private var failForPath: [AbsoluteFilePath: EnvSyncFailureReason] = [:]
    var syncedCalls: [(filePath: AbsoluteFilePath, keyID: KeyID, value: String)] = []

    func blockNextCall() {
        shouldBlockNext = true
    }

    func failSync(for path: AbsoluteFilePath, reason: EnvSyncFailureReason) {
        failForPath[path] = reason
    }

    func waitUntilBlocked() async {
        if blockedContinuation != nil {
            return
        }
        await withCheckedContinuation { continuation in
            waitForBlockContinuation = continuation
        }
    }

    func releaseBlockedCall() {
        let continuation = blockedContinuation
        blockedContinuation = nil
        continuation?.resume()
    }

    func sync(target: EnvSyncTarget, keyID: KeyID, secret: SecretMaterial, at now: Date) async -> EnvSyncStatus {
        if shouldBlockNext {
            shouldBlockNext = false
            await withCheckedContinuation { continuation in
                blockedContinuation = continuation
                waitForBlockContinuation?.resume()
                waitForBlockContinuation = nil
            }
        }
        syncedCalls.append((target.filePath, keyID, secret.exposeUTF8()))
        if let reason = failForPath[target.filePath] {
            return .failed(at: now, reason: reason)
        }
        return await underlying.sync(target: target, keyID: keyID, secret: secret, at: now)
    }
}

final class VaultActorTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vault-actor-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    private func makePeer(pid: Int32 = 1001) -> AgentPeer {
        AgentPeer(
            pid: pid,
            executablePath: "/usr/local/bin/codex",
            displayName: "Codex",
            viaSelfRelay: true,
            uid: 501
        )
    }

    private func makeHarness(
        recorder: OperationRecorder? = nil,
        approvalGate: (any ApprovalGate)? = nil,
        envSyncer: (any EnvFileSyncer)? = nil
    ) -> (
        vault: Vault,
        keychain: InMemoryKeychainStore,
        stateStore: InMemoryStateStore,
        envSyncer: InMemoryEnvSyncer,
        auditLog: InMemoryAuditLog,
        clock: MutableClock
    ) {
        let clock = MutableClock()
        let keychain = InMemoryKeychainStore(recorder: recorder)
        let stateStore = InMemoryStateStore(recorder: recorder)
        let defaultEnvSyncer = InMemoryEnvSyncer()
        let auditLog = InMemoryAuditLog()
        let gate = approvalGate ?? LocalAuthApprovalGate(clock: clock, biometricEnabled: false)
        let deps = VaultDependencies(
            keychain: keychain,
            stateStore: stateStore,
            envSyncer: envSyncer ?? defaultEnvSyncer,
            auditLog: auditLog,
            approvalGate: gate,
            clock: clock
        )
        let vault = Vault(dependencies: deps)
        return (vault, keychain, stateStore, defaultEnvSyncer, auditLog, clock)
    }

    func testConcurrentReportQuotaExhaustedSerializesWithoutDoubleRotation() async throws {
        let harness = makeHarness()
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("openai"),
                displayName: "OpenAI",
                accessPolicy: .autoApprove
            )
        )
        let k1 = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-one-111122223333"))
        let k2 = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-two-444455556666"))
        let k3 = try await harness.vault.addKey(poolID: pool.id, label: "K3", secret: try SecretMaterial("sk-three-777788889999"))
        let caller = CallerIdentity.mcpAgent(makePeer())

        let outcomes = try await withThrowingTaskGroup(of: QuotaRotationOutcome.self) { group in
            for _ in 0..<8 {
                group.addTask {
                    try await harness.vault.reportQuotaExhausted(
                        slug: pool.slug,
                        keyID: k1.id,
                        reason: .quotaExceeded,
                        caller: caller
                    )
                }
            }
            var result: [QuotaRotationOutcome] = []
            for try await item in group {
                result.append(item)
            }
            return result
        }

        var rotated = 0
        var alreadyRotated = 0
        for outcome in outcomes {
            switch outcome {
            case .rotated(let previous, let lease):
                XCTAssertEqual(previous, k1.id)
                XCTAssertEqual(lease.keyID, k2.id)
                XCTAssertEqual(lease.secret.exposeUTF8(), "sk-two-444455556666")
                rotated += 1
            case .alreadyRotated(let reported, let lease):
                XCTAssertEqual(reported, k1.id)
                XCTAssertEqual(lease.keyID, k2.id)
                alreadyRotated += 1
            default:
                XCTFail("Unexpected outcome: \(outcome)")
            }
        }

        XCTAssertEqual(rotated, 1)
        XCTAssertEqual(alreadyRotated, 7)

        let snap = await harness.vault.snapshot()
        XCTAssertEqual(snap.pool(id: pool.id)?.activeKeyID, k2.id)
        XCTAssertNotEqual(snap.pool(id: pool.id)?.activeKeyID, k3.id)
    }

    func testPostAwaitHiddenPoolRejectionOnFetchAndQuotaRotation() async throws {
        let gate = ControllableApprovalGate()
        let harness = makeHarness(approvalGate: gate)
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("sensitive"),
                displayName: "Sensitive",
                accessPolicy: .requireApprovalEachTime
            )
        )
        let k1 = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-secret-111122223333"))
        _ = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-secret-444455556666"))
        let caller = CallerIdentity.mcpAgent(makePeer())

        await gate.enableSuspendOnNextAuthorize()
        let fetchTask = Task {
            try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        }
        await gate.waitUntilAuthorizeSuspends()

        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .hidden,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resumeSuspendedAuthorize(with: .approvedByUser(session: nil))

        do {
            _ = try await fetchTask.value
            XCTFail("Expected .poolNotFound after pool became hidden during approval prompt")
        } catch let error as VaultError {
            XCTAssertEqual(error, .poolNotFound(pool.slug))
        }

        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalEachTime,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )

        await gate.enableSuspendOnNextAuthorize()
        let rotateTask = Task {
            try await harness.vault.reportQuotaExhausted(slug: pool.slug, keyID: k1.id, caller: caller)
        }
        await gate.waitUntilAuthorizeSuspends()

        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .hidden,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resumeSuspendedAuthorize(with: .approvedByUser(session: nil))

        do {
            _ = try await rotateTask.value
            XCTFail("Expected .poolNotFound on rotation after pool became hidden during prompt")
        } catch let error as VaultError {
            XCTAssertEqual(error, .poolNotFound(pool.slug))
        }

        let finalPool = await harness.vault.snapshot().pool(id: pool.id)
        XCTAssertEqual(finalPool?.activeKeyID, k1.id, "Hidden pool must not mutate on rejected rotation")
    }

    func testAuthorizeBeforeMutateLeavesPoolUntouchedWhenDenied() async throws {
        let gate = ControllableApprovalGate()
        await gate.setNextDecision(.denied(.userRejected))
        let harness = makeHarness(approvalGate: gate)

        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("guarded"),
                displayName: "Guarded",
                accessPolicy: .requireApprovalEachTime
            )
        )
        let k1 = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-guarded-11112222"))
        _ = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-guarded-33334444"))
        let before = await harness.vault.snapshot().pool(id: pool.id)

        do {
            _ = try await harness.vault.reportQuotaExhausted(
                slug: pool.slug,
                keyID: k1.id,
                caller: .mcpAgent(makePeer())
            )
            XCTFail("Expected approvalDenied")
        } catch {
            XCTAssertEqual(error, .approvalDenied(.userRejected))
        }

        let after = await harness.vault.snapshot().pool(id: pool.id)
        XCTAssertEqual(before, after)

        let events = try await harness.vault.recentAuditEvents(limit: 5, poolID: pool.id)
        XCTAssertEqual(events.first?.action, .approvalDenied)
    }

    func testCrashSafeWriteOrderingOnAddReplaceAndDeleteWithFailingStores() async throws {
        let recorder = OperationRecorder()
        let harness = makeHarness(recorder: recorder)

        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("ordering"),
                displayName: "Ordering",
                accessPolicy: .autoApprove
            )
        )

        let secretFail = try SecretMaterial("sk-fail-state-11112222")
        harness.stateStore.failNextSave = true
        do {
            _ = try await harness.vault.addKey(
                poolID: pool.id,
                label: "Will Fail State",
                secret: secretFail
            )
            XCTFail("Expected storageError")
        } catch {
            XCTAssertEqual(error, .storageError("injected state persistence failure"))
        }
        let slotCountAfterFail = await harness.vault.snapshot().pool(id: pool.id)?.slots.count
        XCTAssertEqual(slotCountAfterFail, 0)
        XCTAssertTrue(try harness.keychain.allStoredKeyIDs().isEmpty, "Failed state save should best-effort clean up Keychain")

        let k1 = try await harness.vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-primary-111122223333")
        )
        let afterAddOps = recorder.all()
        let addSuffix = Array(afterAddOps.suffix(2))
        XCTAssertEqual(addSuffix, ["keychain.save", "state.save"])

        _ = try await harness.vault.replaceKeySecret(
            poolID: pool.id,
            keyID: k1.id,
            secret: try SecretMaterial("sk-replaced-444455556666")
        )
        XCTAssertEqual(Array(recorder.all().suffix(2)), ["keychain.save", "state.save"])

        harness.stateStore.failNextSave = true
        do {
            try await harness.vault.deleteKey(poolID: pool.id, keyID: k1.id)
            XCTFail("Expected storageError on deleteKey")
        } catch {
            XCTAssertEqual(error, .storageError("injected state persistence failure"))
        }
        XCTAssertTrue(harness.keychain.contains(k1.id), "Keychain delete must NOT execute when state save fails")

        try await harness.vault.deleteKey(poolID: pool.id, keyID: k1.id)
        XCTAssertEqual(Array(recorder.all().suffix(2)), ["state.save", "keychain.delete"])
    }

    func testPolicyTighteningRevokesActiveApprovalSessions() async throws {
        let clock = MutableClock()
        let realGate = LocalAuthApprovalGate(
            clock: clock,
            biometricEnabled: false,
            confirmHandler: { _ in .approveForSession }
        )
        let harness = makeHarness(approvalGate: realGate)

        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("session-pool"),
                displayName: "Session Pool",
                accessPolicy: .requireApprovalPerSession(duration: .oneHour)
            )
        )
        _ = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-sess-111122223333"))
        let caller = CallerIdentity.mcpAgent(makePeer(pid: 555))

        _ = try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        let sessionsBefore = await harness.vault.activeApprovalSessions()
        XCTAssertEqual(sessionsBefore.count, 1)

        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalEachTime,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )

        let sessionsAfter = await harness.vault.activeApprovalSessions()
        XCTAssertTrue(sessionsAfter.isEmpty)
    }

    func testStartupReconciliationAndMissingKeychainReadFallback() async throws {
        let clock = MutableClock()
        let k1 = KeyID()
        let k2 = KeyID()
        let orphan = KeyID()
        let now = clock.now()

        let slot1 = KeySlot(
            id: k1,
            label: "Missing Key",
            fingerprint: KeyFingerprint.derive(from: try SecretMaterial("sk-one-111122223333")),
            createdAt: now
        )
        let slot2 = KeySlot(
            id: k2,
            label: "Present Key",
            fingerprint: KeyFingerprint.derive(from: try SecretMaterial("sk-two-444455556666")),
            createdAt: now
        )
        let initialPool = SecretPool(
            slug: try PoolSlug("reconcile"),
            displayName: "Reconcile",
            accessPolicy: .autoApprove,
            slots: [slot1, slot2],
            activeKeyID: k1,
            epoch: RotationEpoch(1),
            createdAt: now,
            updatedAt: now
        )

        let keychain = InMemoryKeychainStore(initial: [
            k2: try SecretMaterial("sk-two-444455556666"),
            orphan: try SecretMaterial("sk-orphan-777788889999"),
        ])
        let stateStore = InMemoryStateStore(initial: [initialPool])
        let deps = VaultDependencies(
            keychain: keychain,
            stateStore: stateStore,
            envSyncer: InMemoryEnvSyncer(),
            auditLog: InMemoryAuditLog(),
            approvalGate: LocalAuthApprovalGate(clock: clock, biometricEnabled: false),
            clock: clock
        )

        let vault = try await Vault.boot(dependencies: deps)
        let report = await vault.lastReconciliationReport()
        XCTAssertEqual(report.newlyMissingKeys, [k1])
        XCTAssertEqual(report.orphanedKeyIDs, [orphan])
        XCTAssertTrue(keychain.contains(orphan), "Reconciliation must never delete orphaned items automatically")

        let persisted = try stateStore.load()
        XCTAssertEqual(persisted.first?.activeKeyID, k2)

        let cleaned = try await vault.deleteOrphanedKeychainItems([orphan])
        XCTAssertTrue(cleaned.orphanedKeyIDs.isEmpty)
        XCTAssertFalse(keychain.contains(orphan))

        do {
            _ = try await vault.deleteOrphanedKeychainItems([k2])
            XCTFail("Expected referenced key rejection")
        } catch {
            XCTAssertEqual(error, .keyNotEligible(k2))
        }

        let k3 = try await vault.addKey(poolID: initialPool.id, label: "K3", secret: try SecretMaterial("sk-three-000011112222"))
        keychain.removeExternally(k2)

        let lease = try await vault.fetchActiveSecret(slug: initialPool.slug, caller: .mcpAgent(makePeer()))
        XCTAssertEqual(lease.keyID, k3.id)
        XCTAssertEqual(lease.secret.exposeUTF8(), "sk-three-000011112222")
    }

    func testAtomicJSONStateStoreRejectsCorruptAndUnknownSchemaWithoutOverwriting() throws {
        let statePath = try AbsoluteFilePath(tempDir.appendingPathComponent("vault-state.json").path)
        let store = AtomicJSONStateStore(filePath: statePath)
        XCTAssertTrue(try store.load().isEmpty)

        let unknownSchema = "{\"schemaVersion\": 99, \"pools\": [{\"future\": true}]}"
        try unknownSchema.write(to: statePath.fileURL, atomically: true, encoding: .utf8)

        XCTAssertThrowsError(try store.load()) { error in
            XCTAssertEqual(
                error as? VaultError,
                .staleSnapshotSchema(foundVersion: 99, supportedVersion: VaultSnapshot.currentSchemaVersion)
            )
        }
        XCTAssertEqual(try String(contentsOf: statePath.fileURL, encoding: .utf8), unknownSchema)

        let corrupt = "{not valid json"
        try corrupt.write(to: statePath.fileURL, atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try store.load()) { error in
            guard case .storageError = error as? VaultError else {
                XCTFail("Expected .storageError, got \(error)")
                return
            }
        }
        XCTAssertEqual(try String(contentsOf: statePath.fileURL, encoding: .utf8), corrupt)
    }

    func testNDJSONAuditLogRotatesBySizeAndReadsNewestFirstAcrossArchives() async throws {
        let logPath = try AbsoluteFilePath(tempDir.appendingPathComponent("audit.jsonl").path)
        let log = NDJSONAuditLog(filePath: logPath, maxFileBytes: 1_200, maxArchives: 3)
        let poolA = PoolID()
        let poolB = PoolID()
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)

        for i in 0..<25 {
            let event = AuditEvent(
                timestamp: baseDate.addingTimeInterval(TimeInterval(i)),
                caller: .humanApp,
                poolID: i.isMultiple(of: 2) ? poolA : poolB,
                action: .manualRotation,
                outcome: .succeeded,
                detail: "seq-\(i)-\(String(repeating: "z", count: 80))"
            )
            await log.append(event)
        }

        let files = try FileManager.default.contentsOfDirectory(atPath: tempDir.path)
            .filter { $0.hasPrefix("audit.jsonl") }
        XCTAssertTrue(files.contains("audit.jsonl"))
        XCTAssertTrue(files.contains("audit.jsonl.1"))
        XCTAssertTrue(files.contains("audit.jsonl.3"))
        XCTAssertFalse(files.contains("audit.jsonl.4"))

        let recentAll = try await log.recent(limit: 10, poolID: nil)
        XCTAssertEqual(recentAll.count, 10)
        XCTAssertTrue(recentAll[0].detail?.hasPrefix("seq-24-") == true)
        XCTAssertTrue(recentAll[1].detail?.hasPrefix("seq-23-") == true)

        let recentPoolA = try await log.recent(limit: 5, poolID: poolA)
        XCTAssertEqual(recentPoolA.count, 5)
        XCTAssertTrue(recentPoolA.allSatisfy { $0.poolID == poolA })
        XCTAssertTrue(recentPoolA[0].detail?.hasPrefix("seq-24-") == true)
    }

    func testVaultPathsSunPathFallbackAndSingleInstanceGuard() throws {
        let longA = tempDir
            .appendingPathComponent(String(repeating: "a", count: 60), isDirectory: true)
            .appendingPathComponent(String(repeating: "b", count: 60), isDirectory: true)
        let longB = tempDir
            .appendingPathComponent(String(repeating: "c", count: 60), isDirectory: true)
            .appendingPathComponent(String(repeating: "d", count: 60), isDirectory: true)

        let pathsA = try VaultPaths.resolve(appSupportDirectory: longA)
        let pathsB = try VaultPaths.resolve(appSupportDirectory: longB)
        defer {
            try? FileManager.default.removeItem(at: pathsA.socketPath.fileURL.deletingLastPathComponent())
            try? FileManager.default.removeItem(at: pathsB.socketPath.fileURL.deletingLastPathComponent())
        }

        XCTAssertTrue(pathsA.usesFallbackSocketDirectory)
        XCTAssertTrue(pathsB.usesFallbackSocketDirectory)
        XCTAssertLessThanOrEqual(pathsA.socketPath.rawValue.utf8.count, VaultPaths.maxSocketPathUTF8Bytes)
        XCTAssertNotEqual(pathsA.socketPath, pathsB.socketPath)

        let lockPath = try AbsoluteFilePath(tempDir.appendingPathComponent("run/instance.lock").path)
        let first = try SingleInstanceGuard.acquire(at: lockPath)
        XCTAssertNotNil(first)
        let second = try SingleInstanceGuard.acquire(at: lockPath)
        XCTAssertNil(second)

        first?.release()
        let third = try SingleInstanceGuard.acquire(at: lockPath)
        XCTAssertNotNil(third)
        third?.release()
    }

    func testVaultUpdatesStreamEmitsInitialAndMutatedSnapshots() async throws {
        let harness = makeHarness()
        let stream = await harness.vault.updates()
        var iterator = stream.makeAsyncIterator()

        let initial = await iterator.next()
        XCTAssertEqual(initial?.pools.count, 0)

        let created = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("stream-pool"),
                displayName: "Stream Pool",
                accessPolicy: .autoApprove
            )
        )
        let updated = await iterator.next()
        XCTAssertEqual(updated?.pools.count, 1)
        XCTAssertEqual(updated?.pools.first?.id, created.id)
    }

    func testHiddenPoolAntiEnumerationAndPoolManagementOperations() async throws {
        let harness = makeHarness()
        let hidden = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("hidden-pool"),
                displayName: "Hidden",
                accessPolicy: .hidden
            )
        )
        let visible = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("visible-pool"),
                displayName: "Visible",
                accessPolicy: .autoApprove
            )
        )
        let k1 = try await harness.vault.addKey(poolID: visible.id, label: "First", secret: try SecretMaterial("sk-vis-one-111122223333"))
        let k2 = try await harness.vault.addKey(poolID: visible.id, label: "Second", secret: try SecretMaterial("sk-vis-two-444455556666"))
        let caller = CallerIdentity.mcpAgent(makePeer())

        let listed = await harness.vault.listVisiblePools(caller: caller)
        XCTAssertEqual(listed.map(\.slug), [visible.slug])

        do {
            _ = try await harness.vault.poolStatus(slug: hidden.slug, caller: caller)
            XCTFail("Expected .poolNotFound for hidden pool")
        } catch {
            XCTAssertEqual(error, .poolNotFound(hidden.slug))
        }

        let status = try await harness.vault.poolStatus(slug: visible.slug, caller: caller)
        XCTAssertEqual(status.slots.count, 2)
        XCTAssertEqual(status.slots.first(where: { $0.isActive })?.keyID, k1.id)

        let reordered = try await harness.vault.reorderKeys(poolID: visible.id, orderedIDs: [k2.id, k1.id])
        XCTAssertEqual(reordered.slots.map(\.id), [k2.id, k1.id])

        let renamed = try await harness.vault.updateKeyLabel(poolID: visible.id, keyID: k2.id, label: "Backup Renamed")
        XCTAssertEqual(renamed.label, "Backup Renamed")

        let rotated = try await harness.vault.manualRotate(poolID: visible.id, targetKeyID: k2.id)
        XCTAssertEqual(rotated.activeKeyID, k2.id)

        let disabled = try await harness.vault.setKeyDisabled(poolID: visible.id, keyID: k2.id, disabled: true)
        XCTAssertEqual(disabled.activeKeyID, k1.id)

        let revealed = try await harness.vault.revealSecret(poolID: visible.id, keyID: k1.id)
        XCTAssertEqual(revealed.exposeUTF8(), "sk-vis-one-111122223333")

        harness.keychain.removeExternally(k1.id)
        do {
            _ = try await harness.vault.revealSecret(poolID: visible.id, keyID: k1.id)
            XCTFail("Expected .keychainMissingSecret")
        } catch {
            XCTAssertEqual(error, .keychainMissingSecret(k1.id))
        }
    }

    func testQuotaRotationSkipsReplacementMissingFromKeychain() async throws {
        let harness = makeHarness()
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("fallback-rot"),
                displayName: "Fallback Rot",
                accessPolicy: .autoApprove
            )
        )
        let k1 = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-fb-1-111122223333"))
        let k2 = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-fb-2-444455556666"))
        let k3 = try await harness.vault.addKey(poolID: pool.id, label: "K3", secret: try SecretMaterial("sk-fb-3-777788889999"))
        harness.keychain.removeExternally(k2.id)

        let outcome = try await harness.vault.reportQuotaExhausted(
            slug: pool.slug,
            keyID: k1.id,
            caller: .mcpAgent(makePeer())
        )
        guard case .rotated(let previous, let active) = outcome else {
            XCTFail("Expected .rotated to k3, got \(outcome)")
            return
        }
        XCTAssertEqual(previous, k1.id)
        XCTAssertEqual(active.keyID, k3.id)
        XCTAssertEqual(active.secret.exposeUTF8(), "sk-fb-3-777788889999")
    }

    func testVaultPathsAndStateStoreRejectSymlinks() throws {
        let decoyDir = tempDir.appendingPathComponent("decoy-dir", isDirectory: true)
        try FileManager.default.createDirectory(at: decoyDir, withIntermediateDirectories: true)
        let symlinkDir = tempDir.appendingPathComponent("symlink-app-support")
        XCTAssertEqual(symlink(decoyDir.path, symlinkDir.path), 0)

        XCTAssertThrowsError(try VaultPaths.resolve(appSupportDirectory: symlinkDir)) { error in
            guard case .storageError = error as? VaultError else {
                XCTFail("Expected .storageError for symlink appSupport, got \(error)")
                return
            }
        }

        let decoyFile = tempDir.appendingPathComponent("decoy-state.json")
        try "{}".write(to: decoyFile, atomically: true, encoding: .utf8)
        let symlinkState = tempDir.appendingPathComponent("vault-state.json")
        XCTAssertEqual(symlink(decoyFile.path, symlinkState.path), 0)

        let store = AtomicJSONStateStore(filePath: try AbsoluteFilePath(symlinkState.path))
        XCTAssertThrowsError(try store.load())
        XCTAssertThrowsError(try store.save([]))
    }

    func testPostAwaitPolicyTighteningReauthorizesOrDeniesOnFetchAndQuotaRotation() async throws {
        let gate = ControllableApprovalGate()
        let harness = makeHarness(approvalGate: gate)
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("tighten-pool"),
                displayName: "Tighten Pool",
                accessPolicy: .autoApprove
            )
        )
        let k1 = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-tight-1-111122223333"))
        _ = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-tight-2-444455556666"))
        let caller = CallerIdentity.mcpAgent(makePeer())

        await gate.resetRecordedPolicies()
        await gate.setNextDecision(.denied(.userRejected))
        await gate.enableSuspendOnNextAuthorize()
        let autoToEachDenyTask = Task {
            try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        }
        await gate.waitUntilAuthorizeSuspends()
        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalEachTime,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resumeSuspendedAuthorize(with: .approvedAuto)

        do {
            _ = try await autoToEachDenyTask.value
            XCTFail("Expected .approvalDenied when policy tightened from .autoApprove to .requireApprovalEachTime")
        } catch let error as VaultError {
            XCTAssertEqual(error, .approvalDenied(.userRejected))
        }
        let recordedAutoToEach = await gate.recordedPolicies
        XCTAssertEqual(recordedAutoToEach, [.autoApprove, .requireApprovalEachTime])

        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .autoApprove,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resetRecordedPolicies()
        await gate.setNextDecision(.approvedByUser(session: nil))
        await gate.enableSuspendOnNextAuthorize()
        let autoToEachAllowTask = Task {
            try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        }
        await gate.waitUntilAuthorizeSuspends()
        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalEachTime,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resumeSuspendedAuthorize(with: .approvedAuto)
        let allowedLease = try await autoToEachAllowTask.value
        XCTAssertEqual(allowedLease.keyID, k1.id)
        let recordedAllow = await gate.recordedPolicies
        XCTAssertEqual(recordedAllow, [.autoApprove, .requireApprovalEachTime])

        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalPerSession(duration: .oneHour),
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resetRecordedPolicies()
        await gate.setNextDecision(.denied(.userRejected))
        await gate.enableSuspendOnNextAuthorize()
        let sessionToEachFetchTask = Task {
            try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        }
        await gate.waitUntilAuthorizeSuspends()
        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalEachTime,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resumeSuspendedAuthorize(
            with: .approvedByCachedSession(ApprovalSessionID(), expiresAt: harness.clock.now().addingTimeInterval(3600))
        )
        do {
            _ = try await sessionToEachFetchTask.value
            XCTFail("Expected .approvalDenied when policy tightened from .requireApprovalPerSession to .requireApprovalEachTime")
        } catch let error as VaultError {
            XCTAssertEqual(error, .approvalDenied(.userRejected))
        }
        let recordedSessionToEach = await gate.recordedPolicies
        XCTAssertEqual(recordedSessionToEach, [.requireApprovalPerSession(duration: .oneHour), .requireApprovalEachTime])

        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalPerSession(duration: .oneHour),
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resetRecordedPolicies()
        await gate.setNextDecision(.denied(.userRejected))
        await gate.enableSuspendOnNextAuthorize()
        let sessionToEachRotateTask = Task {
            try await harness.vault.reportQuotaExhausted(slug: pool.slug, keyID: k1.id, caller: caller)
        }
        await gate.waitUntilAuthorizeSuspends()
        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalEachTime,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resumeSuspendedAuthorize(with: .approvedByUser(session: nil))
        do {
            _ = try await sessionToEachRotateTask.value
            XCTFail("Expected .approvalDenied on rotation after policy tightened to .requireApprovalEachTime")
        } catch let error as VaultError {
            XCTAssertEqual(error, .approvalDenied(.userRejected))
        }
        let activeAfterDeniedRotate = await harness.vault.snapshot().pool(id: pool.id)?.activeKeyID
        XCTAssertEqual(activeAfterDeniedRotate, k1.id)

        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: .autoApprove,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.enableSuspendOnNextAuthorize()
        let renamedTask = Task {
            try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        }
        await gate.waitUntilAuthorizeSuspends()
        let renamedSlug = try PoolSlug("tighten-pool-renamed")
        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: renamedSlug,
                displayName: pool.displayName,
                accessPolicy: .autoApprove,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resumeSuspendedAuthorize(with: .approvedAuto)
        do {
            _ = try await renamedTask.value
            XCTFail("Expected .poolNotFound when pool slug changed mid-flight")
        } catch let error as VaultError {
            XCTAssertEqual(error, .poolNotFound(pool.slug))
        }

        await gate.enableSuspendOnNextAuthorize()
        let doubleTightenTask = Task {
            try await harness.vault.fetchActiveSecret(slug: renamedSlug, caller: caller)
        }
        await gate.waitUntilAuthorizeSuspends()
        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: renamedSlug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalPerSession(duration: .oneHour),
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.enableSuspendOnNextAuthorize()
        await gate.resumeSuspendedAuthorize(with: .approvedAuto)
        await gate.waitUntilAuthorizeSuspends()
        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: renamedSlug,
                displayName: pool.displayName,
                accessPolicy: .requireApprovalEachTime,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: []
            )
        )
        await gate.resumeSuspendedAuthorize(with: .approvedByUser(session: nil))
        do {
            _ = try await doubleTightenTask.value
            XCTFail("Expected .approvalDenied when policy keeps tightening past 2 attempts")
        } catch let error as VaultError {
            XCTAssertEqual(error, .approvalDenied(.userRejected))
        }
    }

    func testEnvSyncSingleFlightConvergesAcrossThreeOverlappingRotations() async throws {
        let syncer = ControllableEnvSyncer()
        let harness = makeHarness(envSyncer: syncer)
        let envURL = tempDir.appendingPathComponent("converge.env")
        let target = EnvSyncTarget(
            filePath: try AbsoluteFilePath(envURL.path),
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .dotenv
        )

        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("converge"),
                displayName: "Converge",
                accessPolicy: .autoApprove,
                envSyncTargets: [target]
            )
        )
        let k1 = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-conv-1-111122223333"))
        let k2 = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-conv-2-444455556666"))
        let k3 = try await harness.vault.addKey(poolID: pool.id, label: "K3", secret: try SecretMaterial("sk-conv-3-777788889999"))
        let k4 = try await harness.vault.addKey(poolID: pool.id, label: "K4", secret: try SecretMaterial("sk-conv-4-000011112222"))

        XCTAssertEqual(try String(contentsOf: envURL, encoding: .utf8), "OPENAI_API_KEY='sk-conv-1-111122223333'\n")
        _ = k1

        await syncer.blockNextCall()
        let wave1 = Task {
            try await harness.vault.manualRotate(poolID: pool.id, targetKeyID: k2.id)
        }
        await syncer.waitUntilBlocked()

        await syncer.blockNextCall()
        _ = try await harness.vault.manualRotate(poolID: pool.id, targetKeyID: k3.id)
        await syncer.releaseBlockedCall()

        await syncer.waitUntilBlocked()
        _ = try await harness.vault.manualRotate(poolID: pool.id, targetKeyID: k4.id)
        await syncer.releaseBlockedCall()

        _ = try await wave1.value

        let onDisk = try String(contentsOf: envURL, encoding: .utf8)
        XCTAssertEqual(onDisk, "OPENAI_API_KEY='sk-conv-4-000011112222'\n")

        let finalPool = await harness.vault.snapshot().pool(id: pool.id)
        XCTAssertEqual(finalPool?.activeKeyID, k4.id)
        guard case .synced(let syncedKeyID, _) = finalPool?.envSyncTargets.first?.lastSyncStatus else {
            XCTFail("Expected .synced(keyID: k4), got \(String(describing: finalPool?.envSyncTargets.first?.lastSyncStatus))")
            return
        }
        XCTAssertEqual(syncedKeyID, k4.id)
    }

    func testEnvSyncDoesNotOverwriteNewTargetStatusWhenTargetPathChangesMidSync() async throws {
        let syncer = ControllableEnvSyncer()
        let harness = makeHarness(envSyncer: syncer)
        let oldURL = tempDir.appendingPathComponent("old.env")
        let newURL = tempDir.appendingPathComponent("new.env")
        let oldPath = try AbsoluteFilePath(oldURL.path)
        let newPath = try AbsoluteFilePath(newURL.path)
        let targetID = UUID()

        let initialTarget = EnvSyncTarget(
            id: targetID,
            filePath: oldPath,
            variableName: try EnvVarName("API_KEY"),
            format: .dotenv
        )
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("target-edit"),
                displayName: "Target Edit",
                accessPolicy: .autoApprove,
                envSyncTargets: [initialTarget]
            )
        )
        _ = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-edit-1-111122223333"))
        let k2 = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-edit-2-444455556666"))

        await syncer.failSync(for: oldPath, reason: .permissionDenied(oldPath.rawValue))
        await syncer.blockNextCall()
        let rotateTask = Task {
            try await harness.vault.manualRotate(poolID: pool.id, targetKeyID: k2.id)
        }
        await syncer.waitUntilBlocked()

        let updatedTarget = EnvSyncTarget(
            id: targetID,
            filePath: newPath,
            variableName: try EnvVarName("API_KEY"),
            format: .dotenv
        )
        _ = try await harness.vault.updatePool(
            id: pool.id,
            UpdatePoolInput(
                slug: pool.slug,
                displayName: pool.displayName,
                accessPolicy: pool.accessPolicy,
                cooldownPolicy: pool.cooldownPolicy,
                envSyncTargets: [updatedTarget]
            )
        )

        await syncer.releaseBlockedCall()
        _ = try await rotateTask.value

        let newContent = try String(contentsOf: newURL, encoding: .utf8)
        XCTAssertEqual(newContent, "API_KEY='sk-edit-2-444455556666'\n")

        let finalTarget = await harness.vault.snapshot().pool(id: pool.id)?.envSyncTargets.first
        XCTAssertEqual(finalTarget?.filePath, newPath)
        guard case .synced(let syncedKeyID, _) = finalTarget?.lastSyncStatus else {
            XCTFail("Expected .synced for new path, got \(String(describing: finalTarget?.lastSyncStatus))")
            return
        }
        XCTAssertEqual(syncedKeyID, k2.id)

        let auditEvents = try await harness.vault.recentAuditEvents(limit: 20, poolID: pool.id)
        XCTAssertFalse(auditEvents.contains(where: { $0.action == .envSyncFailed }))
    }

    func testSecondaryHardeningPathsAuditRevealReplaceAndQuotaBroadcast() async throws {
        let longNonExistent = tempDir
            .appendingPathComponent(String(repeating: "x", count: 60), isDirectory: true)
            .appendingPathComponent(String(repeating: "y", count: 60), isDirectory: true)
        let readOnlyPaths = try VaultPaths.resolve(
            appSupportDirectory: longNonExistent,
            prepareDirectories: false
        )
        XCTAssertTrue(readOnlyPaths.usesFallbackSocketDirectory)
        XCTAssertFalse(FileManager.default.fileExists(atPath: longNonExistent.path))
        XCTAssertFalse(
            FileManager.default.fileExists(
                atPath: readOnlyPaths.socketPath.fileURL.deletingLastPathComponent().path
            )
        )

        let dirAuditURL = tempDir.appendingPathComponent("audit-dir.jsonl", isDirectory: true)
        try FileManager.default.createDirectory(at: dirAuditURL, withIntermediateDirectories: true)
        let dirAuditLog = NDJSONAuditLog(filePath: try AbsoluteFilePath(dirAuditURL.path))
        await dirAuditLog.append(
            AuditEvent(timestamp: Date(), caller: .humanApp, action: .poolCreated, outcome: .succeeded)
        )
        do {
            _ = try await dirAuditLog.recent(limit: 5, poolID: nil)
            XCTFail("Expected .storageError when audit path is a directory")
        } catch {
            guard case .storageError = error else {
                XCTFail("Expected .storageError, got \(error)")
                return
            }
        }

        let harness = makeHarness()
        let envURL = tempDir.appendingPathComponent("hardening.env")
        let target = EnvSyncTarget(
            filePath: try AbsoluteFilePath(envURL.path),
            variableName: try EnvVarName("HARDENING_KEY"),
            format: .dotenv
        )
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("hardening"),
                displayName: "Hardening",
                accessPolicy: .autoApprove,
                envSyncTargets: [target]
            )
        )
        let k1 = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-hard-1-111122223333"))
        let k2 = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-hard-2-444455556666"))

        harness.keychain.removeExternally(k1.id)
        harness.stateStore.failNextSave = true
        do {
            _ = try await harness.vault.revealSecret(poolID: pool.id, keyID: k1.id)
            XCTFail("Expected .storageError when revealSecret state save fails")
        } catch {
            XCTAssertEqual(error, .storageError("injected state persistence failure"))
        }
        let slotAfterFailedSave = await harness.vault.snapshot().pool(id: pool.id)?.slots.first(where: { $0.id == k1.id })
        XCTAssertEqual(slotAfterFailedSave?.availability, .healthy)

        harness.keychain.removeExternally(k2.id)
        do {
            _ = try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: .mcpAgent(makePeer()))
            XCTFail("Expected .poolAllUnavailable when all keys are missing from Keychain")
        } catch {
            XCTAssertEqual(error, .poolAllUnavailable(pool.slug))
        }
        let targetAfterAllMissing = await harness.vault.snapshot().pool(id: pool.id)?.envSyncTargets.first
        XCTAssertEqual(targetAfterAllMissing?.lastSyncStatus, .skippedAllExhausted)

        let restoredHealthy = try await harness.vault.replaceKeySecret(
            poolID: pool.id,
            keyID: k1.id,
            secret: try SecretMaterial("sk-restored-1-111122223333"),
            resetAvailability: false
        )
        XCTAssertEqual(restoredHealthy.availability, .healthy)

        _ = try await harness.vault.replaceKeySecret(
            poolID: pool.id,
            keyID: k2.id,
            secret: try SecretMaterial("sk-restored-2-444455556666"),
            resetAvailability: true
        )
        _ = try await harness.vault.setKeyDisabled(poolID: pool.id, keyID: k2.id, disabled: true)
        harness.keychain.removeExternally(k2.id)
        do {
            _ = try await harness.vault.revealSecret(poolID: pool.id, keyID: k2.id)
            XCTFail("Expected .keychainMissingSecret")
        } catch {
            XCTAssertEqual(error, .keychainMissingSecret(k2.id))
        }
        let restoredDisabled = try await harness.vault.replaceKeySecret(
            poolID: pool.id,
            keyID: k2.id,
            secret: try SecretMaterial("sk-restored-2b-444455556666"),
            resetAvailability: false
        )
        if case .disabled = restoredDisabled.availability {} else {
            XCTFail("Expected prior .disabled availability restored, got \(restoredDisabled.availability)")
        }

        _ = try await harness.vault.setKeyDisabled(poolID: pool.id, keyID: k2.id, disabled: false)
        let stream = await harness.vault.updates()
        var iterator = stream.makeAsyncIterator()
        let initialSnap = await iterator.next()
        XCTAssertEqual(initialSnap?.pool(id: pool.id)?.activeKeyID, k1.id)

        harness.keychain.failNextRead(for: k2.id, with: .osStatus(-25308, operation: "SecItemCopyMatching"))
        do {
            _ = try await harness.vault.reportQuotaExhausted(
                slug: pool.slug,
                keyID: k1.id,
                caller: .mcpAgent(makePeer())
            )
            XCTFail("Expected Keychain error when reading replacement key")
        } catch {
            XCTAssertEqual(error, .keychainError(status: -25308, operation: "SecItemCopyMatching"))
        }
        let broadcastAfterError = await iterator.next()
        XCTAssertEqual(broadcastAfterError?.pool(id: pool.id)?.activeKeyID, k2.id)

        let persistFailHarness = makeHarness()
        let persistTarget = EnvSyncTarget(
            filePath: try AbsoluteFilePath(tempDir.appendingPathComponent("persist-fail.env").path),
            variableName: try EnvVarName("PERSIST_KEY"),
            format: .dotenv
        )
        let persistPool = try await persistFailHarness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("persist-fail"),
                displayName: "Persist Fail",
                accessPolicy: .autoApprove,
                envSyncTargets: [persistTarget]
            )
        )
        _ = try await persistFailHarness.vault.addKey(
            poolID: persistPool.id,
            label: "P1",
            secret: try SecretMaterial("sk-persist-1-111122223333")
        )
        let p2 = try await persistFailHarness.vault.addKey(
            poolID: persistPool.id,
            label: "P2",
            secret: try SecretMaterial("sk-persist-2-444455556666")
        )
        _ = try await persistFailHarness.vault.manualRotate(poolID: persistPool.id, targetKeyID: p2.id)
        let statusBeforePersistFail = await persistFailHarness.vault.snapshot().pool(id: persistPool.id)?.envSyncTargets.first?.lastSyncStatus
        persistFailHarness.clock.advance(by: 10)
        persistFailHarness.stateStore.failNextSave = true
        _ = try await persistFailHarness.vault.retryEnvSync(poolID: persistPool.id)
        let statusAfterPersistFail = await persistFailHarness.vault.snapshot().pool(id: persistPool.id)?.envSyncTargets.first?.lastSyncStatus
        XCTAssertEqual(statusAfterPersistFail, statusBeforePersistFail)
        let eventsAfterPersistFail = try await persistFailHarness.vault.recentAuditEvents(limit: 5, poolID: persistPool.id)
        XCTAssertEqual(eventsAfterPersistFail.first?.action, .envSyncFailed)
        XCTAssertTrue(eventsAfterPersistFail.first?.detail?.hasPrefix("state_persist_failed:") == true)
    }

    func testRevokeSingleApprovalSessionLeavesOtherPIDOnSamePoolAuthorized() async throws {
        let clock = MutableClock()
        let confirmCounter = OperationRecorder()
        let gate = LocalAuthApprovalGate(
            clock: clock,
            biometricEnabled: false,
            confirmHandler: { request in
                confirmCounter.record("confirm:\(request.peer.pid)")
                return .approveForSession
            }
        )
        let harness = makeHarness(approvalGate: gate)
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("shared-pool"),
                displayName: "Shared Pool",
                accessPolicy: .requireApprovalPerSession(duration: .oneHour)
            )
        )
        _ = try await harness.vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-shared-session-111122223333")
        )

        let peerA = makePeer(pid: 101)
        let peerB = makePeer(pid: 202)
        _ = try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: .mcpAgent(peerA))
        _ = try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: .mcpAgent(peerB))
        XCTAssertEqual(confirmCounter.all(), ["confirm:101", "confirm:202"])

        let activeBefore = await harness.vault.activeApprovalSessions()
        XCTAssertEqual(activeBefore.count, 2)
        let sessionA = try XCTUnwrap(activeBefore.first { $0.grantKey.pid == 101 })
        let sessionB = try XCTUnwrap(activeBefore.first { $0.grantKey.pid == 202 })

        let removed = await harness.vault.revokeApprovalSession(id: sessionA.id)
        XCTAssertTrue(removed)

        let removedAgain = await harness.vault.revokeApprovalSession(id: sessionA.id)
        XCTAssertFalse(removedAgain)

        let activeAfter = await harness.vault.activeApprovalSessions()
        XCTAssertEqual(activeAfter.map(\.id), [sessionB.id])

        _ = try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: .mcpAgent(peerB))
        XCTAssertEqual(confirmCounter.all(), ["confirm:101", "confirm:202"])

        _ = try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: .mcpAgent(peerA))
        XCTAssertEqual(confirmCounter.all(), ["confirm:101", "confirm:202", "confirm:101"])

        let auditEvents = try await harness.vault.recentAuditEvents(limit: 10, poolID: pool.id)
        let revocationEvents = auditEvents.filter { $0.action == .approvalSessionsRevoked }
        XCTAssertEqual(revocationEvents.count, 1)
        XCTAssertEqual(revocationEvents.first?.detail, "session=\(sessionA.id.rawValue.uuidString)")
    }

    func testVaultCircuitBreakerTripsAuditsAllowsManualRotateAndResets() async throws {
        let harness = makeHarness()
        let breaker = try RotationCircuitBreakerPolicy(maxRotations: 2, windowSeconds: 60)
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("breaker-vault"),
                displayName: "Breaker Vault",
                accessPolicy: .autoApprove,
                circuitBreaker: breaker
            )
        )
        let k1 = try await harness.vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-cb-1-111122223333"))
        let k2 = try await harness.vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-cb-2-444455556666"))
        let k3 = try await harness.vault.addKey(poolID: pool.id, label: "K3", secret: try SecretMaterial("sk-cb-3-777788889999"))
        let k4 = try await harness.vault.addKey(poolID: pool.id, label: "K4", secret: try SecretMaterial("sk-cb-4-000011112222"))
        let caller = CallerIdentity.mcpAgent(makePeer())

        let r1 = try await harness.vault.reportQuotaExhausted(slug: pool.slug, keyID: k1.id, caller: caller)
        guard case .rotated(_, let lease1) = r1, lease1.keyID == k2.id else {
            return XCTFail("Expected rotation to k2")
        }
        harness.clock.advance(by: 5)
        let r2 = try await harness.vault.reportQuotaExhausted(slug: pool.slug, keyID: k2.id, caller: caller)
        guard case .rotated(_, let lease2) = r2, lease2.keyID == k3.id else {
            return XCTFail("Expected rotation to k3")
        }

        harness.clock.advance(by: 5)
        do {
            _ = try await harness.vault.reportQuotaExhausted(slug: pool.slug, keyID: k3.id, caller: caller)
            XCTFail("Expected rotationCircuitBreakerOpen")
        } catch {
            XCTAssertEqual(
                error,
                .rotationCircuitBreakerOpen(pool: pool.slug, retryAfterSeconds: 50, windowLimit: 2)
            )
        }

        let snapAfterTrip = await harness.vault.snapshot()
        let poolAfterTrip = try XCTUnwrap(snapAfterTrip.pool(id: pool.id))
        XCTAssertEqual(poolAfterTrip.activeKeyID, k3.id)
        XCTAssertEqual(poolAfterTrip.slots.first(where: { $0.id == k3.id })?.availability, .healthy)

        let eventsAfterTrip = try await harness.vault.recentAuditEvents(limit: 5, poolID: pool.id)
        XCTAssertEqual(eventsAfterTrip.first?.action, .quotaCircuitBreakerTripped)
        XCTAssertEqual(eventsAfterTrip.first?.outcome, .denied)

        let manualRotated = try await harness.vault.manualRotate(poolID: pool.id, targetKeyID: k4.id)
        XCTAssertEqual(manualRotated.activeKeyID, k4.id)

        let resetPool = try await harness.vault.resetCircuitBreaker(poolID: pool.id)
        XCTAssertEqual(resetPool.recentRotationTimestamps, [])

        let r3 = try await harness.vault.reportQuotaExhausted(slug: pool.slug, keyID: k4.id, caller: caller)
        guard case .rotated(let prev, let lease3) = r3 else {
            return XCTFail("Expected rotation after circuit breaker reset, got \(r3)")
        }
        XCTAssertEqual(prev, k4.id)
        XCTAssertEqual(lease3.keyID, k3.id)
    }

    func testReplaceKeySecretRollsBackKeychainOnStateSaveFailure() async throws {
        let harness = makeHarness()
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("replace-rollback"),
                displayName: "Replace Rollback",
                accessPolicy: .autoApprove
            )
        )
        let originalSecret = try SecretMaterial("sk-orig-111122223333")
        let key = try await harness.vault.addKey(poolID: pool.id, label: "Primary", secret: originalSecret)

        let replacementOne = try SecretMaterial("sk-new-999988887777")
        harness.stateStore.failNextSave = true
        do {
            _ = try await harness.vault.replaceKeySecret(
                poolID: pool.id,
                keyID: key.id,
                secret: replacementOne
            )
            XCTFail("Expected storageError when stateStore.save fails during replaceKeySecret")
        } catch {
            XCTAssertEqual(error, .storageError("injected state persistence failure"))
        }

        let restoredInKeychain = try harness.keychain.read(for: key.id)
        XCTAssertEqual(restoredInKeychain.exposeUTF8(), originalSecret.exposeUTF8())
        let slotAfterFail = await harness.vault.snapshot().pool(id: pool.id)?.slots.first(where: { $0.id == key.id })
        XCTAssertEqual(slotAfterFail?.fingerprint, key.fingerprint)

        let replacementTwo = try SecretMaterial("sk-new-when-missing-55556666")
        harness.keychain.removeExternally(key.id)
        harness.stateStore.failNextSave = true
        do {
            _ = try await harness.vault.replaceKeySecret(
                poolID: pool.id,
                keyID: key.id,
                secret: replacementTwo
            )
            XCTFail("Expected storageError when stateStore.save fails replacing missing key")
        } catch {
            XCTAssertEqual(error, .storageError("injected state persistence failure"))
        }
        XCTAssertFalse(harness.keychain.contains(key.id))
    }

    func testReplaceKeySecretDoesNotDeleteKeychainItemWhenPriorReadFailsWithOSStatus() async throws {
        let recorder = OperationRecorder()
        let harness = makeHarness(recorder: recorder)
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("replace-unreadable"),
                displayName: "Replace Unreadable",
                accessPolicy: .autoApprove
            )
        )
        let originalSecret = try SecretMaterial("sk-unreadable-orig-11112222")
        let key = try await harness.vault.addKey(poolID: pool.id, label: "Primary", secret: originalSecret)

        let replacement = try SecretMaterial("sk-unreadable-new-33334444")
        harness.keychain.failNextRead(for: key.id, with: .osStatus(-25308, operation: "SecItemCopyMatching"))
        harness.stateStore.failNextSave = true
        do {
            _ = try await harness.vault.replaceKeySecret(
                poolID: pool.id,
                keyID: key.id,
                secret: replacement
            )
            XCTFail("Expected storageError when stateStore.save fails during replaceKeySecret")
        } catch {
            XCTAssertEqual(error, .storageError("injected state persistence failure"))
        }

        XCTAssertTrue(harness.keychain.contains(key.id))
        XCTAssertFalse(recorder.all().contains("keychain.delete"))
        let storedAfterOSStatus = try harness.keychain.read(for: key.id)
        XCTAssertEqual(storedAfterOSStatus.exposeUTF8(), replacement.exposeUTF8())

        let secondReplacement = try SecretMaterial("sk-unreadable-enc-55556666")
        harness.keychain.failNextRead(for: key.id, with: .invalidEncoding)
        harness.stateStore.failNextSave = true
        do {
            _ = try await harness.vault.replaceKeySecret(
                poolID: pool.id,
                keyID: key.id,
                secret: secondReplacement
            )
            XCTFail("Expected storageError when stateStore.save fails with invalidEncoding prior read")
        } catch {
            XCTAssertEqual(error, .storageError("injected state persistence failure"))
        }

        XCTAssertTrue(harness.keychain.contains(key.id))
        XCTAssertFalse(recorder.all().contains("keychain.delete"))
    }

    func testAtomicJSONStateStoreWrites0600BackupContainingPreviousSnapshot() throws {
        let statePath = try AbsoluteFilePath(tempDir.appendingPathComponent("vault-state.json").path)
        let backupPath = try AbsoluteFilePath(statePath.rawValue + ".bak")
        let store = AtomicJSONStateStore(filePath: statePath)
        let now = Date(timeIntervalSince1970: 1_700_000_000)

        let pool1 = SecretPool(
            slug: try PoolSlug("first-snap"),
            displayName: "First Snapshot",
            accessPolicy: .autoApprove,
            createdAt: now,
            updatedAt: now
        )
        try store.save([pool1])
        XCTAssertFalse(FileManager.default.fileExists(atPath: backupPath.rawValue))

        let pool2 = SecretPool(
            slug: try PoolSlug("second-snap"),
            displayName: "Second Snapshot",
            accessPolicy: .autoApprove,
            createdAt: now,
            updatedAt: now
        )
        try store.save([pool1, pool2])

        var st = stat()
        XCTAssertEqual(lstat(backupPath.rawValue, &st), 0)
        XCTAssertEqual(st.st_mode & S_IFMT, S_IFREG)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)

        let backupStore = AtomicJSONStateStore(filePath: backupPath)
        let backedUpPools = try backupStore.load()
        XCTAssertEqual(backedUpPools.map(\.slug), [pool1.slug])

        let currentPools = try store.load()
        XCTAssertEqual(currentPools.map(\.slug), [pool1.slug, pool2.slug])
    }

    func testVaultPathsCanonicalizesParentSymlinksWhileRefusingLeafSymlink() throws {
        let uniqueName = "sv-paths-\(UUID().uuidString.lowercased().prefix(8))"
        let tmpPath = URL(fileURLWithPath: "/tmp/\(uniqueName)/app", isDirectory: true)
        let privateTmpPath = URL(fileURLWithPath: "/private/tmp/\(uniqueName)/app", isDirectory: true)
        defer {
            try? FileManager.default.removeItem(atPath: "/private/tmp/\(uniqueName)")
        }

        let resolvedUnpreparedA = try VaultPaths.resolve(appSupportDirectory: tmpPath, prepareDirectories: false)
        let resolvedUnpreparedB = try VaultPaths.resolve(appSupportDirectory: privateTmpPath, prepareDirectories: false)
        XCTAssertEqual(resolvedUnpreparedA.appSupportDirectory.path, resolvedUnpreparedB.appSupportDirectory.path)
        XCTAssertTrue(resolvedUnpreparedA.appSupportDirectory.path.hasPrefix("/private/tmp/"))

        let resolvedPreparedA = try VaultPaths.resolve(appSupportDirectory: tmpPath, prepareDirectories: true)
        let resolvedPreparedB = try VaultPaths.resolve(appSupportDirectory: privateTmpPath, prepareDirectories: true)
        XCTAssertEqual(resolvedPreparedA.appSupportDirectory.path, resolvedPreparedB.appSupportDirectory.path)

        let realParent = tempDir.appendingPathComponent("real-parent", isDirectory: true)
        try FileManager.default.createDirectory(at: realParent, withIntermediateDirectories: true)
        let symlinkParent = tempDir.appendingPathComponent("sym-parent")
        XCTAssertEqual(symlink(realParent.path, symlinkParent.path), 0)

        let viaSymlinkParent = try VaultPaths.resolve(
            appSupportDirectory: symlinkParent.appendingPathComponent("vault-dir", isDirectory: true),
            prepareDirectories: true
        )
        let viaRealParent = try VaultPaths.resolve(
            appSupportDirectory: realParent.appendingPathComponent("vault-dir", isDirectory: true),
            prepareDirectories: true
        )
        XCTAssertEqual(viaSymlinkParent.appSupportDirectory.path, viaRealParent.appSupportDirectory.path)

        let decoyLeaf = tempDir.appendingPathComponent("decoy-leaf", isDirectory: true)
        try FileManager.default.createDirectory(at: decoyLeaf, withIntermediateDirectories: true)
        let symlinkLeaf = realParent.appendingPathComponent("leaf-symlink")
        XCTAssertEqual(symlink(decoyLeaf.path, symlinkLeaf.path), 0)

        XCTAssertThrowsError(
            try VaultPaths.resolve(
                appSupportDirectory: symlinkParent.appendingPathComponent("leaf-symlink", isDirectory: true),
                prepareDirectories: true
            )
        ) { error in
            guard case .storageError(let message) = error as? VaultError else {
                XCTFail("Expected .storageError for leaf symlink, got \(error)")
                return
            }
            XCTAssertTrue(message.contains("symlink"))
        }
    }

    func testMakeScreenLockObserverInvokesOnLockCallbackAndRevokesSessions() async throws {
        let clock = MutableClock()
        let gate = LocalAuthApprovalGate(
            clock: clock,
            biometricEnabled: false,
            confirmHandler: { _ in .approveForSession }
        )
        let harness = makeHarness(approvalGate: gate)
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("lock-cb-pool"),
                displayName: "Lock Callback Pool",
                accessPolicy: .requireApprovalPerSession(duration: .oneHour)
            )
        )
        _ = try await harness.vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-lock-cb-111122223333")
        )
        _ = try await harness.vault.fetchActiveSecret(slug: pool.slug, caller: .mcpAgent(makePeer(pid: 808)))
        let before = await harness.vault.activeApprovalSessions()
        XCTAssertEqual(before.count, 1)

        let lockRecorder = OperationRecorder()
        let observer = harness.vault.makeScreenLockObserver(
            observeDistributedScreenLock: false,
            onLock: {
                lockRecorder.record("onLock")
            }
        )
        defer { observer.stop() }

        observer.triggerLock()
        XCTAssertEqual(lockRecorder.all(), ["onLock"])

        let deadline = ContinuousClock.now + .seconds(2)
        while ContinuousClock.now < deadline {
            if await harness.vault.activeApprovalSessions().isEmpty {
                break
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        let after = await harness.vault.activeApprovalSessions()
        XCTAssertTrue(after.isEmpty)
    }

    func testDescribeKeychainStatusTranslatesCommonErrorsAndFallsBack() {
        let locked = Vault.describeKeychainStatus(-25308)
        XCTAssertTrue(locked.contains("Login Keychain is locked"))
        XCTAssertTrue(locked.contains("Keychain Access"))

        let canceled = Vault.describeKeychainStatus(-128)
        XCTAssertTrue(canceled.lowercased().contains("canceled"))

        let authFailed = Vault.describeKeychainStatus(-25293)
        XCTAssertTrue(authFailed.lowercased().contains("authentication failed"))

        let fallback = Vault.describeKeychainStatus(-25300)
        XCTAssertTrue(fallback.contains("-25300"))
    }

    func testRevealAndCopyRequireHumanAuthenticationAndAuditDeniedAttempts() async throws {
        let gate = ControllableApprovalGate(humanAuthEnabled: true)
        let harness = makeHarness(approvalGate: gate)
        XCTAssertTrue(harness.vault.requiresHumanAuthenticationForReveal)

        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("reveal-auth-pool"),
                displayName: "OpenCode Pool",
                accessPolicy: .autoApprove
            )
        )
        let slot = try await harness.vault.addKey(
            poolID: pool.id,
            label: "Primary Key",
            secret: try SecretMaterial("sk-auth-protected-111122223333")
        )

        // 1. Denied by user -> throws .approvalDenied(.userRejected), logs denied audit, never reveals.
        await gate.setNextHumanAuthResult(.denied(.userRejected))
        do {
            _ = try await harness.vault.revealSecret(poolID: pool.id, keyID: slot.id, purpose: .reveal)
            XCTFail("Expected .approvalDenied(.userRejected)")
        } catch {
            XCTAssertEqual(error, .approvalDenied(.userRejected))
        }

        // 2. Authentication unavailable on copy -> throws .approvalDenied(.authenticationUnavailable), logs denied audit.
        await gate.setNextHumanAuthResult(.denied(.authenticationUnavailable("Biometrics unavailable")))
        do {
            _ = try await harness.vault.revealSecret(poolID: pool.id, keyID: slot.id, purpose: .copy)
            XCTFail("Expected .approvalDenied(.authenticationUnavailable)")
        } catch {
            XCTAssertEqual(error, .approvalDenied(.authenticationUnavailable("Biometrics unavailable")))
        }

        // 3. Authenticated reveal and copy succeed with purpose-specific prompt reasons.
        await gate.setNextHumanAuthResult(.authenticated)
        let revealed = try await harness.vault.revealSecret(poolID: pool.id, keyID: slot.id, purpose: .reveal)
        XCTAssertEqual(revealed.exposeUTF8(), "sk-auth-protected-111122223333")

        let copied = try await harness.vault.revealSecret(poolID: pool.id, keyID: slot.id, purpose: .copy)
        XCTAssertEqual(copied.exposeUTF8(), "sk-auth-protected-111122223333")

        let reasons = await gate.recordedHumanReasons
        XCTAssertEqual(reasons.count, 4)
        XCTAssertEqual(reasons[0], "reveal the secret for 'Primary Key' in 'OpenCode Pool'")
        XCTAssertEqual(reasons[1], "copy the secret for 'Primary Key' in 'OpenCode Pool'")
        XCTAssertEqual(reasons[2], "reveal the secret for 'Primary Key' in 'OpenCode Pool'")
        XCTAssertEqual(reasons[3], "copy the secret for 'Primary Key' in 'OpenCode Pool'")

        let events = try await harness.vault.recentAuditEvents(poolID: pool.id)
            .filter { $0.action == .secretRevealedInApp }
        XCTAssertEqual(events.count, 4)
        let outcomes = events.map { ($0.outcome, $0.detail) }
        XCTAssertEqual(outcomes[0].0, .succeeded)
        XCTAssertEqual(outcomes[0].1, "copy")
        XCTAssertEqual(outcomes[1].0, .succeeded)
        XCTAssertEqual(outcomes[1].1, "reveal")
        XCTAssertEqual(outcomes[2].0, .denied)
        XCTAssertEqual(outcomes[2].1, "copy_auth_unavailable")
        XCTAssertEqual(outcomes[3].0, .denied)
        XCTAssertEqual(outcomes[3].1, "reveal_auth_rejected")
    }

    func testRevealSecretThrowsKeyNotFoundIfKeyDeletedDuringAuthentication() async throws {
        let gate = ControllableApprovalGate(humanAuthEnabled: true)
        let harness = makeHarness(approvalGate: gate)
        let pool = try await harness.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("reveal-delete-race"),
                displayName: "Race Pool",
                accessPolicy: .autoApprove
            )
        )
        let slot = try await harness.vault.addKey(
            poolID: pool.id,
            label: "Ephemeral",
            secret: try SecretMaterial("sk-ephemeral-111122223333")
        )

        await gate.enableSuspendOnNextHumanAuth()
        let revealTask = Task {
            try await harness.vault.revealSecret(poolID: pool.id, keyID: slot.id, purpose: .reveal)
        }
        await gate.waitUntilHumanAuthSuspends()

        try await harness.vault.deleteKey(poolID: pool.id, keyID: slot.id)
        await gate.resumeSuspendedHumanAuth(with: .authenticated)

        do {
            _ = try await revealTask.value
            XCTFail("Expected .keyNotFound after concurrent key deletion")
        } catch let error as VaultError {
            XCTAssertEqual(error, .keyNotFound(slot.id))
        }
    }
}
