import AppKit
import Darwin
import Foundation
import XCTest
@testable import SecretVaultApp
@testable import VaultCore
import VaultDomain
import VaultMCP

@MainActor
private final class InMemoryPasteboardDriver: PasteboardDriver {
    private(set) var changeCount: Int = 10
    private(set) var availableTypes: [NSPasteboard.PasteboardType] = []
    private var storedString: String?

    func writeConcealedString(_ value: String) -> Int {
        changeCount += 1
        storedString = value
        availableTypes = [.string, ClipboardGuard.transientType, ClipboardGuard.concealedType]
        return changeCount
    }

    func writePlainString(_ value: String) -> Int {
        changeCount += 1
        storedString = value
        availableTypes = [.string]
        return changeCount
    }

    func readString() -> String? {
        storedString
    }

    func clearContents() -> Int {
        changeCount += 1
        storedString = nil
        availableTypes = []
        return changeCount
    }

    func simulateExternalUserCopy(_ value: String) {
        _ = writePlainString(value)
    }
}

private final class MutableClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date
    private var reads = 0

    init(_ initial: Date = Date()) {
        self.current = initial
    }

    func now() -> Date {
        lock.lock()
        reads += 1
        let value = current
        lock.unlock()
        return value
    }

    var readCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return reads
    }

    func advance(by seconds: TimeInterval) {
        lock.lock()
        current = current.addingTimeInterval(seconds)
        lock.unlock()
    }
}

private final class MockLoginItemManager: LoginItemManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var storedStatus: LoginItemStatus
    var nextStatusOnEnable: LoginItemStatus = .enabled
    var nextStatusOnDisable: LoginItemStatus = .notRegistered
    var nextError: Error?
    private(set) var setEnabledCalls: [Bool] = []
    private(set) var openSettingsCallCount = 0

    init(initialStatus: LoginItemStatus = .notRegistered) {
        self.storedStatus = initialStatus
    }

    func setStatus(_ status: LoginItemStatus) {
        lock.lock()
        storedStatus = status
        lock.unlock()
    }

    func currentStatus() -> LoginItemStatus {
        lock.lock()
        defer { lock.unlock() }
        return storedStatus
    }

    func setEnabled(_ enabled: Bool) throws {
        lock.lock()
        setEnabledCalls.append(enabled)
        let error = nextError
        nextError = nil
        if error == nil {
            storedStatus = enabled ? nextStatusOnEnable : nextStatusOnDisable
        }
        lock.unlock()
        if let error {
            throw error
        }
    }

    func openSystemSettings() {
        lock.lock()
        openSettingsCallCount += 1
        lock.unlock()
    }
}

#if DEBUG
@MainActor
private final class StubDriverHostDelegate: TestDriverHostDelegate {
    func driverMainWindowIsVisible() -> Bool { false }
    func driverEnsureMainWindow() -> NSWindow? { nil }
    func driverOpenMainWindow() {}
    func driverRequestQuit() {}
}
#endif

@MainActor
final class VaultAppModelTests: XCTestCase {
    private func makeIsolatedVault() async throws -> (vault: Vault, cleanup: () -> Void) {
        let runID = UUID().uuidString.lowercased()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("secret-vault-app-tests-\(runID)", isDirectory: true)
        let serviceName = "com.choguun.osx-secret-vault-mcp.apptest.\(runID)"

        let vault = try await Vault.live(
            appSupportDirectory: tempDir,
            keychainService: serviceName,
            biometricEnabled: false
        )

        let cleanup: () -> Void = {
            try? LoginKeychainStore(serviceName: serviceName).deleteAllForService()
            try? FileManager.default.removeItem(at: tempDir)
        }
        return (vault, cleanup)
    }

    private func makeBridgePath() throws -> AbsoluteFilePath {
        try AbsoluteFilePath("/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp")
    }

    func testRunFormatsVaultErrorsAndClearsOnNextSuccess() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver())
        )
        defer { model.stopObserving() }

        let slug = try PoolSlug("openai-dev")
        let firstOK = await model.run { vault in
            _ = try await vault.createPool(
                CreatePoolInput(slug: slug, displayName: "OpenAI Dev", accessPolicy: .autoApprove)
            )
        }
        XCTAssertTrue(firstOK)
        XCTAssertFalse(model.isBusy)
        XCTAssertNil(model.bannerError)
        XCTAssertEqual(model.snapshot.pools.count, 1)

        let duplicateOK = await model.run { vault in
            _ = try await vault.createPool(
                CreatePoolInput(slug: slug, displayName: "OpenAI Duplicate", accessPolicy: .autoApprove)
            )
        }
        XCTAssertFalse(duplicateOK)
        XCTAssertFalse(model.isBusy)
        XCTAssertEqual(model.bannerError, "Pool slug 'openai-dev' is already in use.")

        let emptyRotateOK = await model.run { vault in
            let poolID = try XCTUnwrap(model.snapshot.pools.first?.id)
            _ = try await vault.manualRotate(poolID: poolID)
        }
        XCTAssertFalse(emptyRotateOK)
        XCTAssertEqual(model.bannerError, "Pool 'openai-dev' has no API keys.")

        let addKeyOK = await model.run { vault in
            let poolID = try XCTUnwrap(model.snapshot.pools.first?.id)
            _ = try await vault.addKey(
                poolID: poolID,
                label: "Primary",
                secret: try SecretMaterial("sk-app-model-test-111122223333")
            )
        }
        XCTAssertTrue(addKeyOK)
        XCTAssertNil(model.bannerError)
        XCTAssertEqual(model.snapshot.pools.first?.slots.count, 1)
    }

    func testConditionalCooldownTickerStartsOnCooldownAndStopsWhenExpiredOrReset() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let clock = MutableClock(Date())
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
            cooldownTickInterval: .milliseconds(30),
            clock: { clock.now() }
        )
        model.startObserving()
        defer { model.stopObserving() }

        let slug = try PoolSlug("ticker-pool")
        var createdPoolID: PoolID?
        var firstKeyID: KeyID?

        let setupOK = await model.run { vault in
            let pool = try await vault.createPool(
                CreatePoolInput(
                    slug: slug,
                    displayName: "Ticker Pool",
                    accessPolicy: .autoApprove,
                    cooldownPolicy: CooldownPolicy(baseCooldown: try CooldownDuration(seconds: 10))
                )
            )
            createdPoolID = pool.id
            let k1 = try await vault.addKey(
                poolID: pool.id,
                label: "Key 1",
                secret: try SecretMaterial("sk-ticker-key-one-111122223333")
            )
            _ = try await vault.addKey(
                poolID: pool.id,
                label: "Key 2",
                secret: try SecretMaterial("sk-ticker-key-two-444455556666")
            )
            firstKeyID = k1.id
        }
        XCTAssertTrue(setupOK)
        XCTAssertFalse(model.isCooldownTickerRunning)

        let poolID = try XCTUnwrap(createdPoolID)
        let key1 = try XCTUnwrap(firstKeyID)

        _ = try await vault.reportQuotaExhausted(
            slug: slug,
            keyID: key1,
            retryAfter: try CooldownDuration(seconds: 10),
            reason: .rateLimit429,
            caller: .humanApp
        )
        await model.refreshFromVault()
        XCTAssertTrue(model.isCooldownTickerRunning)

        clock.advance(by: 15)
        try await Task.sleep(for: .milliseconds(120))
        XCTAssertFalse(model.isCooldownTickerRunning)

        let resetOK = await model.run { vault in
            _ = try await vault.resetCooldown(poolID: poolID, keyID: key1)
        }
        XCTAssertTrue(resetOK)
        XCTAssertFalse(model.isCooldownTickerRunning)
    }

    func testRevealAutoWipesAfterTTLAndClearsOnDeleteReplaceOrResignActive() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let center = NotificationCenter()
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
            revealTTLSeconds: 0.15,
            notificationCenter: center
        )
        defer { model.stopObserving() }

        let slug = try PoolSlug("reveal-pool")
        var poolID: PoolID?
        var keyID: KeyID?

        let setupOK = await model.run { vault in
            let pool = try await vault.createPool(
                CreatePoolInput(slug: slug, displayName: "Reveal Pool", accessPolicy: .autoApprove)
            )
            poolID = pool.id
            let slot = try await vault.addKey(
                poolID: pool.id,
                label: "Primary",
                secret: try SecretMaterial("sk-reveal-initial-111122223333")
            )
            keyID = slot.id
        }
        XCTAssertTrue(setupOK)

        let targetPoolID = try XCTUnwrap(poolID)
        let targetKeyID = try XCTUnwrap(keyID)

        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertEqual(model.revealedSecret?.exposedValue, "sk-reveal-initial-111122223333")

        try await Task.sleep(for: .milliseconds(250))
        XCTAssertNil(model.revealedSecret)

        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertNotNil(model.revealedSecret)
        center.post(name: NSApplication.didResignActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertNil(model.revealedSecret)

        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertNil(model.revealedSecret)

        center.post(name: NSApplication.didBecomeActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(30))

        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertNotNil(model.revealedSecret)

        let mainWindow = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 400, height: 300),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        mainWindow.title = "Secret Vault"
        model.attachMainWindow(mainWindow)

        let unrelatedWindow = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 200, height: 200),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        center.post(name: NSWindow.willCloseNotification, object: unrelatedWindow)
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertNotNil(model.revealedSecret)

        center.post(name: NSWindow.willCloseNotification, object: mainWindow)
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertNil(model.revealedSecret)

        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertNotNil(model.revealedSecret)
        let replaceOK = await model.run { vault in
            _ = try await vault.replaceKeySecret(
                poolID: targetPoolID,
                keyID: targetKeyID,
                secret: try SecretMaterial("sk-reveal-replaced-999988887777")
            )
        }
        XCTAssertTrue(replaceOK)
        XCTAssertNil(model.revealedSecret)

        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertEqual(model.revealedSecret?.exposedValue, "sk-reveal-replaced-999988887777")
        let deleteOK = await model.run { vault in
            try await vault.deleteKey(poolID: targetPoolID, keyID: targetKeyID)
        }
        XCTAssertTrue(deleteOK)
        XCTAssertNil(model.revealedSecret)
    }

    func testHideOrResignDuringInFlightRevealDoesNotResurrectSecret() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let center = NotificationCenter()
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
            revealTTLSeconds: 5,
            notificationCenter: center
        )
        defer { model.stopObserving() }

        var poolID: PoolID?
        var keyID: KeyID?
        let setupOK = await model.run { vault in
            let pool = try await vault.createPool(
                CreatePoolInput(slug: try PoolSlug("race-reveal"), displayName: "Race Reveal", accessPolicy: .autoApprove)
            )
            poolID = pool.id
            let slot = try await vault.addKey(
                poolID: pool.id,
                label: "Primary",
                secret: try SecretMaterial("sk-race-reveal-111122223333")
            )
            keyID = slot.id
        }
        XCTAssertTrue(setupOK)

        let targetPoolID = try XCTUnwrap(poolID)
        let targetKeyID = try XCTUnwrap(keyID)

        let hideRaceTask = Task {
            await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        }
        await Task.yield()
        XCTAssertTrue(model.isBusy)
        XCTAssertNil(model.revealedSecret)
        model.hideRevealedSecret()
        await hideRaceTask.value
        XCTAssertNil(model.revealedSecret)

        let resignRaceTask = Task {
            await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        }
        await Task.yield()
        XCTAssertTrue(model.isBusy)
        XCTAssertNil(model.revealedSecret)
        center.post(name: NSApplication.didResignActiveNotification, object: nil)
        await resignRaceTask.value
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertNil(model.revealedSecret)

        center.post(name: NSApplication.didBecomeActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(30))
        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertEqual(model.revealedSecret?.exposedValue, "sk-race-reveal-111122223333")
    }

    func testEditingRevealedKeyLabelOrCollidingFingerprintReplaceClearsReveal() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
            revealTTLSeconds: 5
        )
        defer { model.stopObserving() }

        var poolID: PoolID?
        var keyID: KeyID?
        let initialSecret = try SecretMaterial("sk-collide-AAAA-1111-zzzz")
        let replacementSecret = try SecretMaterial("sk-collide-BBBB-9999-zzzz")
        XCTAssertEqual(
            KeyFingerprint.derive(from: initialSecret),
            KeyFingerprint.derive(from: replacementSecret)
        )

        let setupOK = await model.run { vault in
            let pool = try await vault.createPool(
                CreatePoolInput(slug: try PoolSlug("collide-pool"), displayName: "Collide Pool", accessPolicy: .autoApprove)
            )
            poolID = pool.id
            let slot = try await vault.addKey(
                poolID: pool.id,
                label: "Original Label",
                secret: initialSecret
            )
            keyID = slot.id
        }
        XCTAssertTrue(setupOK)

        let targetPoolID = try XCTUnwrap(poolID)
        let targetKeyID = try XCTUnwrap(keyID)

        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertEqual(model.revealedSecret?.exposedValue, "sk-collide-AAAA-1111-zzzz")

        let labelOK = await model.run { vault in
            _ = try await vault.updateKeyLabel(poolID: targetPoolID, keyID: targetKeyID, label: "Renamed Label")
        }
        XCTAssertTrue(labelOK)
        XCTAssertNil(model.revealedSecret)

        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertEqual(model.revealedSecret?.exposedValue, "sk-collide-AAAA-1111-zzzz")

        let replaceOK = await model.run { vault in
            _ = try await vault.replaceKeySecret(
                poolID: targetPoolID,
                keyID: targetKeyID,
                secret: replacementSecret,
                resetAvailability: false
            )
        }
        XCTAssertTrue(replaceOK)
        XCTAssertNil(model.revealedSecret)
    }

    func testRapidCooldownResetAndRecoolKeepsSingleRunningTicker() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let clock = MutableClock(Date())
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
            cooldownTickInterval: .milliseconds(40),
            clock: { clock.now() }
        )
        defer { model.stopObserving() }

        let slug = try PoolSlug("rapid-ticker")
        var poolID: PoolID?
        var key1: KeyID?

        let setupOK = await model.run { vault in
            let pool = try await vault.createPool(
                CreatePoolInput(
                    slug: slug,
                    displayName: "Rapid Ticker",
                    accessPolicy: .autoApprove,
                    cooldownPolicy: CooldownPolicy(baseCooldown: try CooldownDuration(seconds: 20))
                )
            )
            poolID = pool.id
            let k1 = try await vault.addKey(
                poolID: pool.id,
                label: "Key 1",
                secret: try SecretMaterial("sk-rapid-one-111122223333")
            )
            _ = try await vault.addKey(
                poolID: pool.id,
                label: "Key 2",
                secret: try SecretMaterial("sk-rapid-two-444455556666")
            )
            key1 = k1.id
        }
        XCTAssertTrue(setupOK)

        let targetPoolID = try XCTUnwrap(poolID)
        _ = try XCTUnwrap(key1)

        for _ in 0..<5 {
            let activeBeforeFirstCool = try XCTUnwrap(model.snapshot.pool(id: targetPoolID)?.activeKeyID)
            _ = try await vault.reportQuotaExhausted(
                slug: slug,
                keyID: activeBeforeFirstCool,
                retryAfter: try CooldownDuration(seconds: 20),
                reason: .rateLimit429,
                caller: .humanApp
            )
            await model.refreshFromVault()
            XCTAssertTrue(model.isCooldownTickerRunning)

            _ = try await vault.resetCooldown(poolID: targetPoolID, keyID: activeBeforeFirstCool)
            await model.refreshFromVault()
            XCTAssertFalse(model.isCooldownTickerRunning)

            let activeBeforeRecool = try XCTUnwrap(model.snapshot.pool(id: targetPoolID)?.activeKeyID)
            _ = try await vault.reportQuotaExhausted(
                slug: slug,
                keyID: activeBeforeRecool,
                retryAfter: try CooldownDuration(seconds: 20),
                reason: .rateLimit429,
                caller: .humanApp
            )
            await model.refreshFromVault()
            XCTAssertTrue(model.isCooldownTickerRunning)

            _ = try await vault.resetCooldown(poolID: targetPoolID, keyID: activeBeforeRecool)
            await model.refreshFromVault()
            XCTAssertFalse(model.isCooldownTickerRunning)
        }

        let finalActive = try XCTUnwrap(model.snapshot.pool(id: targetPoolID)?.activeKeyID)
        _ = try await vault.reportQuotaExhausted(
            slug: slug,
            keyID: finalActive,
            retryAfter: try CooldownDuration(seconds: 20),
            reason: .rateLimit429,
            caller: .humanApp
        )
        await model.refreshFromVault()
        XCTAssertTrue(model.isCooldownTickerRunning)

        let readsBefore = clock.readCount
        try await Task.sleep(for: .milliseconds(220))
        let readsDelta = clock.readCount - readsBefore

        XCTAssertTrue(model.isCooldownTickerRunning)
        XCTAssertGreaterThanOrEqual(readsDelta, 2)
        XCTAssertLessThanOrEqual(readsDelta, 10)

        clock.advance(by: 30)
        try await Task.sleep(for: .milliseconds(120))
        XCTAssertFalse(model.isCooldownTickerRunning)

        let settledReads = clock.readCount
        try await Task.sleep(for: .milliseconds(120))
        XCTAssertEqual(clock.readCount, settledReads)
    }

    func testStartStopObservingSymmetryAndCleanDeinit() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let center = NotificationCenter()
        let bridgePath = try makeBridgePath()

        weak var weakModel: VaultAppModel?
        do {
            let model = VaultAppModel(
                vault: vault,
                bridgePath: bridgePath,
                clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
                revealTTLSeconds: 5,
                notificationCenter: center
            )
            weakModel = model

            var poolID: PoolID?
            var keyID: KeyID?
            let ok = await model.run { vault in
                let pool = try await vault.createPool(
                    CreatePoolInput(slug: try PoolSlug("sym-pool"), displayName: "Symmetry", accessPolicy: .autoApprove)
                )
                poolID = pool.id
                let slot = try await vault.addKey(
                    poolID: pool.id,
                    label: "Primary",
                    secret: try SecretMaterial("sk-sym-key-111122223333")
                )
                keyID = slot.id
            }
            XCTAssertTrue(ok)

            model.startObserving()
            model.stopObserving()
            model.startObserving()

            let targetPoolID = try XCTUnwrap(poolID)
            let targetKeyID = try XCTUnwrap(keyID)
            await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
            XCTAssertNotNil(model.revealedSecret)

            center.post(name: NSApplication.didResignActiveNotification, object: nil)
            try await Task.sleep(for: .milliseconds(30))
            XCTAssertNil(model.revealedSecret)
        }

        await Task.yield()
        XCTAssertNil(weakModel)
    }

    func testOverlappingRunCallsMaintainBusyCounterAndRunReturningErrorIsolatesBanner() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver())
        )
        defer { model.stopObserving() }

        let firstTask = Task {
            await model.run { _ in
                try await Task.sleep(for: .milliseconds(140))
            }
        }
        let secondTask = Task {
            await model.run { _ in
                try await Task.sleep(for: .milliseconds(40))
            }
        }

        try await Task.sleep(for: .milliseconds(15))
        XCTAssertTrue(model.isBusy)

        _ = await secondTask.value
        XCTAssertTrue(model.isBusy)

        _ = await firstTask.value
        XCTAssertFalse(model.isBusy)

        let duplicateSlug = try PoolSlug("banner-isolation")
        let created = await model.run { vault in
            _ = try await vault.createPool(
                CreatePoolInput(slug: duplicateSlug, displayName: "One", accessPolicy: .autoApprove)
            )
        }
        XCTAssertTrue(created)
        XCTAssertNil(model.bannerError)

        let localError = await model.runReturningError { vault in
            _ = try await vault.createPool(
                CreatePoolInput(slug: duplicateSlug, displayName: "Two", accessPolicy: .autoApprove)
            )
        }
        XCTAssertEqual(localError, "Pool slug 'banner-isolation' is already in use.")
        XCTAssertNil(model.bannerError)
    }

    func testPoolEditorResolvedCooldownPolicyPreservesCustomFields() throws {
        let custom = try CooldownPolicy(
            baseSeconds: 120,
            maxBackoffSeconds: 7200,
            minClampSeconds: 25,
            maxClampSeconds: 172_800,
            strikeDecaySeconds: 1800
        )

        let unchanged = try PoolEditorSheet.resolvedCooldownPolicy(
            selectedBaseSeconds: 120,
            existingPolicy: custom
        )
        XCTAssertEqual(unchanged, custom)

        let updatedWithinMax = try PoolEditorSheet.resolvedCooldownPolicy(
            selectedBaseSeconds: 900,
            existingPolicy: custom
        )
        XCTAssertEqual(updatedWithinMax.baseSeconds, 900)
        XCTAssertEqual(updatedWithinMax.maxBackoffSeconds, 7200)
        XCTAssertEqual(updatedWithinMax.minClampSeconds, 25)
        XCTAssertEqual(updatedWithinMax.maxClampSeconds, 172_800)
        XCTAssertEqual(updatedWithinMax.strikeDecaySeconds, 1800)

        let updatedAboveMax = try PoolEditorSheet.resolvedCooldownPolicy(
            selectedBaseSeconds: 21_600,
            existingPolicy: custom
        )
        XCTAssertEqual(updatedAboveMax.baseSeconds, 21_600)
        XCTAssertEqual(updatedAboveMax.maxBackoffSeconds, 21_600)
        XCTAssertEqual(updatedAboveMax.minClampSeconds, 25)
        XCTAssertEqual(updatedAboveMax.maxClampSeconds, 172_800)
        XCTAssertEqual(updatedAboveMax.strikeDecaySeconds, 1800)
    }

    func testAppRuntimeShutdownBlocksRebootAndCleansSocketOnMidBootCancel() async throws {
        let runID = UUID().uuidString.lowercased()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("sv-rt-\(runID.prefix(8))", isDirectory: true)
        let socketPath = tempDir.appendingPathComponent("v.sock").path
        let serviceName = "com.choguun.osx-secret-vault-mcp.rt.\(runID)"
        defer {
            try? LoginKeychainStore(serviceName: serviceName).deleteAllForService()
            try? FileManager.default.removeItem(at: tempDir)
        }

        let options = LaunchOptions(
            appSupportDirectory: tempDir,
            keychainService: serviceName,
            socketPath: socketPath,
            background: true
        )

        let shutdownFirstRuntime = AppRuntime(options: options)
        await shutdownFirstRuntime.shutdown()
        shutdownFirstRuntime.startIfNeeded()
        try await Task.sleep(for: .milliseconds(80))
        XCTAssertNil(shutdownFirstRuntime.appModel)
        XCTAssertFalse(FileManager.default.fileExists(atPath: socketPath))

        let midBootRuntime = AppRuntime(options: options)
        midBootRuntime.startIfNeeded()
        await Task.yield()
        await midBootRuntime.shutdown()
        try await Task.sleep(for: .milliseconds(80))
        XCTAssertFalse(FileManager.default.fileExists(atPath: socketPath))

        midBootRuntime.startIfNeeded()
        try await Task.sleep(for: .milliseconds(80))
        XCTAssertFalse(FileManager.default.fileExists(atPath: socketPath))
    }

    func testClipboardGuardWritesConcealedTypesAndRespectsChangeCount() async throws {
        let driver = InMemoryPasteboardDriver()
        let guardObj = ClipboardGuard(driver: driver, clearAfterSeconds: 0.12)
        let secret = try SecretMaterial("sk-clipboard-secret-111122223333")

        guardObj.copySecret(secret)
        XCTAssertEqual(driver.readString(), "sk-clipboard-secret-111122223333")
        XCTAssertTrue(driver.availableTypes.contains(ClipboardGuard.transientType))
        XCTAssertTrue(driver.availableTypes.contains(ClipboardGuard.concealedType))
        XCTAssertTrue(guardObj.hasPasteboardStringValue())

        try await Task.sleep(for: .milliseconds(220))
        XCTAssertNil(driver.readString())
        XCTAssertFalse(guardObj.hasPasteboardStringValue())

        guardObj.copySecret(secret)
        XCTAssertEqual(driver.readString(), "sk-clipboard-secret-111122223333")
        driver.simulateExternalUserCopy("user-copied-note")

        try await Task.sleep(for: .milliseconds(220))
        XCTAssertEqual(driver.readString(), "user-copied-note")
        XCTAssertTrue(guardObj.hasPasteboardStringValue())

        guardObj.copySecret(secret)
        XCTAssertEqual(driver.readString(), "sk-clipboard-secret-111122223333")
        guardObj.clearNowIfOwned()
        XCTAssertNil(driver.readString())
        XCTAssertFalse(guardObj.hasPasteboardStringValue())

        guardObj.copySecret(secret)
        driver.simulateExternalUserCopy("keep-user-text")
        guardObj.clearNowIfOwned()
        XCTAssertEqual(driver.readString(), "keep-user-text")
    }

    func testSystemPasteboardDriverWritesConcealedTypesWithCurrentHostOnlyAndClears() throws {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }

        let driver = SystemPasteboardDriver(pasteboard: pasteboard)
        let beforeCount = driver.changeCount
        let writtenCount = driver.writeConcealedString("sk-isolated-pasteboard-11112222")

        XCTAssertGreaterThan(writtenCount, beforeCount)
        XCTAssertEqual(driver.changeCount, writtenCount)
        XCTAssertEqual(driver.readString(), "sk-isolated-pasteboard-11112222")
        XCTAssertTrue(driver.availableTypes.contains(.string))
        XCTAssertTrue(driver.availableTypes.contains(ClipboardGuard.transientType))
        XCTAssertTrue(driver.availableTypes.contains(ClipboardGuard.concealedType))

        let clearedCount = driver.clearContents()
        XCTAssertGreaterThan(clearedCount, writtenCount)
        XCTAssertNil(driver.readString())
    }

    func testScreenLockObserverWipesOwnedClipboardAndHidesRevealedSecretOnSessionResign() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let driver = InMemoryPasteboardDriver()
        let clipboardGuard = ClipboardGuard(driver: driver, clearAfterSeconds: 30)
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: clipboardGuard,
            revealTTLSeconds: 30
        )
        defer { model.stopObserving() }

        var poolID: PoolID?
        var keyID: KeyID?
        let ok = await model.run { vault in
            let pool = try await vault.createPool(
                CreatePoolInput(slug: try PoolSlug("lock-wipe"), displayName: "Lock Wipe", accessPolicy: .autoApprove)
            )
            poolID = pool.id
            let slot = try await vault.addKey(
                poolID: pool.id,
                label: "Primary",
                secret: try SecretMaterial("sk-lock-wipe-111122223333")
            )
            keyID = slot.id
        }
        XCTAssertTrue(ok)

        let targetPoolID = try XCTUnwrap(poolID)
        let targetKeyID = try XCTUnwrap(keyID)
        await model.copySecret(poolID: targetPoolID, keyID: targetKeyID)
        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertEqual(driver.readString(), "sk-lock-wipe-111122223333")
        XCTAssertNotNil(model.revealedSecret)

        let workspaceCenter = NotificationCenter()
        let lockObserver = vault.makeScreenLockObserver(
            observeDistributedScreenLock: false,
            onLock: { [weak model] in
                AppRuntime.performOnMainRunLoop {
                    model?.clipboardGuard.clearNowIfOwned()
                    model?.hideRevealedSecret()
                }
            }
        )
        lockObserver.observe(
            center: workspaceCenter,
            notificationNames: [NSWorkspace.sessionDidResignActiveNotification]
        )
        defer { lockObserver.stop() }

        workspaceCenter.post(name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
        let deadline = ContinuousClock.now + .seconds(2)
        while ContinuousClock.now < deadline && (driver.readString() != nil || model.revealedSecret != nil) {
            try await Task.sleep(for: .milliseconds(15))
        }
        XCTAssertNil(driver.readString())
        XCTAssertNil(model.revealedSecret)
    }

    func testBackupSheetWhitespacePassphraseAndReplaceAllConfirmation() throws {
        if case .invalid(let emptyMsg) = BackupSheet.validatePassphrase("   \t\n  ") {
            XCTAssertEqual(emptyMsg, "Passphrase cannot be empty.")
        } else {
            XCTFail("Expected whitespace-only passphrase rejection")
        }

        if case .invalid(let nullMsg) = BackupSheet.validatePassphrase("bad\0passphrase") {
            XCTAssertEqual(nullMsg, VaultAppModel.formatValidationError(.secretContainsNullByte))
        } else {
            XCTFail("Expected null-byte passphrase rejection")
        }

        if case .valid(let material) = BackupSheet.validatePassphrase("valid-passphrase-123") {
            XCTAssertEqual(material.exposeUTF8(), "valid-passphrase-123")
        } else {
            XCTFail("Expected valid passphrase acceptance")
        }

        XCTAssertTrue(BackupSheet.requiresDestructiveConfirmation(mode: .restore, restoreMode: .replaceAll))
        XCTAssertFalse(BackupSheet.requiresDestructiveConfirmation(mode: .restore, restoreMode: .merge))
        XCTAssertFalse(BackupSheet.requiresDestructiveConfirmation(mode: .export, restoreMode: .replaceAll))

        let message = BackupSheet.replaceAllConfirmationMessage(poolCount: 2, keyCount: 5)
        XCTAssertTrue(message.contains("2 existing pools"))
        XCTAssertTrue(message.contains("5 stored keys"))
    }

    func testAppRuntimeFailedBootReleasesLockAndRetryBootRecovers() async throws {
        let runID = UUID().uuidString.lowercased()
        let tempDir = URL(fileURLWithPath: "/tmp/sv-retry-\(runID.prefix(8))", isDirectory: true)
        let socketPath = tempDir.appendingPathComponent("run/v.sock").path
        let serviceName = "com.choguun.osx-secret-vault-mcp.retry.\(runID)"
        defer {
            try? LoginKeychainStore(serviceName: serviceName).deleteAllForService()
            try? FileManager.default.removeItem(at: tempDir)
        }

        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let corruptStateURL = tempDir.appendingPathComponent("vault-state.json")
        try Data("{corrupt-json".utf8).write(to: corruptStateURL)

        let options = LaunchOptions(
            appSupportDirectory: tempDir,
            keychainService: serviceName,
            socketPath: socketPath,
            background: true
        )
        let runtime = AppRuntime(options: options)
        runtime.startIfNeeded()

        let failDeadline = ContinuousClock.now + .seconds(3)
        while ContinuousClock.now < failDeadline && runtime.startupError == nil {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertNotNil(runtime.startupError)
        XCTAssertNil(runtime.appModel)

        let paths = try VaultPaths.resolve(appSupportDirectory: tempDir, prepareDirectories: false)
        let probeGuard = try SingleInstanceGuard.acquire(paths: paths)
        XCTAssertNotNil(probeGuard, "Failed performBoot() must release SingleInstanceGuard")
        probeGuard?.release()

        try FileManager.default.removeItem(at: corruptStateURL)
        runtime.retryBoot()

        let recoverDeadline = ContinuousClock.now + .seconds(5)
        while ContinuousClock.now < recoverDeadline && runtime.appModel == nil {
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertNil(runtime.startupError)
        XCTAssertNotNil(runtime.appModel)
        await runtime.shutdown()
    }

    func testLaunchOptionsDetectsLoginItemAppleEvent() {
        let loginEvent = NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass),
            eventID: AEEventID(kAEOpenApplication),
            targetDescriptor: nil,
            returnID: AEReturnID(kAutoGenerateReturnID),
            transactionID: AETransactionID(kAnyTransactionID)
        )
        loginEvent.setParam(
            NSAppleEventDescriptor(enumCode: DescType(keyAELaunchedAsLogInItem)),
            forKeyword: AEKeyword(keyAEPropData)
        )
        XCTAssertTrue(LaunchOptions.isLaunchedAsLoginItem(event: loginEvent))

        let normalEvent = NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass),
            eventID: AEEventID(kAEOpenApplication),
            targetDescriptor: nil,
            returnID: AEReturnID(kAutoGenerateReturnID),
            transactionID: AETransactionID(kAnyTransactionID)
        )
        XCTAssertFalse(LaunchOptions.isLaunchedAsLoginItem(event: normalEvent))

        let wrongClassEvent = NSAppleEventDescriptor(
            eventClass: AEEventClass(0x58585858),
            eventID: AEEventID(kAEOpenApplication),
            targetDescriptor: nil,
            returnID: AEReturnID(kAutoGenerateReturnID),
            transactionID: AETransactionID(kAnyTransactionID)
        )
        wrongClassEvent.setParam(
            NSAppleEventDescriptor(enumCode: DescType(keyAELaunchedAsLogInItem)),
            forKeyword: AEKeyword(keyAEPropData)
        )
        XCTAssertFalse(LaunchOptions.isLaunchedAsLoginItem(event: wrongClassEvent))
        XCTAssertFalse(LaunchOptions.isLaunchedAsLoginItem(event: nil))

        let parsed = LaunchOptions.parse(arguments: [], environment: [:], launchedAsLoginItem: true)
        XCTAssertTrue(parsed.background)
    }

    func testFormatErrorUsesHumanReadableKeychainStatusDescriptions() {
        let locked = VaultAppModel.formatError(.keychainError(status: -25308, operation: "SecItemCopyMatching"))
        XCTAssertTrue(locked.contains("Login Keychain is locked"))
        XCTAssertTrue(locked.contains("SecItemCopyMatching"))

        let canceled = VaultAppModel.formatError(.keychainError(status: -128, operation: "SecItemAdd"))
        XCTAssertTrue(canceled.lowercased().contains("canceled"))
    }

    func testIsModalOrApprovalActiveReflectsAllModalAndApprovalStates() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let coordinator = ApprovalCoordinator(promptTimeoutSeconds: 30, isTouchIDSimulated: true)
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
            approvalCoordinator: coordinator
        )
        defer { model.stopObserving() }

        XCTAssertFalse(model.isModalOrApprovalActive)

        model.isPresentingCreatePool = true
        XCTAssertTrue(model.isModalOrApprovalActive)
        model.isPresentingCreatePool = false
        XCTAssertFalse(model.isModalOrApprovalActive)

        model.activeBackupSheet = .export
        XCTAssertTrue(model.isModalOrApprovalActive)
        model.activeBackupSheet = .restore
        XCTAssertTrue(model.isModalOrApprovalActive)
        model.activeBackupSheet = nil
        XCTAssertFalse(model.isModalOrApprovalActive)

        model.pendingKeyReplacement = KeyReplacementTarget(poolID: PoolID(), keyID: KeyID())
        XCTAssertTrue(model.isModalOrApprovalActive)
        model.pendingKeyReplacement = nil
        XCTAssertFalse(model.isModalOrApprovalActive)

        model.setChildModalActive("poolDetail.editPool", isActive: false)
        XCTAssertFalse(model.isModalOrApprovalActive)

        model.setChildModalActive("poolDetail.editPool", isActive: true)
        model.setChildModalActive("poolDetail.editPool", isActive: true)
        XCTAssertTrue(model.isModalOrApprovalActive)
        model.setChildModalActive("poolDetail.editPool", isActive: false)
        XCTAssertFalse(model.isModalOrApprovalActive)

        model.setChildModalActive("poolDetail.addKey", isActive: true)
        model.setChildModalActive("reconciliationBanner.confirmOrphanCleanup", isActive: true)
        XCTAssertTrue(model.isModalOrApprovalActive)
        model.setChildModalActive("poolDetail.addKey", isActive: false)
        XCTAssertTrue(model.isModalOrApprovalActive)
        model.setChildModalActive("reconciliationBanner.confirmOrphanCleanup", isActive: false)
        XCTAssertFalse(model.isModalOrApprovalActive)

        let peer = AgentPeer(
            pid: 4242,
            executablePath: "/usr/local/bin/codex",
            displayName: "Codex",
            viaSelfRelay: true,
            uid: 501
        )
        let request = ApprovalConfirmationRequest(
            poolID: PoolID(),
            poolSlug: try PoolSlug("modal-guard"),
            poolDisplayName: "Modal Guard",
            policy: .requireApprovalEachTime,
            peer: peer,
            operationDescription: "Fetch active secret",
            requestedAt: Date()
        )
        let confirmTask = Task {
            await coordinator.requestConfirmation(request)
        }
        let deadline = ContinuousClock.now + .seconds(2)
        while ContinuousClock.now < deadline && coordinator.activePrompt == nil {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertNotNil(coordinator.activePrompt)
        XCTAssertTrue(model.isModalOrApprovalActive)

        XCTAssertTrue(coordinator.resolveActive(with: .deny(.userRejected)))
        let decision = await confirmTask.value
        XCTAssertEqual(decision, .deny(.userRejected))
        XCTAssertNil(coordinator.activePrompt)
        XCTAssertFalse(model.isModalOrApprovalActive)
    }

    func testMCPBridgeHealthCheckAndInstallLocationWarning() async throws {
        XCTAssertNotNil(VaultAppModel.installLocationWarning(bundlePath: "/Volumes/Secret Vault/SecretVault.app"))
        XCTAssertNotNil(
            VaultAppModel.installLocationWarning(
                bundlePath: "/private/var/folders/ab/cd/T/AppTranslocation/12345678/d/SecretVault.app"
            )
        )
        XCTAssertNotNil(VaultAppModel.installLocationWarning(bundlePath: "/Users/dev/repo/.build/SecretVault.app"))
        XCTAssertNil(VaultAppModel.installLocationWarning(bundlePath: "/Applications/SecretVault.app"))

        let productsDir = Bundle(for: type(of: self)).bundleURL.deletingLastPathComponent()
        let directBridge = productsDir.appendingPathComponent("secret-vault-mcp")
        let parentBridge = productsDir.deletingLastPathComponent().appendingPathComponent("secret-vault-mcp")
        let resolvedBridgeURL: URL
        if FileManager.default.isExecutableFile(atPath: directBridge.path) {
            resolvedBridgeURL = directBridge
        } else if FileManager.default.isExecutableFile(atPath: parentBridge.path) {
            resolvedBridgeURL = parentBridge
        } else {
            throw XCTSkip("secret-vault-mcp binary not found adjacent to test bundle")
        }

        let shortID = String(UUID().uuidString.lowercased().prefix(8))
        let tempDir = URL(fileURLWithPath: "/tmp/sv-hc-\(shortID)", isDirectory: true)
        let serviceName = "com.choguun.osx-secret-vault-mcp.hc.\(shortID)"
        defer {
            try? LoginKeychainStore(serviceName: serviceName).deleteAllForService()
            try? FileManager.default.removeItem(at: tempDir)
        }

        let vault = try await Vault.live(
            appSupportDirectory: tempDir,
            keychainService: serviceName,
            biometricEnabled: false
        )
        let socketPath = try AbsoluteFilePath(tempDir.appendingPathComponent("run/v.sock").path)
        let bridgePath = try AbsoluteFilePath(resolvedBridgeURL.path)
        let host = MCPServerHost(
            vault: vault,
            socketPath: socketPath,
            expectedBridgeExecutablePath: bridgePath
        )
        try await host.start()
        defer { Task { await host.stop() } }

        let model = VaultAppModel(
            vault: vault,
            mcpHost: host,
            bridgePath: bridgePath,
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver())
        )
        defer { model.stopObserving() }

        await model.refreshFromVault()
        await model.testMCPBridge()

        if case .succeeded(let toolCount, let elapsedMs) = model.bridgeHealthCheck {
            XCTAssertEqual(toolCount, 4)
            XCTAssertGreaterThanOrEqual(elapsedMs, 1)
        } else {
            XCTFail("Expected bridgeHealthCheck .succeeded, got \(model.bridgeHealthCheck)")
        }

        await host.stop()
        await model.refreshFromVault()
        await model.testMCPBridge()
        if case .failed = model.bridgeHealthCheck {
        } else {
            XCTFail("Expected bridgeHealthCheck .failed when host stopped, got \(model.bridgeHealthCheck)")
        }
    }

    func testMCPBridgeCancellationRecoveryAndConcurrentDeduplication() async throws {
        let shortID = String(UUID().uuidString.lowercased().prefix(8))
        let tempDir = URL(fileURLWithPath: "/tmp/sv-hcc-\(shortID)", isDirectory: true)
        let serviceName = "com.choguun.osx-secret-vault-mcp.hcc.\(shortID)"
        defer {
            try? LoginKeychainStore(serviceName: serviceName).deleteAllForService()
            try? FileManager.default.removeItem(at: tempDir)
        }

        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let countFile = tempDir.appendingPathComponent("calls.log")
        let fakeBridgeURL = tempDir.appendingPathComponent("fake-bridge.sh")
        let script = """
        #!/bin/sh
        if [ "$1" = "--warmup" ]; then exit 0; fi
        printf 'call\\n' >> '\(countFile.path)'
        /bin/sleep 0.12
        printf '%s\\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'
        printf '%s\\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"a"},{"name":"b"},{"name":"c"},{"name":"d"}]}}'
        """
        try Data(script.utf8).write(to: fakeBridgeURL)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeBridgeURL.path)
        let warmup = Process()
        warmup.executableURL = fakeBridgeURL
        warmup.arguments = ["--warmup"]
        try warmup.run()
        warmup.waitUntilExit()

        let vault = try await Vault.live(
            appSupportDirectory: tempDir,
            keychainService: serviceName,
            biometricEnabled: false
        )
        let socketPath = try AbsoluteFilePath(tempDir.appendingPathComponent("run/v.sock").path)
        let bridgePath = try AbsoluteFilePath(fakeBridgeURL.path)
        let host = MCPServerHost(
            vault: vault,
            socketPath: socketPath,
            expectedBridgeExecutablePath: bridgePath
        )
        try await host.start()
        defer { Task { await host.stop() } }

        let model = VaultAppModel(
            vault: vault,
            mcpHost: host,
            bridgePath: bridgePath,
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver())
        )
        defer { model.stopObserving() }
        await model.refreshFromVault()

        let cancelledTask = Task {
            await model.testMCPBridge(timeoutSeconds: 1.0)
        }
        let runningDeadline = ContinuousClock.now + .seconds(1)
        while ContinuousClock.now < runningDeadline && model.bridgeHealthCheck != .running {
            try await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertEqual(model.bridgeHealthCheck, .running)
        cancelledTask.cancel()
        await cancelledTask.value
        XCTAssertEqual(model.bridgeHealthCheck, .idle)

        try? FileManager.default.removeItem(at: countFile)

        let primaryTask = Task {
            await model.testMCPBridge(timeoutSeconds: 1.0)
        }
        let dedupDeadline = ContinuousClock.now + .seconds(1)
        while ContinuousClock.now < dedupDeadline && model.bridgeHealthCheck != .running {
            try await Task.sleep(for: .milliseconds(5))
        }
        XCTAssertEqual(model.bridgeHealthCheck, .running)

        await model.testMCPBridge(timeoutSeconds: 1.0)
        XCTAssertEqual(model.bridgeHealthCheck, .running)

        await primaryTask.value
        if case .succeeded(let toolCount, let elapsedMs) = model.bridgeHealthCheck {
            XCTAssertEqual(toolCount, 4)
            XCTAssertGreaterThanOrEqual(elapsedMs, 1)
        } else {
            XCTFail("Expected .succeeded after recovery and deduplication, got \(model.bridgeHealthCheck)")
        }

        let callLog = try String(contentsOf: countFile, encoding: .utf8)
        let callLines = callLog.split(separator: "\n")
        XCTAssertEqual(callLines.count, 1)
    }

    func testMCPBridgeEscalatesToSIGKILLWhenBridgeIgnoresSIGTERM() async throws {
        let shortID = String(UUID().uuidString.lowercased().prefix(8))
        let tempDir = URL(fileURLWithPath: "/tmp/sv-hck-\(shortID)", isDirectory: true)
        let serviceName = "com.choguun.osx-secret-vault-mcp.hck.\(shortID)"
        defer {
            try? LoginKeychainStore(serviceName: serviceName).deleteAllForService()
            try? FileManager.default.removeItem(at: tempDir)
        }

        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let termMarker = tempDir.appendingPathComponent("term.log")
        let pidFile = tempDir.appendingPathComponent("bridge.pid")
        let stubBridgeURL = tempDir.appendingPathComponent("ignore-term-bridge.sh")
        let script = """
        #!/bin/sh
        if [ "$1" = "--warmup" ]; then exit 0; fi
        trap 'printf "term\\n" >> "\(termMarker.path)"' TERM
        printf '%d\\n' "$$" > "\(pidFile.path)"
        while :; do
            /bin/sleep 0.02
        done
        """
        try Data(script.utf8).write(to: stubBridgeURL)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: stubBridgeURL.path)
        let warmup = Process()
        warmup.executableURL = stubBridgeURL
        warmup.arguments = ["--warmup"]
        try warmup.run()
        warmup.waitUntilExit()

        let vault = try await Vault.live(
            appSupportDirectory: tempDir,
            keychainService: serviceName,
            biometricEnabled: false
        )
        let socketPath = try AbsoluteFilePath(tempDir.appendingPathComponent("run/v.sock").path)
        let bridgePath = try AbsoluteFilePath(stubBridgeURL.path)
        let host = MCPServerHost(
            vault: vault,
            socketPath: socketPath,
            expectedBridgeExecutablePath: bridgePath
        )
        try await host.start()
        defer { Task { await host.stop() } }

        let model = VaultAppModel(
            vault: vault,
            mcpHost: host,
            bridgePath: bridgePath,
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver())
        )
        defer { model.stopObserving() }
        await model.refreshFromVault()

        let start = ContinuousClock.now
        await model.testMCPBridge(timeoutSeconds: 0.4)
        let elapsed = ContinuousClock.now - start

        if case .failed(let message) = model.bridgeHealthCheck {
            XCTAssertTrue(message.contains("timed out"), "Unexpected failure message: \(message)")
        } else {
            XCTFail("Expected timed out .failed state, got \(model.bridgeHealthCheck)")
        }
        XCTAssertLessThan(elapsed, .seconds(4))

        let termContents = try String(contentsOf: termMarker, encoding: .utf8)
        XCTAssertTrue(termContents.contains("term"))

        let pidString = try String(contentsOf: pidFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let pid = try XCTUnwrap(pid_t(pidString))
        XCTAssertEqual(Darwin.kill(pid, 0), -1)
        XCTAssertEqual(errno, ESRCH)
    }

    func testLaunchOptionsParsesKnownFlagsAndIgnoresLaunchServicesFlags() {
        let parsed = LaunchOptions.parse(
            arguments: [
                "-psn_0_123456",
                "--app-support", "/tmp/sv-test-support",
                "--keychain-service", "com.example.svc",
                "--socket", "/tmp/sv-test.sock",
                "--background",
                "--test-driver-socket", "/tmp/sv-driver.sock",
                "--reveal-ttl-seconds", "3.5",
                "--clipboard-ttl-seconds", "12",
                "-AppleLanguages", "(en)",
            ],
            environment: [:]
        )

        XCTAssertEqual(parsed.appSupportDirectory?.path, "/tmp/sv-test-support")
        XCTAssertEqual(parsed.keychainService, "com.example.svc")
        XCTAssertEqual(parsed.socketPath, "/tmp/sv-test.sock")
        XCTAssertTrue(parsed.background)
        XCTAssertEqual(parsed.revealTTLSeconds, 3.5)
        XCTAssertEqual(parsed.clipboardTTLSeconds, 12)
#if DEBUG
        XCTAssertEqual(parsed.testDriverSocketPath, "/tmp/sv-driver.sock")
        XCTAssertTrue(parsed.isTestDriverActive)
#else
        XCTAssertFalse(parsed.isTestDriverActive)
#endif
    }

    func testLaunchOptionsBackgroundAndEffectiveSecurityDefaults() {
        let defaultOptions = LaunchOptions.parse(arguments: [], environment: [:])
        XCTAssertFalse(defaultOptions.background)
        XCTAssertFalse(defaultOptions.isTestDriverActive)
        XCTAssertTrue(defaultOptions.effectiveBiometricEnabled)
        XCTAssertEqual(
            defaultOptions.effectiveApprovalTimeoutSeconds,
            LaunchOptions.defaultApprovalTimeoutSeconds
        )

        let backgroundFlag = LaunchOptions.parse(arguments: ["--background"], environment: [:])
        XCTAssertTrue(backgroundFlag.background)
        XCTAssertFalse(backgroundFlag.isTestDriverActive)
        XCTAssertTrue(backgroundFlag.effectiveBiometricEnabled)
        XCTAssertEqual(backgroundFlag.effectiveApprovalTimeoutSeconds, 60)

        let backgroundEnv = LaunchOptions.parse(
            arguments: [],
            environment: ["SECRET_VAULT_BACKGROUND": "1"]
        )
        XCTAssertTrue(backgroundEnv.background)

        let unguardedOverrides = LaunchOptions.parse(
            arguments: ["--simulate-touch-id", "--approval-timeout-seconds", "5"],
            environment: [:]
        )
        XCTAssertFalse(unguardedOverrides.isTestDriverActive)
        XCTAssertTrue(unguardedOverrides.effectiveBiometricEnabled)
        XCTAssertEqual(unguardedOverrides.effectiveApprovalTimeoutSeconds, 60)

#if DEBUG
        let driverOverrides = LaunchOptions.parse(
            arguments: [
                "--test-driver-socket", "/tmp/sv-driver.sock",
                "--simulate-touch-id",
                "--approval-timeout-seconds", "12",
            ],
            environment: [:]
        )
        XCTAssertTrue(driverOverrides.isTestDriverActive)
        XCTAssertFalse(driverOverrides.effectiveBiometricEnabled)
        XCTAssertEqual(driverOverrides.effectiveApprovalTimeoutSeconds, 12)
#endif
    }

    func testLaunchAtLoginManagerFlowErrorHandlingAndActiveRefresh() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let center = NotificationCenter()
        let mockManager = MockLoginItemManager(initialStatus: .notRegistered)
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
            loginItemManager: mockManager,
            notificationCenter: center
        )
        model.startObserving()
        defer { model.stopObserving() }

        XCTAssertEqual(model.loginItemStatus, .notRegistered)

        model.setLaunchAtLogin(true)
        XCTAssertEqual(mockManager.setEnabledCalls, [true])
        XCTAssertEqual(model.loginItemStatus, .enabled)
        XCTAssertNil(model.bannerError)
        XCTAssertEqual(model.statusMessage, "Launch at Login enabled.")

        model.setLaunchAtLogin(false)
        XCTAssertEqual(mockManager.setEnabledCalls, [true, false])
        XCTAssertEqual(model.loginItemStatus, .notRegistered)
        XCTAssertNil(model.bannerError)
        XCTAssertEqual(model.statusMessage, "Launch at Login disabled.")

        mockManager.nextStatusOnEnable = .requiresApproval
        model.setLaunchAtLogin(true)
        XCTAssertEqual(model.loginItemStatus, .requiresApproval)
        XCTAssertNil(model.bannerError)
        XCTAssertTrue(model.statusMessage?.contains("System Settings") == true)

        model.openLoginItemsSettings()
        XCTAssertEqual(mockManager.openSettingsCallCount, 1)

        mockManager.setStatus(.enabled)
        center.post(name: NSApplication.didBecomeActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertEqual(model.loginItemStatus, .enabled)

        mockManager.nextError = LoginItemError.appBundleRequired
        model.setLaunchAtLogin(false)
        XCTAssertTrue(model.bannerError?.contains("SecretVault.app") == true)
        XCTAssertEqual(model.loginItemStatus, .enabled)

        let nonBundleManager = SMAppServiceLoginItemManager(isRunningInAppBundle: { false })
        XCTAssertEqual(nonBundleManager.currentStatus(), .unavailable)
        XCTAssertThrowsError(try nonBundleManager.setEnabled(true)) { error in
            XCTAssertEqual(error as? LoginItemError, .appBundleRequired)
        }
    }

    func testReopenNotificationObserverScopesByAppSupportPathAndStopsCleanly() async throws {
        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func increment() {
                lock.lock()
                value += 1
                lock.unlock()
            }
            var count: Int {
                lock.lock()
                defer { lock.unlock() }
                return value
            }
        }

        let targetObject = "/tmp/sv-reopen-target-\(UUID().uuidString)"
        let otherObject = "/tmp/sv-reopen-other-\(UUID().uuidString)"
        let counter = Counter()

        let observer = ReopenNotificationObserver(
            name: AppRuntime.reopenWindowNotificationName,
            object: targetObject
        ) {
            counter.increment()
        }
        defer { observer.stop() }

        DistributedNotificationCenter.default().postNotificationName(
            AppRuntime.reopenWindowNotificationName,
            object: otherObject,
            userInfo: nil,
            deliverImmediately: true
        )
        try await Task.sleep(for: .milliseconds(80))
        XCTAssertEqual(counter.count, 0)

        DistributedNotificationCenter.default().postNotificationName(
            AppRuntime.reopenWindowNotificationName,
            object: targetObject,
            userInfo: nil,
            deliverImmediately: true
        )

        let deadline = ContinuousClock().now + .seconds(2)
        while ContinuousClock().now < deadline && counter.count == 0 {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertEqual(counter.count, 1)

        observer.stop()
        DistributedNotificationCenter.default().postNotificationName(
            AppRuntime.reopenWindowNotificationName,
            object: targetObject,
            userInfo: nil,
            deliverImmediately: true
        )
        try await Task.sleep(for: .milliseconds(80))
        XCTAssertEqual(counter.count, 1)
    }

#if DEBUG
    func testTestDriverRejectsUnknownAuditActionFilterAndEnforcesSocketMode() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver())
        )
        defer { model.stopObserving() }

        let runID = UUID().uuidString.lowercased()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("sv-drv-\(runID.prefix(8))", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let driverSocket = try AbsoluteFilePath(tempDir.appendingPathComponent("d.sock").path)
        let mcpSocket = try AbsoluteFilePath(tempDir.appendingPathComponent("v.sock").path)
        let delegate = StubDriverHostDelegate()

        let server = TestDriverServer(
            socketPath: driverSocket,
            mcpSocketPath: mcpSocket,
            appModel: model,
            hostDelegate: delegate
        )
        try server.start()
        defer { server.stop() }

        var st = stat()
        XCTAssertEqual(lstat(driverSocket.rawValue, &st), 0)
        XCTAssertEqual(st.st_mode & S_IFMT, S_IFSOCK)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)

        let response = try await Self.sendDriverRequest(
            to: driverSocket.rawValue,
            json: #"{"cmd":"select_section","section":"audit","action":"not_a_real_action"}"#
        )
        XCTAssertEqual(response["ok"] as? Bool, false)
        XCTAssertEqual(
            response["error"] as? String,
            "Unknown audit action filter 'not_a_real_action'"
        )
        XCTAssertNil(model.auditActionFilter)
    }

    func testTestDriverBackupCircuitBreakerAndErrorFormatting() async throws {
        let (vault, cleanup) = try await makeIsolatedVault()
        defer { cleanup() }

        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver())
        )
        defer { model.stopObserving() }

        let runID = UUID().uuidString.lowercased()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("sv-drv-pr6-\(runID.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let driverSocket = try AbsoluteFilePath(tempDir.appendingPathComponent("d.sock").path)
        let mcpSocket = try AbsoluteFilePath(tempDir.appendingPathComponent("v.sock").path)
        let server = TestDriverServer(
            socketPath: driverSocket,
            mcpSocketPath: mcpSocket,
            appModel: model,
            hostDelegate: StubDriverHostDelegate()
        )
        try server.start()
        defer { server.stop() }

        let createResp = try await Self.sendDriverRequest(
            to: driverSocket.rawValue,
            json: #"{"cmd":"submit_form","form":"create_pool","slug":"drv-backup","display_name":"Driver Backup","circuit_breaker_max_rotations":2,"circuit_breaker_window_seconds":60}"#
        )
        XCTAssertEqual(createResp["ok"] as? Bool, true)

        let addKeyResp = try await Self.sendDriverRequest(
            to: driverSocket.rawValue,
            json: #"{"cmd":"submit_form","form":"add_key","pool_slug":"drv-backup","label":"Primary","secret":"sk-driver-backup-111122223333"}"#
        )
        XCTAssertEqual(addKeyResp["ok"] as? Bool, true)

        let backupPath = tempDir.appendingPathComponent("driver.svbackup").path
        let exportResp = try await Self.sendDriverRequest(
            to: driverSocket.rawValue,
            json: #"{"cmd":"export_backup","path":"\#(backupPath)","passphrase":"driver-backup-passphrase"}"#
        )
        XCTAssertEqual(exportResp["ok"] as? Bool, true)

        let deleteResp = try await Self.sendDriverRequest(
            to: driverSocket.rawValue,
            json: #"{"cmd":"click_action","action":"delete_pool","pool_slug":"drv-backup"}"#
        )
        XCTAssertEqual(deleteResp["ok"] as? Bool, true)
        XCTAssertTrue(model.snapshot.pools.isEmpty)

        let importResp = try await Self.sendDriverRequest(
            to: driverSocket.rawValue,
            json: #"{"cmd":"import_backup","path":"\#(backupPath)","passphrase":"driver-backup-passphrase","mode":"merge"}"#
        )
        XCTAssertEqual(importResp["ok"] as? Bool, true)
        XCTAssertEqual(importResp["imported_pool_count"] as? Int, 1)
        XCTAssertEqual(importResp["imported_key_count"] as? Int, 1)
        XCTAssertEqual(model.snapshot.pools.first?.circuitBreaker?.maxRotations, 2)

        let resetBreakerResp = try await Self.sendDriverRequest(
            to: driverSocket.rawValue,
            json: #"{"cmd":"click_action","action":"reset_circuit_breaker","pool_slug":"drv-backup"}"#
        )
        XCTAssertEqual(resetBreakerResp["ok"] as? Bool, true)

        XCTAssertTrue(
            VaultAppModel.formatError(.backupPassphraseTooShort(minLength: 12)).contains("12")
        )
        XCTAssertTrue(
            VaultAppModel.formatError(.backupDecryptionFailed).contains("decryption failed")
        )
        XCTAssertTrue(
            VaultAppModel.formatError(
                .rotationCircuitBreakerOpen(
                    pool: try PoolSlug("drv-backup"),
                    retryAfterSeconds: 30,
                    windowLimit: 2
                )
            ).contains("circuit breaker")
        )
    }

    private static func sendDriverRequest(
        to socketPath: String,
        json: String
    ) async throws -> [String: Any] {
        let responseData: Data = try await Task.detached(priority: .userInitiated) {
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            defer { Darwin.close(fd) }

            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
            let pathBytes = Array(socketPath.utf8)
            withUnsafeMutableBytes(of: &addr.sun_path) { buf in
                buf.initializeMemory(as: UInt8.self, repeating: 0)
                for (index, byte) in pathBytes.enumerated() {
                    buf[index] = byte
                }
            }

            let connectRC = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard connectRC == 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }

            let requestData = Data((json + "\n").utf8)
            requestData.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if n <= 0 { break }
                    written += n
                }
            }

            var data = Data()
            var chunk = [UInt8](repeating: 0, count: 1024)
            while true {
                let n = chunk.withUnsafeMutableBytes { buf in
                    Darwin.read(fd, buf.baseAddress, buf.count)
                }
                if n <= 0 { break }
                data.append(contentsOf: chunk.prefix(n))
                if data.contains(0x0A) { break }
            }
            return data
        }.value

        guard let object = try JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
            throw NSError(domain: "VaultAppModelTests", code: 1)
        }
        return object
    }
#endif

    private actor ControllableBiometricAuth: BiometricAuthenticator {
        var nextResult: BiometricAuthResult = .authenticated
        var suspendNext = false
        private(set) var reasons: [String] = []
        private var pendingContinuation: CheckedContinuation<BiometricAuthResult, Never>?
        private var enterContinuation: CheckedContinuation<Void, Never>?

        func setNextResult(_ result: BiometricAuthResult) {
            nextResult = result
        }

        func enableSuspendNext() {
            suspendNext = true
        }

        func waitUntilSuspended() async {
            if pendingContinuation != nil { return }
            await withCheckedContinuation { continuation in
                enterContinuation = continuation
            }
        }

        func resume(with result: BiometricAuthResult) {
            let continuation = pendingContinuation
            pendingContinuation = nil
            continuation?.resume(returning: result)
        }

        func evaluate(reason: String) async -> BiometricAuthResult {
            reasons.append(reason)
            if suspendNext {
                suspendNext = false
                return await withCheckedContinuation { continuation in
                    pendingContinuation = continuation
                    enterContinuation?.resume()
                    enterContinuation = nil
                }
            }
            return nextResult
        }
    }

    private func makeBiometricIsolatedVault(
        authenticator: any BiometricAuthenticator
    ) async throws -> (vault: Vault, cleanup: () -> Void) {
        let runID = UUID().uuidString.lowercased()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("secret-vault-app-bio-tests-\(runID)", isDirectory: true)
        let serviceName = "com.choguun.osx-secret-vault-mcp.appbiotest.\(runID)"
        let paths = try VaultPaths.resolve(appSupportDirectory: tempDir, prepareDirectories: true)
        let clock = SystemClock()
        let dependencies = VaultDependencies(
            keychain: LoginKeychainStore(serviceName: serviceName),
            stateStore: AtomicJSONStateStore(filePath: paths.metadataFile),
            envSyncer: AtomicEnvFileSyncer(),
            auditLog: NDJSONAuditLog(filePath: paths.auditLogFile),
            approvalGate: LocalAuthApprovalGate(
                clock: clock,
                promptTimeout: .seconds(60),
                biometricEnabled: true,
                authenticator: authenticator
            ),
            clock: clock
        )
        let vault = try await Vault.boot(dependencies: dependencies)
        let cleanup: () -> Void = {
            try? LoginKeychainStore(serviceName: serviceName).deleteAllForService()
            try? FileManager.default.removeItem(at: tempDir)
        }
        return (vault, cleanup)
    }

    func testAuthenticatedRevealHandlesMacOSAuthSheetFocusHandoffAndDenial() async throws {
        let auth = ControllableBiometricAuth()
        let (vault, cleanup) = try await makeBiometricIsolatedVault(authenticator: auth)
        defer { cleanup() }

        let center = NotificationCenter()
        let pasteboard = InMemoryPasteboardDriver()
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: pasteboard),
            revealTTLSeconds: 5,
            postAuthActivationTimeout: .milliseconds(150),
            notificationCenter: center
        )
        defer { model.stopObserving() }

        var poolID: PoolID?
        var keyID: KeyID?
        let setupOK = await model.run { vault in
            let pool = try await vault.createPool(
                CreatePoolInput(
                    slug: try PoolSlug("bio-reveal-pool"),
                    displayName: "OpenCode Keys",
                    accessPolicy: .autoApprove
                )
            )
            poolID = pool.id
            let slot = try await vault.addKey(
                poolID: pool.id,
                label: "visaruth.s",
                secret: try SecretMaterial("oc_secret_touchid_111122223333")
            )
            keyID = slot.id
        }
        XCTAssertTrue(setupOK)
        let targetPoolID = try XCTUnwrap(poolID)
        let targetKeyID = try XCTUnwrap(keyID)

        // 1. Real macOS Touch ID flow: system auth sheet posts didResignActive, auth returns,
        // and didBecomeActive arrives shortly after evaluatePolicy finishes.
        await auth.enableSuspendNext()
        let revealTask = Task {
            await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        }
        await auth.waitUntilSuspended()
        XCTAssertTrue(model.isModalOrApprovalActive)

        center.post(name: NSApplication.didResignActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(15))
        await auth.resume(with: .authenticated)
        try await Task.sleep(for: .milliseconds(25))
        center.post(name: NSApplication.didBecomeActiveNotification, object: nil)
        await revealTask.value

        XCTAssertFalse(model.isModalOrApprovalActive)
        XCTAssertEqual(model.revealedSecret?.exposedValue, "oc_secret_touchid_111122223333")
        XCTAssertNil(model.bannerError)

        // 2. Once revealed, resigning active hides the secret immediately as before.
        center.post(name: NSApplication.didResignActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(20))
        XCTAssertNil(model.revealedSecret)

        center.post(name: NSApplication.didBecomeActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(20))

        // 3. Cancelled Touch ID on reveal keeps secret hidden and surfaces clear error.
        await auth.setNextResult(.denied(.userRejected))
        await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertNil(model.revealedSecret)
        XCTAssertEqual(model.bannerError, "Authentication was cancelled or denied.")

        // 4. Cancelled Touch ID on copy leaves clipboard untouched; authenticated copy writes concealed value.
        await model.copySecret(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertNil(pasteboard.readString())
        XCTAssertEqual(model.bannerError, "Authentication was cancelled or denied.")

        await auth.setNextResult(.authenticated)
        await model.copySecret(poolID: targetPoolID, keyID: targetKeyID)
        XCTAssertEqual(pasteboard.readString(), "oc_secret_touchid_111122223333")
        XCTAssertNil(model.bannerError)
    }

    func testAuthenticatedRevealAbortsOnScreenLockOrTrueBackgroundSwitch() async throws {
        let auth = ControllableBiometricAuth()
        let (vault, cleanup) = try await makeBiometricIsolatedVault(authenticator: auth)
        defer { cleanup() }

        let center = NotificationCenter()
        let model = VaultAppModel(
            vault: vault,
            bridgePath: try makeBridgePath(),
            clipboardGuard: ClipboardGuard(driver: InMemoryPasteboardDriver()),
            revealTTLSeconds: 5,
            postAuthActivationTimeout: .milliseconds(80),
            notificationCenter: center
        )
        defer { model.stopObserving() }

        var poolID: PoolID?
        var keyID: KeyID?
        let setupOK = await model.run { vault in
            let pool = try await vault.createPool(
                CreatePoolInput(slug: try PoolSlug("bio-abort-pool"), displayName: "Abort Pool", accessPolicy: .autoApprove)
            )
            poolID = pool.id
            let slot = try await vault.addKey(
                poolID: pool.id,
                label: "Key A",
                secret: try SecretMaterial("sk-abort-auth-111122223333")
            )
            keyID = slot.id
        }
        XCTAssertTrue(setupOK)
        let targetPoolID = try XCTUnwrap(poolID)
        let targetKeyID = try XCTUnwrap(keyID)

        // 1. User switches to another app and never returns -> must NOT reveal after timeout.
        await auth.enableSuspendNext()
        let bgTask = Task {
            await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        }
        await auth.waitUntilSuspended()
        center.post(name: NSApplication.didResignActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(15))
        await auth.resume(with: .authenticated)
        await bgTask.value
        XCTAssertNil(model.revealedSecret)

        // Bring app back active for next case.
        center.post(name: NSApplication.didBecomeActiveNotification, object: nil)
        try await Task.sleep(for: .milliseconds(15))

        // 2. Explicit hideRevealedSecret() (screen lock / window close) during auth aborts reveal
        // even if Touch ID succeeds and app remains active.
        await auth.enableSuspendNext()
        let lockTask = Task {
            await model.revealSecretTemporarily(poolID: targetPoolID, keyID: targetKeyID)
        }
        await auth.waitUntilSuspended()
        model.hideRevealedSecret()
        await auth.resume(with: .authenticated)
        await lockTask.value
        XCTAssertNil(model.revealedSecret)
    }
}
