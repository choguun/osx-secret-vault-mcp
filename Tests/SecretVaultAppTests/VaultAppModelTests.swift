import AppKit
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

    init(_ initial: Date = Date()) {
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
        XCTAssertEqual(parsed.testDriverSocketPath, "/tmp/sv-driver.sock")
        XCTAssertEqual(parsed.revealTTLSeconds, 3.5)
        XCTAssertEqual(parsed.clipboardTTLSeconds, 12)
    }
}
