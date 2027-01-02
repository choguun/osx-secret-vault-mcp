import Darwin
import Foundation
import XCTest
@testable import VaultCore
import VaultDomain

private final class BackupTestClock: VaultClock, @unchecked Sendable {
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

private final class BackupInMemoryKeychain: KeychainStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [KeyID: SecretMaterial] = [:]

    func save(secret: SecretMaterial, for keyID: KeyID, label: String) throws(KeychainStoreError) {
        lock.lock()
        defer { lock.unlock() }
        items[keyID] = secret
    }

    func read(for keyID: KeyID) throws(KeychainStoreError) -> SecretMaterial {
        lock.lock()
        defer { lock.unlock() }
        guard let secret = items[keyID] else {
            throw .itemNotFound
        }
        return secret
    }

    func delete(for keyID: KeyID) throws(KeychainStoreError) {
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

    func snapshotSecrets() -> [KeyID: String] {
        lock.lock()
        defer { lock.unlock() }
        return items.mapValues { $0.exposeUTF8() }
    }
}

private final class BackupInMemoryStateStore: StateFileStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [SecretPool] = []
    var failNextSave = false

    func load() throws(VaultError) -> [SecretPool] {
        lock.lock()
        defer { lock.unlock() }
        return stored
    }

    func save(_ pools: [SecretPool]) throws(VaultError) {
        lock.lock()
        defer { lock.unlock() }
        if failNextSave {
            failNextSave = false
            throw .storageError("injected backup restore save failure")
        }
        stored = pools
    }
}

private actor BackupInMemoryEnvSyncer: EnvFileSyncer {
    var syncedValues: [AbsoluteFilePath: String] = [:]

    func sync(target: EnvSyncTarget, keyID: KeyID, secret: SecretMaterial, at now: Date) async -> EnvSyncStatus {
        syncedValues[target.filePath] = secret.exposeUTF8()
        return .synced(keyID: keyID, at: now)
    }
}

private actor BackupInMemoryAuditLog: AuditLogStore {
    private var events: [AuditEvent] = []

    func append(_ event: AuditEvent) async {
        events.append(event)
    }

    func recent(limit: Int, poolID: PoolID?) async throws(VaultError) -> [AuditEvent] {
        let filtered = poolID == nil ? events : events.filter { $0.poolID == poolID }
        return Array(filtered.reversed().prefix(max(0, limit)))
    }
}

final class VaultBackupTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vault-backup-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    private func makeHarness(
        clock: BackupTestClock = BackupTestClock()
    ) -> (
        vault: Vault,
        keychain: BackupInMemoryKeychain,
        stateStore: BackupInMemoryStateStore,
        envSyncer: BackupInMemoryEnvSyncer,
        auditLog: BackupInMemoryAuditLog,
        clock: BackupTestClock
    ) {
        let keychain = BackupInMemoryKeychain()
        let stateStore = BackupInMemoryStateStore()
        let envSyncer = BackupInMemoryEnvSyncer()
        let auditLog = BackupInMemoryAuditLog()
        let gate = LocalAuthApprovalGate(
            clock: clock,
            biometricEnabled: false,
            confirmHandler: { _ in .approveForSession }
        )
        let deps = VaultDependencies(
            keychain: keychain,
            stateStore: stateStore,
            envSyncer: envSyncer,
            auditLog: auditLog,
            approvalGate: gate,
            clock: clock
        )
        return (Vault(dependencies: deps), keychain, stateStore, envSyncer, auditLog, clock)
    }

    private func makePeer(pid: Int32 = 404) -> AgentPeer {
        AgentPeer(
            pid: pid,
            executablePath: "/usr/local/bin/claude",
            displayName: "Claude",
            viaSelfRelay: true,
            uid: 501
        )
    }

    func testRoundTripExportImportMergeAndReplaceAllPreservesPoliciesCooldownsAndCircuitBreaker() async throws {
        let clock = BackupTestClock()
        let source = makeHarness(clock: clock)

        let envPath = try AbsoluteFilePath(tempDir.appendingPathComponent("restored.env").path)
        let customCooldown = try CooldownPolicy(
            baseSeconds: 180,
            maxBackoffSeconds: 3600,
            minClampSeconds: 15,
            maxClampSeconds: 86_400,
            strikeDecaySeconds: 1800
        )
        let customBreaker = try RotationCircuitBreakerPolicy(maxRotations: 7, windowSeconds: 120)

        let pool = try await source.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("openai-prod"),
                displayName: "OpenAI Prod",
                note: "Primary production pool",
                accessPolicy: .requireApprovalPerSession(duration: .oneHour),
                cooldownPolicy: customCooldown,
                circuitBreaker: customBreaker,
                envSyncTargets: [
                    EnvSyncTarget(
                        filePath: envPath,
                        variableName: try EnvVarName("OPENAI_API_KEY"),
                        format: .dotenv
                    ),
                ]
            )
        )

        let secret1 = "sk-backup-alpha-1111222233334444"
        let secret2 = "sk-backup-beta-5555666677778888"
        let slot1 = try await source.vault.addKey(
            poolID: pool.id,
            label: "Alpha",
            secret: try SecretMaterial(secret1)
        )
        let slot2 = try await source.vault.addKey(
            poolID: pool.id,
            label: "Beta",
            secret: try SecretMaterial(secret2)
        )
        _ = try await source.vault.reportQuotaExhausted(
            slug: pool.slug,
            keyID: slot1.id,
            retryAfter: try CooldownDuration(seconds: 300),
            reason: .rateLimit429,
            caller: .humanApp
        )

        let passphrase = try SecretMaterial("correct-horse-battery-staple-42")
        let timingClock = ContinuousClock()
        let encryptStart = timingClock.now
        let encryptedData = try await source.vault.exportEncryptedBackup(passphrase: passphrase)
        let encryptElapsed = timingClock.now - encryptStart

        let rawText = String(decoding: encryptedData, as: UTF8.self)
        XCTAssertFalse(rawText.contains(secret1))
        XCTAssertFalse(rawText.contains(secret2))
        XCTAssertFalse(rawText.contains("openai-prod"))
        XCTAssertFalse(rawText.contains(passphrase.exposeUTF8()))

        let envelope = try JSONDecoder().decode(BackupEnvelope.self, from: encryptedData)
        XCTAssertEqual(envelope.formatVersion, 1)
        XCTAssertEqual(envelope.kdf, "pbkdf2-hmac-sha256")
        XCTAssertEqual(envelope.iterations, 600_000)

        let sourceAudit = try await source.vault.recentAuditEvents(limit: 5)
        XCTAssertEqual(sourceAudit.first?.action, .backupExported)

        let target = makeHarness(clock: clock)
        let existingPool = try await target.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("existing-pool"),
                displayName: "Existing Pool",
                accessPolicy: .requireApprovalPerSession(duration: .oneHour)
            )
        )
        let existingSlot = try await target.vault.addKey(
            poolID: existingPool.id,
            label: "Existing Key",
            secret: try SecretMaterial("sk-existing-key-9999000011112222")
        )
        _ = try await target.vault.fetchActiveSecret(
            slug: existingPool.slug,
            caller: .mcpAgent(makePeer(pid: 888))
        )
        let sessionsBeforeMerge = await target.vault.activeApprovalSessions()
        XCTAssertEqual(sessionsBeforeMerge.count, 1)

        let decryptStart = timingClock.now
        let mergeReport = try await target.vault.importEncryptedBackup(
            encryptedData,
            passphrase: passphrase,
            mode: .merge
        )
        let decryptElapsed = timingClock.now - decryptStart

        let encMs = Double(encryptElapsed.components.seconds) * 1_000.0
            + Double(encryptElapsed.components.attoseconds) / 1e15
        let decMs = Double(decryptElapsed.components.seconds) * 1_000.0
            + Double(decryptElapsed.components.attoseconds) / 1e15
        print(String(format: "BACKUP_PBKDF2_600K encrypt_ms=%.2f decrypt_ms=%.2f", encMs, decMs))

        XCTAssertEqual(mergeReport.importedPoolCount, 1)
        XCTAssertEqual(mergeReport.importedKeyCount, 2)
        XCTAssertEqual(mergeReport.skippedPoolSlugs, [])
        XCTAssertEqual(mergeReport.skippedMissingSecretsCount, 0)

        let mergedSnap = await target.vault.snapshot()
        XCTAssertEqual(mergedSnap.pools.count, 2)
        let restoredPool = try XCTUnwrap(mergedSnap.pool(slug: pool.slug))
        XCTAssertNotEqual(restoredPool.id, pool.id)
        XCTAssertEqual(restoredPool.displayName, "OpenAI Prod")
        XCTAssertEqual(restoredPool.note, "Primary production pool")
        XCTAssertEqual(restoredPool.accessPolicy, .requireApprovalPerSession(duration: .oneHour))
        XCTAssertEqual(restoredPool.cooldownPolicy, customCooldown)
        XCTAssertEqual(restoredPool.circuitBreaker, customBreaker)
        XCTAssertEqual(restoredPool.slots.count, 2)
        XCTAssertNotEqual(restoredPool.slots[0].id, slot1.id)
        XCTAssertNotEqual(restoredPool.slots[1].id, slot2.id)
        if case .coolingDown(_, _, .rateLimit429, _) = restoredPool.slots[0].availability {
        } else {
            XCTFail("Expected slot 0 cooldown to be preserved, got \(restoredPool.slots[0].availability)")
        }
        XCTAssertEqual(restoredPool.activeKeyID, restoredPool.slots[1].id)

        let revealedBeta = try await target.vault.revealSecret(
            poolID: restoredPool.id,
            keyID: restoredPool.slots[1].id
        )
        XCTAssertEqual(revealedBeta.exposeUTF8(), secret2)
        let revealedAlpha = try await target.vault.revealSecret(
            poolID: restoredPool.id,
            keyID: restoredPool.slots[0].id
        )
        XCTAssertEqual(revealedAlpha.exposeUTF8(), secret1)

        let syncedEnvVal = await target.envSyncer.syncedValues[envPath]
        XCTAssertEqual(syncedEnvVal, secret2)

        let replaceReport = try await target.vault.importEncryptedBackup(
            encryptedData,
            passphrase: passphrase,
            mode: .replaceAll
        )
        XCTAssertEqual(replaceReport.importedPoolCount, 1)
        XCTAssertEqual(replaceReport.importedKeyCount, 2)
        XCTAssertEqual(replaceReport.skippedPoolSlugs, [])

        let replacedSnap = await target.vault.snapshot()
        XCTAssertEqual(replacedSnap.pools.map(\.slug), [pool.slug])
        let sessionsAfterReplace = await target.vault.activeApprovalSessions()
        XCTAssertTrue(sessionsAfterReplace.isEmpty)

        let storedKeychainIDs = try target.keychain.allStoredKeyIDs()
        XCTAssertFalse(storedKeychainIDs.contains(existingSlot.id))
        XCTAssertEqual(storedKeychainIDs.count, 2)

        let importAudits = try await target.vault.recentAuditEvents(limit: 10)
        XCTAssertEqual(importAudits.filter { $0.action == .backupImported }.count, 2)
    }

    func testWrongPassphraseAndTamperedCiphertextTagAndAADFailWithoutMutatingVault() async throws {
        let source = makeHarness()
        let pool = try await source.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("tamper-pool"),
                displayName: "Tamper Pool",
                accessPolicy: .autoApprove
            )
        )
        _ = try await source.vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-tamper-primary-111122223333")
        )

        let passphrase = try SecretMaterial("super-strong-passphrase-2027")
        let encryptedData = try await source.vault.exportEncryptedBackup(passphrase: passphrase)

        let target = makeHarness()
        let keepPool = try await target.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("keep-me"),
                displayName: "Keep Me",
                accessPolicy: .autoApprove
            )
        )
        _ = try await target.vault.addKey(
            poolID: keepPool.id,
            label: "Keeper",
            secret: try SecretMaterial("sk-keeper-secret-444455556666")
        )
        let beforeSnapshot = await target.vault.snapshot()
        let beforeSecrets = target.keychain.snapshotSecrets()

        let wrongPassphrase = try SecretMaterial("wrong-passphrase-completely")
        do {
            _ = try await target.vault.importEncryptedBackup(
                encryptedData,
                passphrase: wrongPassphrase,
                mode: .replaceAll
            )
            XCTFail("Expected backupDecryptionFailed for wrong passphrase")
        } catch {
            XCTAssertEqual(error, .backupDecryptionFailed)
        }

        let originalEnvelope = try JSONDecoder().decode(BackupEnvelope.self, from: encryptedData)

        var badCipherBytes = try XCTUnwrap(Data(base64Encoded: originalEnvelope.ciphertext))
        badCipherBytes[0] ^= 0xFF
        let tamperedCipher = try JSONEncoder().encode(
            BackupEnvelope(
                formatVersion: originalEnvelope.formatVersion,
                kdf: originalEnvelope.kdf,
                iterations: originalEnvelope.iterations,
                salt: originalEnvelope.salt,
                nonce: originalEnvelope.nonce,
                ciphertext: badCipherBytes.base64EncodedString(),
                tag: originalEnvelope.tag
            )
        )
        do {
            _ = try await target.vault.importEncryptedBackup(
                tamperedCipher,
                passphrase: passphrase,
                mode: .replaceAll
            )
            XCTFail("Expected backupDecryptionFailed for tampered ciphertext")
        } catch {
            XCTAssertEqual(error, .backupDecryptionFailed)
        }

        var badTagBytes = try XCTUnwrap(Data(base64Encoded: originalEnvelope.tag))
        badTagBytes[0] ^= 0x01
        let tamperedTag = try JSONEncoder().encode(
            BackupEnvelope(
                formatVersion: originalEnvelope.formatVersion,
                kdf: originalEnvelope.kdf,
                iterations: originalEnvelope.iterations,
                salt: originalEnvelope.salt,
                nonce: originalEnvelope.nonce,
                ciphertext: originalEnvelope.ciphertext,
                tag: badTagBytes.base64EncodedString()
            )
        )
        do {
            _ = try await target.vault.importEncryptedBackup(
                tamperedTag,
                passphrase: passphrase,
                mode: .replaceAll
            )
            XCTFail("Expected backupDecryptionFailed for tampered tag")
        } catch {
            XCTAssertEqual(error, .backupDecryptionFailed)
        }

        let tamperedAADIterations = try JSONEncoder().encode(
            BackupEnvelope(
                formatVersion: originalEnvelope.formatVersion,
                kdf: originalEnvelope.kdf,
                iterations: originalEnvelope.iterations + 1,
                salt: originalEnvelope.salt,
                nonce: originalEnvelope.nonce,
                ciphertext: originalEnvelope.ciphertext,
                tag: originalEnvelope.tag
            )
        )
        do {
            _ = try await target.vault.importEncryptedBackup(
                tamperedAADIterations,
                passphrase: passphrase,
                mode: .replaceAll
            )
            XCTFail("Expected backupDecryptionFailed for tampered AAD header")
        } catch {
            XCTAssertEqual(error, .backupDecryptionFailed)
        }

        var badSaltBytes = try XCTUnwrap(Data(base64Encoded: originalEnvelope.salt))
        badSaltBytes[0] ^= 0x80
        let tamperedAADSalt = try JSONEncoder().encode(
            BackupEnvelope(
                formatVersion: originalEnvelope.formatVersion,
                kdf: originalEnvelope.kdf,
                iterations: originalEnvelope.iterations,
                salt: badSaltBytes.base64EncodedString(),
                nonce: originalEnvelope.nonce,
                ciphertext: originalEnvelope.ciphertext,
                tag: originalEnvelope.tag
            )
        )
        do {
            _ = try await target.vault.importEncryptedBackup(
                tamperedAADSalt,
                passphrase: passphrase,
                mode: .replaceAll
            )
            XCTFail("Expected backupDecryptionFailed for tampered salt AAD header")
        } catch {
            XCTAssertEqual(error, .backupDecryptionFailed)
        }

        let badVersion = try JSONEncoder().encode(
            BackupEnvelope(
                formatVersion: 2,
                kdf: originalEnvelope.kdf,
                iterations: originalEnvelope.iterations,
                salt: originalEnvelope.salt,
                nonce: originalEnvelope.nonce,
                ciphertext: originalEnvelope.ciphertext,
                tag: originalEnvelope.tag
            )
        )
        do {
            _ = try await target.vault.importEncryptedBackup(
                badVersion,
                passphrase: passphrase,
                mode: .merge
            )
            XCTFail("Expected backupInvalidFormat for unsupported version")
        } catch {
            if case .backupInvalidFormat = error {
            } else {
                XCTFail("Expected backupInvalidFormat, got \(error)")
            }
        }

        let badSaltLen = try JSONEncoder().encode(
            BackupEnvelope(
                formatVersion: 1,
                kdf: originalEnvelope.kdf,
                iterations: originalEnvelope.iterations,
                salt: Data([1, 2, 3]).base64EncodedString(),
                nonce: originalEnvelope.nonce,
                ciphertext: originalEnvelope.ciphertext,
                tag: originalEnvelope.tag
            )
        )
        do {
            _ = try await target.vault.importEncryptedBackup(
                badSaltLen,
                passphrase: passphrase,
                mode: .merge
            )
            XCTFail("Expected backupInvalidFormat for invalid salt length")
        } catch {
            if case .backupInvalidFormat = error {
            } else {
                XCTFail("Expected backupInvalidFormat, got \(error)")
            }
        }

        let afterSnapshot = await target.vault.snapshot()
        XCTAssertEqual(afterSnapshot.pools, beforeSnapshot.pools)
        XCTAssertEqual(target.keychain.snapshotSecrets(), beforeSecrets)
    }

    func testShortPassphraseRejectedAndMergeSkipsDuplicateSlugsAndConflictingEnvTargets() async throws {
        let source = makeHarness()
        let sharedEnvPath = try AbsoluteFilePath(tempDir.appendingPathComponent("shared.env").path)

        let dupSlugPool = try await source.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("dup-slug"),
                displayName: "Dup Slug From Backup",
                accessPolicy: .autoApprove
            )
        )
        _ = try await source.vault.addKey(
            poolID: dupSlugPool.id,
            label: "Dup Key",
            secret: try SecretMaterial("sk-dup-slug-key-111122223333")
        )

        let envConflictPool = try await source.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("env-conflict-backup"),
                displayName: "Env Conflict From Backup",
                accessPolicy: .autoApprove,
                envSyncTargets: [
                    EnvSyncTarget(
                        filePath: sharedEnvPath,
                        variableName: try EnvVarName("SHARED_API_KEY"),
                        format: .dotenv
                    ),
                ]
            )
        )
        _ = try await source.vault.addKey(
            poolID: envConflictPool.id,
            label: "Env Conflict Key",
            secret: try SecretMaterial("sk-env-conflict-444455556666")
        )

        let freshPool = try await source.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("fresh-imported"),
                displayName: "Fresh Imported",
                accessPolicy: .autoApprove
            )
        )
        let missingSlot = try await source.vault.addKey(
            poolID: freshPool.id,
            label: "Missing Slot",
            secret: try SecretMaterial("sk-missing-slot-777788889999")
        )
        _ = try await source.vault.addKey(
            poolID: freshPool.id,
            label: "Present Slot",
            secret: try SecretMaterial("sk-present-slot-000011112222")
        )
        source.keychain.removeExternally(missingSlot.id)

        let shortPass = try SecretMaterial("short11char")
        do {
            _ = try await source.vault.exportEncryptedBackup(passphrase: shortPass)
            XCTFail("Expected backupPassphraseTooShort")
        } catch {
            XCTAssertEqual(error, .backupPassphraseTooShort(minLength: 12))
        }

        let validPass = try SecretMaterial("valid-backup-passphrase-123")
        let encrypted = try await source.vault.exportEncryptedBackup(passphrase: validPass)

        let target = makeHarness()
        let existingDup = try await target.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("dup-slug"),
                displayName: "Local Original",
                accessPolicy: .hidden
            )
        )
        _ = try await target.vault.addKey(
            poolID: existingDup.id,
            label: "Local Key",
            secret: try SecretMaterial("sk-local-original-111122223333")
        )

        let existingEnvOwner = try await target.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("local-env-owner"),
                displayName: "Local Env Owner",
                accessPolicy: .autoApprove,
                envSyncTargets: [
                    EnvSyncTarget(
                        filePath: sharedEnvPath,
                        variableName: try EnvVarName("SHARED_API_KEY"),
                        format: .dotenv
                    ),
                ]
            )
        )
        _ = try await target.vault.addKey(
            poolID: existingEnvOwner.id,
            label: "Owner Key",
            secret: try SecretMaterial("sk-local-env-owner-444455556666")
        )

        let report = try await target.vault.importEncryptedBackup(
            encrypted,
            passphrase: validPass,
            mode: .merge
        )
        XCTAssertEqual(report.importedPoolCount, 1)
        XCTAssertEqual(report.importedKeyCount, 1)
        XCTAssertEqual(report.skippedMissingSecretsCount, 1)
        XCTAssertEqual(
            report.skippedPoolSlugs,
            [try PoolSlug("dup-slug"), try PoolSlug("env-conflict-backup")]
        )

        let snap = await target.vault.snapshot()
        XCTAssertEqual(snap.pools.count, 3)
        XCTAssertEqual(snap.pool(slug: try PoolSlug("dup-slug"))?.displayName, "Local Original")
        XCTAssertNil(snap.pool(slug: try PoolSlug("env-conflict-backup")))
        XCTAssertEqual(snap.pool(slug: try PoolSlug("fresh-imported"))?.slots.count, 1)
    }

    func testStatePersistFailureRollsBackNewlyWrittenKeychainItemsAndPreservesExistingVault() async throws {
        let source = makeHarness()
        let pool = try await source.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("rollback-src"),
                displayName: "Rollback Source",
                accessPolicy: .autoApprove
            )
        )
        _ = try await source.vault.addKey(
            poolID: pool.id,
            label: "Source Key",
            secret: try SecretMaterial("sk-rollback-src-111122223333")
        )

        let passphrase = try SecretMaterial("rollback-passphrase-2027")
        let encrypted = try await source.vault.exportEncryptedBackup(passphrase: passphrase)

        let target = makeHarness()
        let localPool = try await target.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("local-keep"),
                displayName: "Local Keep",
                accessPolicy: .autoApprove
            )
        )
        let localKey = try await target.vault.addKey(
            poolID: localPool.id,
            label: "Local Key",
            secret: try SecretMaterial("sk-local-keep-444455556666")
        )

        target.stateStore.failNextSave = true
        do {
            _ = try await target.vault.importEncryptedBackup(
                encrypted,
                passphrase: passphrase,
                mode: .replaceAll
            )
            XCTFail("Expected storageError on injected save failure")
        } catch {
            XCTAssertEqual(error, .storageError("injected backup restore save failure"))
        }

        let afterFailSnap = await target.vault.snapshot()
        XCTAssertEqual(afterFailSnap.pools.map(\.slug), [localPool.slug])
        XCTAssertEqual(try target.keychain.allStoredKeyIDs(), [localKey.id])
    }

    func testFileExportAndImportEnforcePermissionsAndRefuseSymlinksAndNonRegularFiles() async throws {
        let source = makeHarness()
        let pool = try await source.vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("file-backup"),
                displayName: "File Backup",
                accessPolicy: .autoApprove
            )
        )
        _ = try await source.vault.addKey(
            poolID: pool.id,
            label: "File Key",
            secret: try SecretMaterial("sk-file-backup-key-111122223333")
        )

        let passphrase = try SecretMaterial("file-io-passphrase-secure")
        let backupURL = tempDir.appendingPathComponent("vault.svbackup")
        let backupPath = try AbsoluteFilePath(backupURL.path)

        try await source.vault.exportEncryptedBackupToFile(at: backupPath, passphrase: passphrase)

        var st = stat()
        XCTAssertEqual(lstat(backupURL.path, &st), 0)
        XCTAssertEqual(st.st_mode & S_IFMT, S_IFREG)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)

        let decoyURL = tempDir.appendingPathComponent("decoy.txt")
        let decoyBytes = Data("untouched-decoy".utf8)
        try decoyBytes.write(to: decoyURL)
        let exportLinkURL = tempDir.appendingPathComponent("export-link.svbackup")
        XCTAssertEqual(symlink(decoyURL.path, exportLinkURL.path), 0)

        let exportLinkPath = try AbsoluteFilePath(exportLinkURL.path)
        do {
            try await source.vault.exportEncryptedBackupToFile(
                at: exportLinkPath,
                passphrase: passphrase
            )
            XCTFail("Expected symlink export refusal")
        } catch {
            if case .storageError(let msg) = error {
                XCTAssertTrue(msg.lowercased().contains("symlink"))
            } else {
                XCTFail("Expected storageError for symlink export, got \(error)")
            }
        }
        XCTAssertEqual(try Data(contentsOf: decoyURL), decoyBytes)

        let target = makeHarness()
        let importLinkURL = tempDir.appendingPathComponent("import-link.svbackup")
        XCTAssertEqual(symlink(backupURL.path, importLinkURL.path), 0)

        let importLinkPath = try AbsoluteFilePath(importLinkURL.path)
        do {
            _ = try await target.vault.importEncryptedBackupFromFile(
                at: importLinkPath,
                passphrase: passphrase,
                mode: .merge
            )
            XCTFail("Expected symlink import refusal")
        } catch {
            if case .storageError(let msg) = error {
                XCTAssertTrue(msg.lowercased().contains("symlink"))
            } else {
                XCTFail("Expected storageError for symlink import, got \(error)")
            }
        }

        let dirPath = try AbsoluteFilePath(tempDir.path)
        do {
            _ = try await target.vault.importEncryptedBackupFromFile(
                at: dirPath,
                passphrase: passphrase,
                mode: .merge
            )
            XCTFail("Expected non-regular file import refusal")
        } catch {
            if case .storageError = error {
            } else {
                XCTFail("Expected storageError for directory import, got \(error)")
            }
        }

        let fifoURL = tempDir.appendingPathComponent("named-pipe.svbackup")
        XCTAssertEqual(mkfifo(fifoURL.path, 0o600), 0)
        let fifoPath = try AbsoluteFilePath(fifoURL.path)
        do {
            _ = try await target.vault.importEncryptedBackupFromFile(
                at: fifoPath,
                passphrase: passphrase,
                mode: .merge
            )
            XCTFail("Expected FIFO import refusal without blocking")
        } catch {
            if case .storageError(let msg) = error {
                XCTAssertTrue(msg.lowercased().contains("regular file"), "Unexpected error: \(msg)")
            } else {
                XCTFail("Expected storageError for FIFO import, got \(error)")
            }
        }

        let report = try await target.vault.importEncryptedBackupFromFile(
            at: backupPath,
            passphrase: passphrase,
            mode: .merge
        )
        XCTAssertEqual(report.importedPoolCount, 1)
        XCTAssertEqual(report.importedKeyCount, 1)

        let restoredSnap = await target.vault.snapshot()
        let restoredPool = try XCTUnwrap(restoredSnap.pool(slug: pool.slug))
        let restoredSecret = try await target.vault.revealSecret(
            poolID: restoredPool.id,
            keyID: try XCTUnwrap(restoredPool.activeKeyID)
        )
        XCTAssertEqual(restoredSecret.exposeUTF8(), "sk-file-backup-key-111122223333")
    }
}
