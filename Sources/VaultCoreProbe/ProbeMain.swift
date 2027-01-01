import Darwin
import Foundation
import Security
import VaultCore
import VaultDomain

private struct ProbeError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private enum ProbeMode {
    case smoke
    case keychainCRUD
    case concurrentExhaustion
    case envSyncAtomic
    case envSymlinkAttack
    case singleInstance
    case checkLock(String)
    case secretLeakAudit
    case sunPathFallback
    case auditRotation
    case crashReconcile
    case bench(Int)
}

@main
struct ProbeMain {
    static func main() async {
        do {
            try await run(arguments: Array(CommandLine.arguments.dropFirst()))
        } catch {
            fputs("ERROR: \(error)\n", stderr)
            Foundation.exit(1)
        }
    }

    private static func run(arguments: [String]) async throws {
        var appSupportPath: String?
        var keychainService: String?
        var mode: ProbeMode?

        var index = 0
        while index < arguments.count {
            let arg = arguments[index]
            switch arg {
            case "--app-support":
                guard index + 1 < arguments.count else { throw ProbeError("Missing value for --app-support") }
                appSupportPath = arguments[index + 1]
                index += 2
            case "--keychain-service":
                guard index + 1 < arguments.count else { throw ProbeError("Missing value for --keychain-service") }
                keychainService = arguments[index + 1]
                index += 2
            case "--smoke":
                mode = .smoke
                index += 1
            case "--keychain-crud":
                mode = .keychainCRUD
                index += 1
            case "--concurrent-exhaustion":
                mode = .concurrentExhaustion
                index += 1
            case "--env-sync-atomic":
                mode = .envSyncAtomic
                index += 1
            case "--env-symlink-attack":
                mode = .envSymlinkAttack
                index += 1
            case "--single-instance":
                mode = .singleInstance
                index += 1
            case "--check-lock":
                guard index + 1 < arguments.count else { throw ProbeError("Missing value for --check-lock") }
                mode = .checkLock(arguments[index + 1])
                index += 2
            case "--secret-leak-audit":
                mode = .secretLeakAudit
                index += 1
            case "--sun-path-fallback":
                mode = .sunPathFallback
                index += 1
            case "--audit-rotation":
                mode = .auditRotation
                index += 1
            case "--crash-reconcile":
                mode = .crashReconcile
                index += 1
            case "--bench":
                var iterations = 50
                if index + 1 < arguments.count, let parsed = Int(arguments[index + 1]), parsed > 0 {
                    iterations = parsed
                    index += 2
                } else {
                    index += 1
                }
                mode = .bench(iterations)
            default:
                throw ProbeError("Unknown argument: \(arg)")
            }
        }

        guard let selectedMode = mode else {
            throw ProbeError("No mode flag provided")
        }

        if case .checkLock(let lockPath) = selectedMode {
            try runCheckLock(lockPath: lockPath)
            return
        }

        let runID = UUID().uuidString.lowercased()
        let appSupportURL = URL(
            fileURLWithPath: appSupportPath ?? "/tmp/vault-core-probe-\(runID)",
            isDirectory: true
        )
        let serviceName = keychainService ?? "com.choguun.osx-secret-vault-mcp.probe.\(runID)"

        defer {
            cleanupKeychainService(serviceName)
        }

        switch selectedMode {
        case .smoke:
            try await runSmoke(appSupport: appSupportURL, service: serviceName)
        case .keychainCRUD:
            try await runKeychainCRUD(appSupport: appSupportURL, service: serviceName)
        case .concurrentExhaustion:
            try await runConcurrentExhaustion(appSupport: appSupportURL, service: serviceName)
        case .envSyncAtomic:
            try await runEnvSyncAtomic(appSupport: appSupportURL, service: serviceName)
        case .envSymlinkAttack:
            try await runEnvSymlinkAttack(appSupport: appSupportURL, service: serviceName)
        case .singleInstance:
            try runSingleInstance(appSupport: appSupportURL)
        case .checkLock:
            break
        case .secretLeakAudit:
            try await runSecretLeakAudit(appSupport: appSupportURL, service: serviceName)
        case .sunPathFallback:
            try runSunPathFallback(appSupport: appSupportURL)
        case .auditRotation:
            try await runAuditRotation(appSupport: appSupportURL, service: serviceName)
        case .crashReconcile:
            try await runCrashReconcile(appSupport: appSupportURL, service: serviceName)
        case .bench(let iterations):
            try await runBench(appSupport: appSupportURL, service: serviceName, iterations: iterations)
        }
    }

    private static func makePeer(clientName: String = "probe-agent") -> AgentPeer {
        AgentPeer(
            pid: getpid(),
            executablePath: CommandLine.arguments[0],
            displayName: "VaultCoreProbe",
            viaSelfRelay: false,
            uid: getuid(),
            reportedClientName: clientName,
            reportedClientVersion: "1.0"
        )
    }

    private static func runSmoke(appSupport: URL, service: String) async throws {
        let paths = try VaultPaths.resolve(appSupportDirectory: appSupport)
        let envPath = try AbsoluteFilePath(appSupport.appendingPathComponent("smoke.env").path)
        let envTarget = EnvSyncTarget(
            filePath: envPath,
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .dotenv
        )

        let vault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("openai-smoke"),
                displayName: "OpenAI Smoke",
                accessPolicy: .autoApprove,
                envSyncTargets: [envTarget]
            )
        )

        let raw1 = "sk-smoke-primary-1111222233334444"
        let raw2 = "sk-smoke-backup-5555666677778888"
        let slot1 = try await vault.addKey(poolID: pool.id, label: "Primary", secret: try SecretMaterial(raw1))
        let slot2 = try await vault.addKey(poolID: pool.id, label: "Backup", secret: try SecretMaterial(raw2))

        let caller = CallerIdentity.mcpAgent(makePeer())
        let lease = try await vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        guard lease.keyID == slot1.id && lease.secret.exposeUTF8() == raw1 else {
            throw ProbeError("Expected slot1 on initial fetch")
        }

        let outcomes = try await withThrowingTaskGroup(of: QuotaRotationOutcome.self) { group in
            for _ in 0..<2 {
                group.addTask {
                    try await vault.reportQuotaExhausted(
                        slug: pool.slug,
                        keyID: slot1.id,
                        reason: .quotaExceeded,
                        caller: caller
                    )
                }
            }
            var collected: [QuotaRotationOutcome] = []
            for try await outcome in group {
                collected.append(outcome)
            }
            return collected
        }

        var rotatedCount = 0
        var deduplicatedCount = 0
        for outcome in outcomes {
            switch outcome {
            case .rotated(let previous, let active):
                guard previous == slot1.id && active.keyID == slot2.id && active.secret.exposeUTF8() == raw2 else {
                    throw ProbeError("Unexpected rotated lease")
                }
                rotatedCount += 1
            case .alreadyRotated(let reported, let active):
                guard reported == slot1.id && active.keyID == slot2.id && active.secret.exposeUTF8() == raw2 else {
                    throw ProbeError("Unexpected alreadyRotated lease")
                }
                deduplicatedCount += 1
            default:
                throw ProbeError("Unexpected quota outcome in smoke test")
            }
        }
        guard rotatedCount == 1 && deduplicatedCount == 1 else {
            throw ProbeError("Expected 1 rotated and 1 alreadyRotated, got \(rotatedCount)/\(deduplicatedCount)")
        }

        let envContent = try String(contentsOf: envPath.fileURL, encoding: .utf8)
        guard envContent.contains("OPENAI_API_KEY='\(raw2)'") else {
            throw ProbeError(".env file did not contain rotated key 2")
        }

        try assertNoSecretLeak(in: [paths.metadataFile.rawValue, paths.auditLogFile.rawValue], secrets: [raw1, raw2])

        try await vault.deletePool(id: pool.id)
        let remaining = try countKeychainItems(service: service)
        guard remaining == 0 else {
            throw ProbeError("Expected 0 remaining Keychain items after deletePool, found \(remaining)")
        }

        print("SMOKE_OK rotated=\(rotatedCount) already_rotated=\(deduplicatedCount) active_key=\(slot2.id) env_synced=true leaked_secrets=0 remaining_keychain_items=0")
    }

    private static func runKeychainCRUD(appSupport: URL, service: String) async throws {
        let vault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("keychain-crud"),
                displayName: "Keychain CRUD",
                accessPolicy: .autoApprove
            )
        )

        let raw1 = "sk-kc-crud-initial-111122223333"
        let raw2 = "sk-kc-crud-updated-999988887777"
        let slot = try await vault.addKey(poolID: pool.id, label: "CRUD Key", secret: try SecretMaterial(raw1))
        print("KEYCHAIN_ADD status=0 key_id=\(slot.id)")

        let read1 = try await vault.revealSecret(poolID: pool.id, keyID: slot.id)
        guard read1.exposeUTF8() == raw1 else {
            throw ProbeError("Read value mismatch after add")
        }
        print("KEYCHAIN_READ status=0 matched=true")

        _ = try await vault.replaceKeySecret(poolID: pool.id, keyID: slot.id, secret: try SecretMaterial(raw2))
        let read2 = try await vault.revealSecret(poolID: pool.id, keyID: slot.id)
        guard read2.exposeUTF8() == raw2 else {
            throw ProbeError("Read value mismatch after update")
        }
        print("KEYCHAIN_UPDATE status=0 matched=true")

        let freshVault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let report = await freshVault.lastReconciliationReport()
        let listedCount = try countKeychainItems(service: service)
        guard listedCount == 1 && !report.hasFindings else {
            throw ProbeError("Attribute-only list mismatch: count=\(listedCount) report=\(report)")
        }
        print("KEYCHAIN_LIST_ATTRIBUTES status=0 count=\(listedCount)")

        try await freshVault.deleteKey(poolID: pool.id, keyID: slot.id)
        let remaining = try countKeychainItems(service: service)
        guard remaining == 0 else {
            throw ProbeError("Expected 0 items after delete, found \(remaining)")
        }
        print("KEYCHAIN_DELETE status=0 remaining=\(remaining)")
    }

    private static func runConcurrentExhaustion(appSupport: URL, service: String) async throws {
        let vault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("concurrent-pool"),
                displayName: "Concurrent Pool",
                accessPolicy: .autoApprove
            )
        )
        let raw1 = "sk-conc-key-1-aaaaaaaa11111111"
        let raw2 = "sk-conc-key-2-bbbbbbbb22222222"
        let raw3 = "sk-conc-key-3-cccccccc33333333"
        let k1 = try await vault.addKey(poolID: pool.id, label: "Key 1", secret: try SecretMaterial(raw1))
        let k2 = try await vault.addKey(poolID: pool.id, label: "Key 2", secret: try SecretMaterial(raw2))
        let k3 = try await vault.addKey(poolID: pool.id, label: "Key 3", secret: try SecretMaterial(raw3))
        let caller = CallerIdentity.mcpAgent(makePeer())

        let outcomes = try await withThrowingTaskGroup(of: QuotaRotationOutcome.self) { group in
            for _ in 0..<8 {
                group.addTask {
                    try await vault.reportQuotaExhausted(
                        slug: pool.slug,
                        keyID: k1.id,
                        reason: .rateLimit429,
                        caller: caller
                    )
                }
            }
            var list: [QuotaRotationOutcome] = []
            for try await item in group {
                list.append(item)
            }
            return list
        }

        var rotated = 0
        var alreadyRotated = 0
        for outcome in outcomes {
            switch outcome {
            case .rotated(let prev, let active):
                guard prev == k1.id && active.keyID == k2.id && active.secret.exposeUTF8() == raw2 else {
                    throw ProbeError("Rotated to wrong key")
                }
                rotated += 1
            case .alreadyRotated(let rep, let active):
                guard rep == k1.id && active.keyID == k2.id && active.secret.exposeUTF8() == raw2 else {
                    throw ProbeError("Deduplicated to wrong key")
                }
                alreadyRotated += 1
            default:
                throw ProbeError("Unexpected outcome in concurrent exhaustion")
            }
        }

        let snap = await vault.snapshot()
        let updatedPool = snap.pool(id: pool.id)
        guard rotated == 1 && alreadyRotated == 7 && updatedPool?.activeKeyID == k2.id && updatedPool?.activeKeyID != k3.id else {
            throw ProbeError("Concurrent exhaustion invariant failed: rotated=\(rotated) already=\(alreadyRotated) active=\(String(describing: updatedPool?.activeKeyID))")
        }
        print("CONCURRENT_EXHAUSTION_OK tasks=8 rotated=\(rotated) already_rotated=\(alreadyRotated) active_key=\(k2.id) key3_untouched=true")
    }

    private static func runEnvSyncAtomic(appSupport: URL, service: String) async throws {
        _ = try VaultPaths.resolve(appSupportDirectory: appSupport)
        let envURL = appSupport.appendingPathComponent("atomic.env")
        let initialContent = """
        # Header comment preserved
        KEEP_ME=unchanged_value

        OPENAI_API_KEY='sk-old-placeholder'
        # Trailing comment
        """ + "\n"
        try initialContent.write(to: envURL, atomically: true, encoding: .utf8)
        guard chmod(envURL.path, 0o640) == 0 else {
            throw ProbeError("Failed to chmod 0640 on \(envURL.path)")
        }

        let envPath = try AbsoluteFilePath(envURL.path)
        let target = EnvSyncTarget(
            filePath: envPath,
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .dotenv
        )

        let vault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("env-atomic"),
                displayName: "Env Atomic",
                accessPolicy: .autoApprove,
                envSyncTargets: [target]
            )
        )
        let raw1 = "sk-atomic-env-value-111122223333"
        let slot1 = try await vault.addKey(poolID: pool.id, label: "Key 1", secret: try SecretMaterial(raw1))

        let afterFirst = try String(contentsOf: envURL, encoding: .utf8)
        guard afterFirst.contains("# Header comment preserved"),
              afterFirst.contains("KEEP_ME=unchanged_value"),
              afterFirst.contains("# Trailing comment"),
              afterFirst.contains("OPENAI_API_KEY='\(raw1)'")
        else {
            throw ProbeError("Updated .env did not preserve comments or update key")
        }

        var stBefore = stat()
        guard lstat(envURL.path, &stBefore) == 0 else {
            throw ProbeError("lstat failed after first sync")
        }
        let modeOctal = stBefore.st_mode & 0o777
        guard modeOctal == 0o640 else {
            throw ProbeError("Expected mode 0640, got \(String(modeOctal, radix: 8))")
        }

        try await Task.sleep(for: .milliseconds(25))
        let secondStatuses = try await vault.retryEnvSync(poolID: pool.id)
        guard secondStatuses.count == 1, case .unchanged(let unchangedKeyID, _) = secondStatuses[0], unchangedKeyID == slot1.id else {
            throw ProbeError("Expected .unchanged on second identical sync, got \(secondStatuses)")
        }

        var stAfter = stat()
        guard lstat(envURL.path, &stAfter) == 0 else {
            throw ProbeError("lstat failed after second sync")
        }
        let sameInode = stBefore.st_ino == stAfter.st_ino
        let sameMtime = stBefore.st_mtimespec.tv_sec == stAfter.st_mtimespec.tv_sec
            && stBefore.st_mtimespec.tv_nsec == stAfter.st_mtimespec.tv_nsec
        guard sameInode && sameMtime else {
            throw ProbeError("Second unchanged sync modified inode or mtime")
        }

        print("ENV_SYNC_ATOMIC_OK mode=0640 comments_preserved=true second_sync=unchanged inode_unchanged=true mtime_unchanged=true")
    }

    private static func runEnvSymlinkAttack(appSupport: URL, service: String) async throws {
        _ = try VaultPaths.resolve(appSupportDirectory: appSupport)
        let decoyURL = appSupport.appendingPathComponent("decoy.env")
        let linkURL = appSupport.appendingPathComponent("symlink-target.env")
        let decoyOriginal = "DECOY_VALUE=must_remain_untouched\n"
        try decoyOriginal.write(to: decoyURL, atomically: true, encoding: .utf8)
        _ = unlink(linkURL.path)
        guard symlink(decoyURL.path, linkURL.path) == 0 else {
            throw ProbeError("Failed to create symlink at \(linkURL.path)")
        }

        let target = EnvSyncTarget(
            filePath: try AbsoluteFilePath(linkURL.path),
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .dotenv
        )
        let vault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("symlink-test"),
                displayName: "Symlink Test",
                accessPolicy: .autoApprove,
                envSyncTargets: [target]
            )
        )
        _ = try await vault.addKey(poolID: pool.id, label: "Key 1", secret: try SecretMaterial("sk-symlink-attack-1234567890"))

        let statuses = try await vault.retryEnvSync(poolID: pool.id)
        guard statuses.count == 1, case .failed(_, .symlinkTargetRejected) = statuses[0] else {
            throw ProbeError("Expected .symlinkTargetRejected, got \(statuses)")
        }

        let decoyAfter = try String(contentsOf: decoyURL, encoding: .utf8)
        guard decoyAfter == decoyOriginal else {
            throw ProbeError("Decoy file bytes were modified!")
        }

        print("ENV_SYMLINK_ATTACK_OK status=symlinkTargetRejected decoy_untouched=true")
    }

    private static func runSingleInstance(appSupport: URL) throws {
        let paths = try VaultPaths.resolve(appSupportDirectory: appSupport)
        guard let guardHandle = try SingleInstanceGuard.acquire(paths: paths) else {
            throw ProbeError("Primary process failed to acquire instance lock")
        }

        let heldOutput = try spawnCheckLock(lockPath: paths.instanceLockFile.rawValue)
        guard heldOutput.contains("LOCK_HELD") else {
            throw ProbeError("Expected second process to report LOCK_HELD, got: \(heldOutput)")
        }

        guardHandle.release()

        let acquiredOutput = try spawnCheckLock(lockPath: paths.instanceLockFile.rawValue)
        guard acquiredOutput.contains("LOCK_ACQUIRED") else {
            throw ProbeError("Expected third process to report LOCK_ACQUIRED after release, got: \(acquiredOutput)")
        }

        print("SINGLE_INSTANCE_OK second_process=LOCK_HELD after_release=LOCK_ACQUIRED lock_file=\(paths.instanceLockFile.rawValue)")
    }

    private static func runCheckLock(lockPath: String) throws {
        let path = try AbsoluteFilePath(lockPath)
        if let acquired = try SingleInstanceGuard.acquire(at: path) {
            acquired.release()
            print("LOCK_ACQUIRED")
        } else {
            print("LOCK_HELD")
        }
    }

    private static func spawnCheckLock(lockPath: String) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
        process.arguments = ["--check-lock", lockPath]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard process.terminationStatus == 0 else {
            throw ProbeError("Child --check-lock exited \(process.terminationStatus): \(text)")
        }
        return text
    }

    private static func runSecretLeakAudit(appSupport: URL, service: String) async throws {
        let paths = try VaultPaths.resolve(appSupportDirectory: appSupport)
        let vault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("leak-audit"),
                displayName: "Leak Audit",
                accessPolicy: .autoApprove
            )
        )
        let raw1 = "sk-leak-audit-alpha-9988776655443322"
        let raw2 = "sk-leak-audit-beta-1122334455667788"
        let raw3 = "sk-leak-audit-gamma-5566778899001122"
        let k1 = try await vault.addKey(poolID: pool.id, label: "Alpha", secret: try SecretMaterial(raw1))
        let k2 = try await vault.addKey(poolID: pool.id, label: "Beta", secret: try SecretMaterial(raw2))
        let caller = CallerIdentity.mcpAgent(makePeer())

        _ = try await vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        _ = try await vault.reportQuotaExhausted(slug: pool.slug, keyID: k1.id, reason: .quotaExceeded, caller: caller)
        _ = try await vault.replaceKeySecret(poolID: pool.id, keyID: k2.id, secret: try SecretMaterial(raw3))
        _ = try await vault.revealSecret(poolID: pool.id, keyID: k2.id)
        try await vault.deleteKey(poolID: pool.id, keyID: k1.id)
        try await vault.deletePool(id: pool.id)

        try assertNoSecretLeak(
            in: [paths.metadataFile.rawValue, paths.auditLogFile.rawValue],
            secrets: [raw1, raw2, raw3]
        )

        let stateMode = try posixMode(of: paths.metadataFile.rawValue)
        let auditMode = try posixMode(of: paths.auditLogFile.rawValue)
        let dirMode = try posixMode(of: paths.appSupportDirectory.path)
        guard stateMode == 0o600 && auditMode == 0o600 && dirMode == 0o700 else {
            throw ProbeError(
                "Unexpected POSIX modes: state=\(String(stateMode, radix: 8)) audit=\(String(auditMode, radix: 8)) dir=\(String(dirMode, radix: 8))"
            )
        }

        print("SECRET_LEAK_AUDIT_OK raw_secret_matches=0 state_mode=0600 audit_mode=0600 dir_mode=0700")
    }

    private static func runSunPathFallback(appSupport: URL) throws {
        var targetURL = appSupport
        let candidateLength = targetURL.appendingPathComponent("run/v.sock").path.utf8.count
        if candidateLength <= VaultPaths.maxSocketPathUTF8Bytes {
            let segment = String(repeating: "a", count: 60)
            targetURL = targetURL
                .appendingPathComponent(segment, isDirectory: true)
                .appendingPathComponent(segment, isDirectory: true)
        }

        let paths = try VaultPaths.resolve(appSupportDirectory: targetURL)
        let byteLen = paths.socketPath.rawValue.utf8.count
        guard paths.usesFallbackSocketDirectory else {
            throw ProbeError("Expected fallback socket directory for path of length \(targetURL.path.utf8.count)")
        }
        guard byteLen <= VaultPaths.maxSocketPathUTF8Bytes else {
            throw ProbeError("Fallback socket path too long: \(byteLen) bytes")
        }

        let fallbackDir = paths.socketPath.fileURL.deletingLastPathComponent().path
        var st = stat()
        guard lstat(fallbackDir, &st) == 0 else {
            throw ProbeError("lstat failed on fallback dir \(fallbackDir)")
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == getuid(),
              (st.st_mode & 0o777) == 0o700
        else {
            throw ProbeError("Fallback dir failed security checks: \(fallbackDir)")
        }

        print("SUN_PATH_FALLBACK_OK input_len=\(targetURL.path.utf8.count) socket_path=\(paths.socketPath.rawValue) socket_bytes=\(byteLen) fallback_dir_mode=0700")
    }

    private static func runAuditRotation(appSupport: URL, service: String) async throws {
        let paths = try VaultPaths.resolve(appSupportDirectory: appSupport)
        let vault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("audit-rot"),
                displayName: "Audit Rotation",
                accessPolicy: .autoApprove
            )
        )
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Audit Key",
            secret: try SecretMaterial("sk-audit-rotation-key-1234567890")
        )

        let padding = String(repeating: "x", count: 32_768)
        let peer = makePeer(clientName: padding)
        let caller = CallerIdentity.mcpAgent(peer)

        let bytesForFourRotations = 21_500_000
        let approxBytesPerEvent = 33_200
        let iterations = (bytesForFourRotations / approxBytesPerEvent) + 10
        for _ in 0..<iterations {
            _ = try await vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        }

        let dirItems = try FileManager.default.contentsOfDirectory(atPath: paths.appSupportDirectory.path)
        let auditFiles = dirItems.filter { $0.hasPrefix("audit.jsonl") }.sorted()
        let archives = auditFiles.filter { $0 != "audit.jsonl" }

        guard FileManager.default.fileExists(atPath: paths.auditLogFile.rawValue) else {
            throw ProbeError("Active audit.jsonl missing after rotation")
        }
        guard !archives.isEmpty && archives.count <= 3 else {
            throw ProbeError("Expected 1...3 rotated archives, found \(archives)")
        }
        guard !archives.contains("audit.jsonl.4") else {
            throw ProbeError("Archive cap exceeded: audit.jsonl.4 exists")
        }

        let recent = try await vault.recentAuditEvents(limit: 25, poolID: pool.id)
        guard recent.count == 25 else {
            throw ProbeError("Expected 25 recent audit events, got \(recent.count)")
        }
        for pair in zip(recent, recent.dropFirst()) {
            guard pair.0.timestamp >= pair.1.timestamp else {
                throw ProbeError("Recent audit events are not newest-first")
            }
        }

        print("AUDIT_ROTATION_OK events_written=\(iterations) archives=\(archives.count) files=\(auditFiles.joined(separator: ","))")
    }

    private static func runCrashReconcile(appSupport: URL, service: String) async throws {
        let vault1 = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault1.createPool(
            CreatePoolInput(
                slug: try PoolSlug("reconcile-pool"),
                displayName: "Reconcile Pool",
                accessPolicy: .autoApprove
            )
        )
        let k1 = try await vault1.addKey(
            poolID: pool.id,
            label: "Missing Key",
            secret: try SecretMaterial("sk-reconcile-missing-111122223333")
        )
        let k2 = try await vault1.addKey(
            poolID: pool.id,
            label: "Healthy Key",
            secret: try SecretMaterial("sk-reconcile-healthy-444455556666")
        )

        try externalDeleteKeychainItem(service: service, keyID: k1.id)
        let orphanID = KeyID()
        try externalAddKeychainItem(service: service, keyID: orphanID, value: "sk-reconcile-orphan-777788889999")

        let vault2 = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let report = await vault2.lastReconciliationReport()
        guard report.newlyMissingKeys == [k1.id] else {
            throw ProbeError("Expected newlyMissingKeys=[\(k1.id)], got \(report.newlyMissingKeys)")
        }
        guard report.orphanedKeyIDs == [orphanID] else {
            throw ProbeError("Expected orphanedKeyIDs=[\(orphanID)], got \(report.orphanedKeyIDs)")
        }

        guard try externalKeychainItemExists(service: service, keyID: orphanID) else {
            throw ProbeError("Orphan Keychain item was unexpectedly deleted")
        }

        let snap = await vault2.snapshot()
        guard let reconciledPool = snap.pool(id: pool.id),
              reconciledPool.activeKeyID == k2.id,
              let slot1 = reconciledPool.slots.first(where: { $0.id == k1.id }),
              case .missingFromKeychain = slot1.availability
        else {
            throw ProbeError("Reconciled pool did not mark k1 missing and promote k2")
        }

        print("CRASH_RECONCILE_OK newly_missing=\(k1.id) orphan=\(orphanID) orphan_preserved=true promoted_active=\(k2.id)")
    }

    private static func runBench(appSupport: URL, service: String, iterations: Int) async throws {
        _ = try VaultPaths.resolve(appSupportDirectory: appSupport)
        let envPath = try AbsoluteFilePath(appSupport.appendingPathComponent("bench.env").path)
        let target = EnvSyncTarget(
            filePath: envPath,
            variableName: try EnvVarName("BENCH_API_KEY"),
            format: .dotenv
        )

        let vault = try await Vault.live(
            appSupportDirectory: appSupport,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("bench-pool"),
                displayName: "Bench Pool",
                accessPolicy: .autoApprove,
                envSyncTargets: [target]
            )
        )
        let k1 = try await vault.addKey(poolID: pool.id, label: "Bench 1", secret: try SecretMaterial("sk-bench-one-1111222233334444"))
        let k2 = try await vault.addKey(poolID: pool.id, label: "Bench 2", secret: try SecretMaterial("sk-bench-two-5555666677778888"))
        _ = try await vault.addKey(poolID: pool.id, label: "Bench 3", secret: try SecretMaterial("sk-bench-three-9999000011112222"))

        let caller = CallerIdentity.mcpAgent(makePeer(clientName: "bench"))
        let clock = ContinuousClock()

        for _ in 0..<3 {
            _ = try await vault.fetchActiveSecret(slug: pool.slug, caller: caller)
        }

        var fetchSamplesMs: [Double] = []
        fetchSamplesMs.reserveCapacity(iterations)
        for _ in 0..<iterations {
            let start = clock.now
            _ = try await vault.fetchActiveSecret(slug: pool.slug, caller: caller)
            let elapsed = clock.now - start
            fetchSamplesMs.append(durationToMilliseconds(elapsed))
        }

        var activeKeyID = k1.id
        for _ in 0..<2 {
            let outcome = try await vault.reportQuotaExhausted(slug: pool.slug, keyID: activeKeyID, caller: caller)
            if case .rotated(let prev, let lease) = outcome {
                _ = try await vault.resetCooldown(poolID: pool.id, keyID: prev)
                activeKeyID = lease.keyID
            }
        }

        var rotateSamplesMs: [Double] = []
        rotateSamplesMs.reserveCapacity(iterations)
        for _ in 0..<iterations {
            let start = clock.now
            let outcome = try await vault.reportQuotaExhausted(slug: pool.slug, keyID: activeKeyID, caller: caller)
            let elapsed = clock.now - start
            guard case .rotated(let prev, let lease) = outcome else {
                throw ProbeError("Expected .rotated during bench, got unexpected outcome for \(activeKeyID) (k2=\(k2.id))")
            }
            rotateSamplesMs.append(durationToMilliseconds(elapsed))
            _ = try await vault.resetCooldown(poolID: pool.id, keyID: prev)
            activeKeyID = lease.keyID
        }

        let fetchStats = percentileStats(fetchSamplesMs)
        let rotateStats = percentileStats(rotateSamplesMs)
        print(
            String(
                format: "BENCH_FETCH_ACTIVE_SECRET iterations=%d min=%.3fms p50=%.3fms p95=%.3fms max=%.3fms",
                iterations, fetchStats.min, fetchStats.p50, fetchStats.p95, fetchStats.max
            )
        )
        print(
            String(
                format: "BENCH_REPORT_QUOTA_EXHAUSTED_ENV_SYNC iterations=%d min=%.3fms p50=%.3fms p95=%.3fms max=%.3fms",
                iterations, rotateStats.min, rotateStats.p50, rotateStats.p95, rotateStats.max
            )
        )
    }

    private static func durationToMilliseconds(_ duration: Duration) -> Double {
        let components = duration.components
        return Double(components.seconds) * 1_000.0 + Double(components.attoseconds) / 1_000_000_000_000_000.0
    }

    private static func percentileStats(_ samples: [Double]) -> (min: Double, p50: Double, p95: Double, max: Double) {
        let sorted = samples.sorted()
        guard !sorted.isEmpty else { return (0, 0, 0, 0) }
        func pct(_ p: Double) -> Double {
            let idx = min(sorted.count - 1, max(0, Int(ceil(p * Double(sorted.count))) - 1))
            return sorted[idx]
        }
        return (sorted[0], pct(0.50), pct(0.95), sorted[sorted.count - 1])
    }

    private static func assertNoSecretLeak(in filePaths: [String], secrets: [String]) throws {
        for path in filePaths {
            guard FileManager.default.fileExists(atPath: path) else { continue }
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            for secret in secrets {
                if data.range(of: Data(secret.utf8)) != nil {
                    throw ProbeError("Raw secret leaked into \(path)")
                }
            }
        }
    }

    private static func posixMode(of path: String) throws -> mode_t {
        var st = stat()
        guard lstat(path, &st) == 0 else {
            throw ProbeError("lstat failed on \(path)")
        }
        return st.st_mode & 0o777
    }

    private static func countKeychainItems(service: String) throws -> Int {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return 0
        }
        guard status == errSecSuccess else {
            throw ProbeError("SecItemCopyMatching failed with status \(status)")
        }
        if let array = result as? [[String: Any]] {
            return array.count
        }
        if result is [String: Any] {
            return 1
        }
        return 0
    }

    private static func externalAddKeychainItem(service: String, keyID: KeyID, value: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: keyID.rawValue.uuidString,
            kSecAttrLabel as String: "External Orphan",
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: Data(value.utf8),
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw ProbeError("External SecItemAdd failed: \(status)")
        }
    }

    private static func externalDeleteKeychainItem(service: String, keyID: KeyID) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: keyID.rawValue.uuidString,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess else {
            throw ProbeError("External SecItemDelete failed: \(status)")
        }
    }

    private static func externalKeychainItemExists(service: String, keyID: KeyID) throws -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: keyID.rawValue.uuidString,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return false
        }
        guard status == errSecSuccess else {
            throw ProbeError("SecItemCopyMatching failed: \(status)")
        }
        return true
    }

    private static func cleanupKeychainService(_ service: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        for _ in 0..<10_000 {
            let status = SecItemDelete(query as CFDictionary)
            if status != errSecSuccess {
                break
            }
        }
    }
}
