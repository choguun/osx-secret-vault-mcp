import Darwin
import Foundation
import Security
import XCTest
import VaultCore
import VaultDomain
@testable import VaultMCP

final class MCPServerHostTests: XCTestCase {
    private var tempDirs: [URL] = []
    private var keychainServices: [String] = []

    override func tearDown() {
        for service in keychainServices {
            Self.cleanupKeychainService(service)
        }
        keychainServices.removeAll()
        for dir in tempDirs {
            try? FileManager.default.removeItem(at: dir)
        }
        tempDirs.removeAll()
        super.tearDown()
    }

    private func makeIsolatedWorkspace() throws -> (dir: URL, socketPath: AbsoluteFilePath, service: String) {
        let shortID = String(UUID().uuidString.lowercased().prefix(8))
        let dir = URL(fileURLWithPath: "/tmp/sv-t-\(shortID)", isDirectory: true)
        tempDirs.append(dir)
        let service = "com.choguun.osx-secret-vault-mcp.test.host.\(shortID)"
        keychainServices.append(service)
        let socketPath = try AbsoluteFilePath(dir.appendingPathComponent("run/v.sock").path)
        return (dir, socketPath, service)
    }

    func testSocketPermissions0600Parent0700AndCleanStopUnlink() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        let host = MCPServerHost(vault: vault, socketPath: socketPath)

        try await host.start()
        let runningStatus = await host.currentStatus()
        XCTAssertEqual(runningStatus.state, .running(socketPath: socketPath))

        var parentStat = stat()
        let parentDir = socketPath.fileURL.deletingLastPathComponent().path
        XCTAssertEqual(lstat(parentDir, &parentStat), 0)
        XCTAssertEqual(parentStat.st_mode & S_IFMT, S_IFDIR)
        XCTAssertEqual(parentStat.st_mode & 0o777, 0o700)
        XCTAssertEqual(parentStat.st_uid, getuid())

        var sockStat = stat()
        XCTAssertEqual(lstat(socketPath.rawValue, &sockStat), 0)
        XCTAssertEqual(sockStat.st_mode & S_IFMT, S_IFSOCK)
        XCTAssertEqual(sockStat.st_mode & 0o777, 0o600)

        await host.stop()
        let stoppedStatus = await host.currentStatus()
        XCTAssertEqual(stoppedStatus.state, .stopped)
        XCTAssertFalse(FileManager.default.fileExists(atPath: socketPath.rawValue))
    }

    func testStaleSocketRecoveryLiveListenerRejectionAndPathGuards() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )

        let runDir = socketPath.fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: runDir, withIntermediateDirectories: true)

        let staleFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(staleFD, 0)
        try Self.bindRawUnixSocket(fd: staleFD, path: socketPath.rawValue)
        Darwin.close(staleFD)
        XCTAssertTrue(FileManager.default.fileExists(atPath: socketPath.rawValue))

        let host1 = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host1.start()

        let host2 = MCPServerHost(vault: vault, socketPath: socketPath)
        do {
            try await host2.start()
            XCTFail("Expected anotherInstanceAlreadyListening error")
        } catch {
            XCTAssertEqual(error, .anotherInstanceAlreadyListening(socketPath))
        }

        await host1.stop()

        let regularFile = try AbsoluteFilePath(dir.appendingPathComponent("run/regular.sock").path)
        try Data("not a socket".utf8).write(to: regularFile.fileURL)
        let badFileHost = MCPServerHost(vault: vault, socketPath: regularFile)
        do {
            try await badFileHost.start()
            XCTFail("Expected invalidSocketPath when regular file exists")
        } catch {
            if case .invalidSocketPath = error {
            } else {
                XCTFail("Unexpected error: \(error)")
            }
        }

        let longSegment = String(repeating: "z", count: 110)
        let tooLongPath = try AbsoluteFilePath("/tmp/\(longSegment)/v.sock")
        let tooLongHost = MCPServerHost(vault: vault, socketPath: tooLongPath)
        do {
            try await tooLongHost.start()
            XCTFail("Expected socketPathTooLong")
        } catch {
            if case .socketPathTooLong = error {
            } else {
                XCTFail("Unexpected error: \(error)")
            }
        }

        let realDir = dir.appendingPathComponent("real-dir", isDirectory: true)
        try FileManager.default.createDirectory(at: realDir, withIntermediateDirectories: true)
        let symlinkDir = dir.appendingPathComponent("sym-dir")
        XCTAssertEqual(symlink(realDir.path, symlinkDir.path), 0)
        let symlinkSocket = try AbsoluteFilePath(symlinkDir.appendingPathComponent("v.sock").path)
        let symlinkHost = MCPServerHost(vault: vault, socketPath: symlinkSocket)
        do {
            try await symlinkHost.start()
            XCTFail("Expected insecureSocketDirectory for symlink parent")
        } catch {
            if case .insecureSocketDirectory = error {
            } else {
                XCTFail("Unexpected error: \(error)")
            }
        }

        let rootSocket = try AbsoluteFilePath("/v.sock")
        let rootHost = MCPServerHost(vault: vault, socketPath: rootSocket)
        do {
            try await rootHost.start()
            XCTFail("Expected insecureSocketDirectory for root '/' parent")
        } catch {
            if case .insecureSocketDirectory = error {
            } else {
                XCTFail("Unexpected error: \(error)")
            }
        }
    }

    func testConcurrentStopAndImmediateStartPreservesRestartedSocket() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let initialClient = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        let firstPong = try initialClient.roundTrip(#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
        XCTAssertEqual(firstPong["result"], .object([:]))

        async let stopA: Void = host.stop()
        async let stopB: Void = host.stop()
        try await Task.sleep(for: .milliseconds(5))
        async let restart: Void = host.start()

        _ = await (stopA, stopB)
        try await restart
        initialClient.close()

        let statusAfterRestart = await host.currentStatus()
        XCTAssertEqual(statusAfterRestart.state, .running(socketPath: socketPath))
        XCTAssertTrue(FileManager.default.fileExists(atPath: socketPath.rawValue))

        let postRestartClient = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { postRestartClient.close() }
        let secondPong = try postRestartClient.roundTrip(#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)
        XCTAssertEqual(secondPong["result"], .object([:]))

        var host1Stat = stat()
        XCTAssertEqual(lstat(socketPath.rawValue, &host1Stat), 0)

        let host2 = MCPServerHost(vault: vault, socketPath: socketPath)
        let stopTask = Task { await host.stop() }
        var startedHost2 = false
        for _ in 0..<40 {
            do {
                try await host2.start()
                startedHost2 = true
                break
            } catch {
                try await Task.sleep(for: .milliseconds(10))
            }
        }
        await stopTask.value
        XCTAssertTrue(startedHost2)
        defer { Task { await host2.stop() } }

        var host2Stat = stat()
        XCTAssertEqual(lstat(socketPath.rawValue, &host2Stat), 0)
        XCTAssertNotEqual(host2Stat.st_ino, host1Stat.st_ino)

        let host2Client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { host2Client.close() }
        let host2Pong = try host2Client.roundTrip(#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#)
        XCTAssertEqual(host2Pong["result"], .object([:]))

        await host2.stop()
    }

    func testHiddenPoolAntiEnumerationAndNonexistentParity() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )

        let visible = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("visible-api"),
                displayName: "Visible API",
                accessPolicy: .autoApprove
            )
        )
        _ = try await vault.addKey(
            poolID: visible.id,
            label: "Visible Primary",
            secret: try SecretMaterial("sk-visible-primary-111122223333")
        )

        let hidden = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("hidden-prod"),
                displayName: "Hidden Prod",
                accessPolicy: .hidden
            )
        )
        let hiddenKey = try await vault.addKey(
            poolID: hidden.id,
            label: "Hidden Primary",
            secret: try SecretMaterial("sk-hidden-secret-999988887777")
        )

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { client.close() }

        let listResult = try client.callTool(id: 1, name: "list_pools", arguments: [:])
        XCTAssertEqual(listResult.isError, false)
        XCTAssertFalse(listResult.rawText.contains("hidden-prod"))
        XCTAssertTrue(listResult.rawText.contains("visible-api"))
        XCTAssertFalse(listResult.rawText.contains("sk-visible-primary"))

        let hiddenStatus = try client.callTool(id: 2, name: "get_pool_status", arguments: ["pool": .string("hidden-prod")])
        let missingStatus = try client.callTool(id: 3, name: "get_pool_status", arguments: ["pool": .string("does-not-exist")])
        XCTAssertTrue(hiddenStatus.isError)
        XCTAssertEqual(hiddenStatus.rawText, missingStatus.rawText)
        XCTAssertEqual(hiddenStatus.rawText, #"{"code":"pool_not_found","message":"Pool not found"}"#)

        let hiddenSecret = try client.callTool(id: 4, name: "get_secret", arguments: ["pool": .string("hidden-prod")])
        let missingSecret = try client.callTool(id: 5, name: "get_secret", arguments: ["pool": .string("does-not-exist")])
        XCTAssertTrue(hiddenSecret.isError)
        XCTAssertEqual(hiddenSecret.rawText, missingSecret.rawText)

        let hiddenReport = try client.callTool(
            id: 6,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("hidden-prod"),
                "key_id": .string(hiddenKey.id.rawValue.uuidString),
            ]
        )
        let missingReport = try client.callTool(
            id: 7,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("does-not-exist"),
                "key_id": .string(hiddenKey.id.rawValue.uuidString),
            ]
        )
        XCTAssertTrue(hiddenReport.isError)
        XCTAssertEqual(hiddenReport.rawText, missingReport.rawText)

        await host.stop()
    }

    func testZeroEnvPathLeakageAndZeroSecretsInMetadataTools() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let okEnvDir = dir.appendingPathComponent("secret-workspace", isDirectory: true)
        try FileManager.default.createDirectory(at: okEnvDir, withIntermediateDirectories: true)
        let okEnvPath = try AbsoluteFilePath(okEnvDir.appendingPathComponent("project.env").path)
        let missingEnvPath = try AbsoluteFilePath(dir.appendingPathComponent("missing-parent-dir/broken.env").path)

        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("openai-env"),
                displayName: "OpenAI Env",
                accessPolicy: .autoApprove,
                envSyncTargets: [
                    EnvSyncTarget(
                        filePath: okEnvPath,
                        variableName: try EnvVarName("OPENAI_API_KEY"),
                        format: .dotenv
                    ),
                    EnvSyncTarget(
                        filePath: missingEnvPath,
                        variableName: try EnvVarName("OPENAI_FALLBACK_KEY"),
                        format: .dotenv
                    ),
                ]
            )
        )
        let raw1 = "sk-env-leak-primary-111122223333"
        let raw2 = "sk-env-leak-backup-444455556666"
        let key1 = try await vault.addKey(poolID: pool.id, label: "Key 1", secret: try SecretMaterial(raw1))
        _ = try await vault.addKey(poolID: pool.id, label: "Key 2", secret: try SecretMaterial(raw2))

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { client.close() }

        let forbiddenSubstrings = [
            okEnvPath.rawValue,
            missingEnvPath.rawValue,
            "secret-workspace",
            "project.env",
            "missing-parent-dir",
            "broken.env",
        ]

        let listRes = try client.callTool(id: 1, name: "list_pools", arguments: [:])
        let statusRes = try client.callTool(id: 2, name: "get_pool_status", arguments: ["pool": .string("openai-env")])
        let secretRes = try client.callTool(id: 3, name: "get_secret", arguments: ["pool": .string("openai-env")])
        let rotateRes = try client.callTool(
            id: 4,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("openai-env"),
                "key_id": .string(key1.id.rawValue.uuidString),
            ]
        )

        for metadataResponse in [listRes.rawText, statusRes.rawText] {
            XCTAssertFalse(metadataResponse.contains(raw1))
            XCTAssertFalse(metadataResponse.contains(raw2))
        }

        for anyResponse in [listRes.rawText, statusRes.rawText, secretRes.rawText, rotateRes.rawText] {
            for forbidden in forbiddenSubstrings {
                XCTAssertFalse(
                    anyResponse.contains(forbidden),
                    "MCP response leaked path fragment '\(forbidden)': \(anyResponse)"
                )
            }
        }

        let envSyncArray = try XCTUnwrap(rotateRes.payload["env_sync"]?.arrayValue)
        XCTAssertEqual(envSyncArray.count, 2)
        let byVar = Dictionary(
            uniqueKeysWithValues: envSyncArray.compactMap { entry -> (String, [String: JSONValue])? in
                guard let obj = entry.objectValue, let name = obj["variable"]?.stringValue else { return nil }
                return (name, obj)
            }
        )
        XCTAssertEqual(byVar["OPENAI_API_KEY"]?["status"], .string("synced"))
        XCTAssertEqual(byVar["OPENAI_FALLBACK_KEY"]?["status"], .string("failed"))
        XCTAssertEqual(byVar["OPENAI_FALLBACK_KEY"]?["reason"], .string("parent_directory_missing"))

        await host.stop()
    }

    func testFailoverOutcomesStaleEpochAndPoolExhausted() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let envPath = try AbsoluteFilePath(dir.appendingPathComponent("failover.env").path)
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("openai-failover"),
                displayName: "OpenAI Failover",
                accessPolicy: .autoApprove,
                envSyncTargets: [
                    EnvSyncTarget(
                        filePath: envPath,
                        variableName: try EnvVarName("OPENAI_API_KEY"),
                        format: .dotenv
                    ),
                ]
            )
        )
        let raw1 = "sk-failover-1-aaaaaaaa11111111"
        let raw2 = "sk-failover-2-bbbbbbbb22222222"
        let k1 = try await vault.addKey(poolID: pool.id, label: "Primary", secret: try SecretMaterial(raw1))
        let k2 = try await vault.addKey(poolID: pool.id, label: "Backup", secret: try SecretMaterial(raw2))

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { client.close() }

        let initial = try client.callTool(id: 1, name: "get_secret", arguments: ["pool": .string("openai-failover")])
        XCTAssertFalse(initial.isError)
        XCTAssertEqual(initial.payload["key_id"], .string(k1.id.rawValue.uuidString))
        XCTAssertEqual(initial.payload["secret"], .string(raw1))
        let epoch1 = try XCTUnwrap(initial.payload["epoch"]?.int64Value)

        let rotated = try client.callTool(
            id: 2,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("openai-failover"),
                "key_id": .string(k1.id.rawValue.uuidString),
                "observed_epoch": .int(epoch1),
                "retry_after_seconds": .int(120),
                "reason": .string("rate_limit_429"),
            ]
        )
        XCTAssertFalse(rotated.isError)
        XCTAssertEqual(rotated.payload["outcome"], .string("rotated"))
        XCTAssertEqual(rotated.payload["previous_key_id"], .string(k1.id.rawValue.uuidString))
        XCTAssertEqual(rotated.payload["key_id"], .string(k2.id.rawValue.uuidString))
        XCTAssertEqual(rotated.payload["secret"], .string(raw2))
        let epoch2 = try XCTUnwrap(rotated.payload["epoch"]?.int64Value)
        XCTAssertGreaterThan(epoch2, epoch1)

        let dup = try client.callTool(
            id: 3,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("openai-failover"),
                "key_id": .string(k1.id.rawValue.uuidString),
            ]
        )
        XCTAssertFalse(dup.isError)
        XCTAssertEqual(dup.payload["outcome"], .string("already_rotated"))
        XCTAssertEqual(dup.payload["key_id"], .string(k2.id.rawValue.uuidString))

        let stale = try client.callTool(
            id: 4,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("openai-failover"),
                "key_id": .string(k2.id.rawValue.uuidString),
                "observed_epoch": .int(epoch1),
            ]
        )
        XCTAssertFalse(stale.isError)
        XCTAssertEqual(stale.payload["outcome"], .string("stale_epoch"))
        XCTAssertEqual(stale.payload["key_id"], .string(k2.id.rawValue.uuidString))

        let envBeforeExhaust = try String(contentsOf: envPath.fileURL, encoding: .utf8)
        XCTAssertTrue(envBeforeExhaust.contains(raw2))

        let exhausted = try client.callTool(
            id: 5,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("openai-failover"),
                "key_id": .string(k2.id.rawValue.uuidString),
                "observed_epoch": .int(epoch2),
                "retry_after_seconds": .int(90),
            ]
        )
        XCTAssertTrue(exhausted.isError)
        XCTAssertEqual(exhausted.payload["code"], .string("pool_exhausted"))
        let recovery1 = try XCTUnwrap(exhausted.payload["next_recovery_at"]?.stringValue)
        XCTAssertNotNil(MCPTool.parseISO8601Date(recovery1))

        let getAfterExhaust = try client.callTool(id: 6, name: "get_secret", arguments: ["pool": .string("openai-failover")])
        XCTAssertTrue(getAfterExhaust.isError)
        XCTAssertEqual(getAfterExhaust.payload["code"], .string("pool_exhausted"))
        let recovery2 = try XCTUnwrap(getAfterExhaust.payload["next_recovery_at"]?.stringValue)
        XCTAssertNotNil(MCPTool.parseISO8601Date(recovery2))

        let envAfterExhaust = try String(contentsOf: envPath.fileURL, encoding: .utf8)
        XCTAssertEqual(envAfterExhaust, envBeforeExhaust)

        let billingPool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("billing-pool"),
                displayName: "Billing Pool",
                accessPolicy: .autoApprove
            )
        )
        let bk1 = try await vault.addKey(poolID: billingPool.id, label: "Billing 1", secret: try SecretMaterial("sk-bill-1-aaaa11112222"))
        let bk2 = try await vault.addKey(poolID: billingPool.id, label: "Billing 2", secret: try SecretMaterial("sk-bill-2-bbbb33334444"))

        let futureReset = MCPTool.formatISO8601(Date().addingTimeInterval(600))
        let rotResetAt = try client.callTool(
            id: 7,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("billing-pool"),
                "key_id": .string(bk1.id.rawValue.uuidString),
                "reset_at": .string(futureReset),
                "reason": .string("quota_exceeded"),
            ]
        )
        XCTAssertFalse(rotResetAt.isError)
        XCTAssertEqual(rotResetAt.payload["outcome"], .string("rotated"))
        XCTAssertEqual(rotResetAt.payload["key_id"], .string(bk2.id.rawValue.uuidString))

        let billingExhausted = try client.callTool(
            id: 8,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("billing-pool"),
                "key_id": .string(bk2.id.rawValue.uuidString),
                "reason": .string("billing_disabled"),
            ]
        )
        XCTAssertTrue(billingExhausted.isError)
        XCTAssertEqual(billingExhausted.payload["code"], .string("pool_exhausted"))
        XCTAssertNotNil(billingExhausted.payload["next_recovery_at"]?.stringValue)

        await host.stop()
    }

    func testApprovalDeniedAndTimedOutMappedToStructuredToolErrors() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            approvalConfirmHandler: { request in
                if request.poolSlug.rawValue == "timeout-pool" {
                    return .deny(.timedOut)
                }
                return .deny(.userRejected)
            },
            biometricEnabled: false
        )

        let deniedPool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("denied-pool"),
                displayName: "Denied Pool",
                accessPolicy: .requireApprovalEachTime
            )
        )
        _ = try await vault.addKey(poolID: deniedPool.id, label: "K1", secret: try SecretMaterial("sk-denied-111122223333"))

        let timeoutPool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("timeout-pool"),
                displayName: "Timeout Pool",
                accessPolicy: .requireApprovalEachTime
            )
        )
        _ = try await vault.addKey(poolID: timeoutPool.id, label: "K1", secret: try SecretMaterial("sk-timeout-111122223333"))

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { client.close() }

        let denied = try client.callTool(id: 1, name: "get_secret", arguments: ["pool": .string("denied-pool")])
        XCTAssertTrue(denied.isError)
        XCTAssertEqual(denied.payload["code"], .string("approval_denied"))

        let timedOut = try client.callTool(id: 2, name: "get_secret", arguments: ["pool": .string("timeout-pool")])
        XCTAssertTrue(timedOut.isError)
        XCTAssertEqual(timedOut.payload["code"], .string("approval_timed_out"))

        await host.stop()
    }

    func testConnectionLimitCap32Rejects33rdConnectionCleanly() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        let host = MCPServerHost(vault: vault, socketPath: socketPath, maxConcurrentConnections: 32)
        try await host.start()
        defer { Task { await host.stop() } }

        var clients: [UnixMCPTestClient] = []
        defer {
            for client in clients {
                client.close()
            }
        }

        for index in 0..<32 {
            let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
            clients.append(client)
            let pong = try client.roundTrip(#"{"jsonrpc":"2.0","id":\#(index + 1),"method":"ping"}"#)
            XCTAssertEqual(pong["result"], .object([:]))
        }

        let fullStatus = await host.currentStatus()
        XCTAssertEqual(fullStatus.activeConnectionCount, 32)

        let extraClient = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { extraClient.close() }
        let rejected = extraClient.expectRejectedByEOF(timeoutMs: 2000)
        XCTAssertTrue(rejected, "Expected 33rd connection to be closed cleanly by host")

        let stillAlive = try clients[0].roundTrip(#"{"jsonrpc":"2.0","id":999,"method":"ping"}"#)
        XCTAssertEqual(stillAlive["result"], .object([:]))

        clients.removeFirst().close()
        var slotFreed = false
        for _ in 0..<40 {
            if await host.currentStatus().activeConnectionCount < 32 {
                slotFreed = true
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertTrue(slotFreed)

        let replacement = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { replacement.close() }
        let replacementPong = try replacement.roundTrip(#"{"jsonrpc":"2.0","id":1000,"method":"ping"}"#)
        XCTAssertEqual(replacementPong["result"], .object([:]))

        await host.stop()
    }

    func testPeerAuthenticationUIDCheckAndConditionalBridgeHop() async throws {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        defer {
            Darwin.close(fds[0])
            Darwin.close(fds[1])
        }

        let sameUIDAuth = PeerAuthenticator(expectedBridgeExecutablePath: nil, expectedUID: getuid())
        let directPeer = try sameUIDAuth.authenticate(socketFD: fds[0])
        XCTAssertEqual(directPeer.pid, getpid())
        XCTAssertEqual(directPeer.uid, getuid())
        XCTAssertFalse(directPeer.viaSelfRelay)
        XCTAssertFalse(directPeer.executablePath.isEmpty)

        let mismatchedUIDAuth = PeerAuthenticator(expectedBridgeExecutablePath: nil, expectedUID: getuid() &+ 1)
        do {
            _ = try mismatchedUIDAuth.authenticate(socketFD: fds[0])
            XCTFail("Expected uidMismatch")
        } catch {
            if case .uidMismatch(let peerUID, _) = error {
                XCTAssertEqual(peerUID, getuid())
            } else {
                XCTFail("Unexpected error: \(error)")
            }
        }

        let nilExpectedAuth = PeerAuthenticator(expectedBridgeExecutablePath: nil, expectedUID: 501)
        let fakeBridgeDirect = PeerProcessInfo(
            pid: 2050,
            uid: 501,
            executablePath: "/tmp/attacker/secret-vault-mcp"
        )
        let parentAgent = PeerProcessInfo(pid: 1500, uid: 501, executablePath: "/usr/local/bin/claude")
        let failClosedNoHop = nilExpectedAuth.resolvePeerIdentity(direct: fakeBridgeDirect) { _ in parentAgent }
        XCTAssertFalse(failClosedNoHop.viaSelfRelay)
        XCTAssertEqual(failClosedNoHop.pid, 2050)
        XCTAssertEqual(failClosedNoHop.displayName, "secret-vault-mcp")

        let bridgeExpected = try AbsoluteFilePath("/tmp/SecretVault.app/Contents/MacOS/secret-vault-mcp")
        let bridgeAuth = PeerAuthenticator(expectedBridgeExecutablePath: bridgeExpected, expectedUID: 501)
        let bridgeDirect = PeerProcessInfo(
            pid: 2000,
            uid: 501,
            executablePath: "/private/tmp/SecretVault.app/Contents/MacOS/secret-vault-mcp"
        )

        let hopped = bridgeAuth.resolvePeerIdentity(direct: bridgeDirect) { _ in parentAgent }
        XCTAssertTrue(hopped.viaSelfRelay)
        XCTAssertEqual(hopped.pid, 1500)
        XCTAssertEqual(hopped.displayName, "claude")

        let imposterSameBasename = bridgeAuth.resolvePeerIdentity(direct: fakeBridgeDirect) { _ in parentAgent }
        XCTAssertFalse(imposterSameBasename.viaSelfRelay)
        XCTAssertEqual(imposterSameBasename.pid, 2050)

        let nonBridgeDirect = PeerProcessInfo(pid: 2001, uid: 501, executablePath: "/usr/bin/python3")
        let notHopped = bridgeAuth.resolvePeerIdentity(direct: nonBridgeDirect) { _ in parentAgent }
        XCTAssertFalse(notHopped.viaSelfRelay)
        XCTAssertEqual(notHopped.pid, 2001)
        XCTAssertEqual(notHopped.displayName, "python3")

        let differentUIDParent = PeerProcessInfo(pid: 1501, uid: 0, executablePath: "/sbin/launchd")
        let noCrossUIDHop = bridgeAuth.resolvePeerIdentity(direct: bridgeDirect) { _ in differentUIDParent }
        XCTAssertFalse(noCrossUIDHop.viaSelfRelay)
        XCTAssertEqual(noCrossUIDHop.pid, 2000)
    }

    func testCanonicalPathResolvesSymlinkBeforeDotDot() throws {
        let (dir, _, _) = try makeIsolatedWorkspace()
        let nestedTarget = dir.appendingPathComponent("real/nested", isDirectory: true)
        try FileManager.default.createDirectory(at: nestedTarget, withIntermediateDirectories: true)

        let existingSibling = dir.appendingPathComponent("real/secret-vault-mcp")
        try Data("#!/bin/sh\n".utf8).write(to: existingSibling)

        let linkDir = dir.appendingPathComponent("sym-link")
        XCTAssertEqual(symlink(nestedTarget.path, linkDir.path), 0)

        let realDirResolved = PeerAuthenticator.canonicalPath(dir.appendingPathComponent("real").path)

        let existingViaDotDot = linkDir.path + "/../secret-vault-mcp"
        XCTAssertEqual(
            PeerAuthenticator.canonicalPath(existingViaDotDot),
            realDirResolved + "/secret-vault-mcp"
        )

        let missingViaDotDot = linkDir.path + "/../future-binary"
        XCTAssertEqual(
            PeerAuthenticator.canonicalPath(missingViaDotDot),
            realDirResolved + "/future-binary"
        )
    }

    func testClientConfigGeneratorEmitsValidJSONAndTOML() throws {
        let paths = [
            try AbsoluteFilePath("/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp"),
            try AbsoluteFilePath("/Users/Test User/My \"Vault\"/SecretVault.app/Contents/MacOS/secret-vault-mcp"),
        ]

        for bridgePath in paths {
            let snippets = MCPClientConfigGenerator.allSnippets(bridgePath: bridgePath)
            XCTAssertEqual(snippets.count, MCPClientKind.allCases.count)

            for snippet in snippets {
                if snippet.format == "json" {
                    let parsed = try JSONSerialization.jsonObject(with: Data(snippet.content.utf8)) as? [String: Any]
                    let servers = try XCTUnwrap(parsed?["mcpServers"] as? [String: Any])
                    let vaultServer = try XCTUnwrap(servers["secret-vault"] as? [String: Any])
                    XCTAssertEqual(vaultServer["command"] as? String, bridgePath.rawValue)
                } else {
                    XCTAssertEqual(snippet.client, .codex)
                    XCTAssertEqual(snippet.format, "toml")
                    XCTAssertTrue(snippet.content.contains("[mcp_servers.secret_vault]"))
                    let escaped = bridgePath.rawValue
                        .replacingOccurrences(of: "\\", with: "\\\\")
                        .replacingOccurrences(of: "\"", with: "\\\"")
                    XCTAssertTrue(snippet.content.contains("command = \"\(escaped)\""))
                }
            }
        }

        let controlPath = try AbsoluteFilePath(
            "/tmp/vault\t\u{0008}\u{000C}\u{001B}\u{007F}\\\"bin/secret-vault-mcp"
        )
        let codexSnippet = MCPClientConfigGenerator.snippet(for: .codex, bridgePath: controlPath)
        XCTAssertTrue(
            codexSnippet.content.contains(
                #"command = "/tmp/vault\t\b\f\u001B\u007F\\\"bin/secret-vault-mcp""#
            ),
            "Unexpected Codex TOML snippet: \(codexSnippet.content)"
        )
        let commandLine = try XCTUnwrap(codexSnippet.content.split(separator: "\n").first { $0.hasPrefix("command = ") })
        XCTAssertFalse(commandLine.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F })

        XCTAssertEqual(
            MCPClientConfigGenerator.escapeQuotedString("\u{0000}\u{0001}\n\r\u{001F}\u{007F}"),
            #"\\u0000\\u0001\\n\\r\\u001F\\u007F"#.replacingOccurrences(of: "\\\\", with: "\\")
        )
    }

    func testCircuitBreakerOpenReturnedAsStructuredMCPError() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        let breaker = try RotationCircuitBreakerPolicy(maxRotations: 1, windowSeconds: 60)
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("breaker-mcp"),
                displayName: "Breaker MCP",
                accessPolicy: .autoApprove,
                circuitBreaker: breaker
            )
        )
        let k1 = try await vault.addKey(poolID: pool.id, label: "K1", secret: try SecretMaterial("sk-cbmcp-1-aaaa11112222"))
        let k2 = try await vault.addKey(poolID: pool.id, label: "K2", secret: try SecretMaterial("sk-cbmcp-2-bbbb33334444"))
        let k3 = try await vault.addKey(poolID: pool.id, label: "K3", secret: try SecretMaterial("sk-cbmcp-3-cccc55556666"))

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { client.close() }

        let first = try client.callTool(
            id: 1,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("breaker-mcp"),
                "key_id": .string(k1.id.rawValue.uuidString),
            ]
        )
        XCTAssertFalse(first.isError)
        XCTAssertEqual(first.payload["outcome"], .string("rotated"))
        XCTAssertEqual(first.payload["key_id"], .string(k2.id.rawValue.uuidString))

        let tripped = try client.callTool(
            id: 2,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("breaker-mcp"),
                "key_id": .string(k2.id.rawValue.uuidString),
            ]
        )
        XCTAssertTrue(tripped.isError)
        XCTAssertEqual(tripped.payload["code"], .string("circuit_breaker_open"))
        XCTAssertEqual(tripped.payload["pool"], .string("breaker-mcp"))
        XCTAssertEqual(tripped.payload["window_limit"], .int(1))
        XCTAssertEqual(tripped.payload["message"], .string("Rotation circuit breaker is open for pool"))
        let retryAfter = try XCTUnwrap(tripped.payload["retry_after_seconds"]?.intValue)
        XCTAssertGreaterThanOrEqual(retryAfter, 1)
        XCTAssertLessThanOrEqual(retryAfter, 60)

        _ = try await vault.resetCircuitBreaker(poolID: pool.id)

        let afterReset = try client.callTool(
            id: 3,
            name: "report_quota_exhausted",
            arguments: [
                "pool": .string("breaker-mcp"),
                "key_id": .string(k2.id.rawValue.uuidString),
            ]
        )
        XCTAssertFalse(afterReset.isError)
        XCTAssertEqual(afterReset.payload["outcome"], .string("rotated"))
        XCTAssertEqual(afterReset.payload["key_id"], .string(k3.id.rawValue.uuidString))

        await host.stop()
    }

    func testPendingEnvSyncTargetEmitsPendingStatus() async throws {
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let envPath = try AbsoluteFilePath(dir.appendingPathComponent("pending.env").path)
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        _ = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("pending-env-pool"),
                displayName: "Pending Env Pool",
                accessPolicy: .autoApprove,
                envSyncTargets: [
                    EnvSyncTarget(
                        filePath: envPath,
                        variableName: try EnvVarName("PENDING_API_KEY"),
                        format: .dotenv
                    ),
                ]
            )
        )

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { client.close() }

        let status = try client.callTool(
            id: 1,
            name: "get_pool_status",
            arguments: ["pool": .string("pending-env-pool")]
        )
        XCTAssertFalse(status.isError)
        let envSync = try XCTUnwrap(status.payload["env_sync"]?.arrayValue)
        XCTAssertEqual(envSync.count, 1)
        XCTAssertEqual(envSync[0].objectValue?["variable"], .string("PENDING_API_KEY"))
        XCTAssertEqual(envSync[0].objectValue?["status"], .string("pending"))

        await host.stop()
    }

    func testClientDisconnectDuringPendingApprovalCancelsHandlerPromptly() async throws {
        actor ApprovalCancelProbe {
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

        let probe = ApprovalCancelProbe()
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            approvalConfirmHandler: { _ in
                await probe.markStarted()
                return await withTaskCancellationHandler {
                    do {
                        try await Task.sleep(for: .seconds(30))
                        return .approveOnce
                    } catch {
                        await probe.markCancelled()
                        return .deny(.userRejected)
                    }
                } onCancel: {
                    Task { await probe.markCancelled() }
                }
            },
            biometricEnabled: false,
            promptTimeout: .seconds(30)
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("disconnect-cancel"),
                displayName: "Disconnect Cancel",
                accessPolicy: .requireApprovalEachTime
            )
        )
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-disconnect-111122223333")
        )

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        try client.sendLine(
            #"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"get_secret","arguments":{"pool":"disconnect-cancel"}}}"#
        )

        await probe.waitUntilStarted()
        let start = ContinuousClock.now
        client.close()
        await probe.waitUntilCancelled()
        let elapsed = ContinuousClock.now - start

        let cancelled = await probe.wasCancelled()
        XCTAssertTrue(cancelled)
        XCTAssertLessThan(elapsed, .seconds(2))

        await host.stop()
    }

    func testNotificationsCancelledCancelsPendingApprovalAndServesSubsequentPing() async throws {
        actor ApprovalCancelProbe {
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

        let probe = ApprovalCancelProbe()
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            approvalConfirmHandler: { _ in
                await probe.markStarted()
                return await withTaskCancellationHandler {
                    do {
                        try await Task.sleep(for: .seconds(30))
                        return .approveOnce
                    } catch {
                        await probe.markCancelled()
                        return .deny(.userRejected)
                    }
                } onCancel: {
                    Task { await probe.markCancelled() }
                }
            },
            biometricEnabled: false,
            promptTimeout: .seconds(30)
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("notif-cancel"),
                displayName: "Notification Cancel",
                accessPolicy: .requireApprovalEachTime
            )
        )
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-notif-cancel-111122223333")
        )

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { client.close() }

        try client.sendLine(
            #"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"get_secret","arguments":{"pool":"notif-cancel"}}}"#
        )
        await probe.waitUntilStarted()

        let start = ContinuousClock.now
        try client.sendLine(
            #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":42}}"#
        )
        await probe.waitUntilCancelled()
        let elapsed = ContinuousClock.now - start

        let cancelled = await probe.wasCancelled()
        XCTAssertTrue(cancelled)
        XCTAssertLessThan(elapsed, .seconds(2))

        let pingResp = try client.roundTrip(#"{"jsonrpc":"2.0","id":43,"method":"ping"}"#)
        XCTAssertEqual(pingResp["id"], .int(43))
        XCTAssertEqual(pingResp["result"], .object([:]))

        await host.stop()
    }

    func testHalfCloseShutdownWriteDuringPendingApprovalKeepsApprovalAliveAndReturnsResponse() async throws {
        actor HalfCloseApprovalProbe {
            private var started = false
            private var cancelled = false
            private var approved = false
            private var startWaiters: [CheckedContinuation<Void, Never>] = []
            private var approveWaiters: [CheckedContinuation<Void, Never>] = []

            func markStarted() {
                started = true
                let waiters = startWaiters
                startWaiters.removeAll()
                for waiter in waiters { waiter.resume() }
            }

            func markCancelled() {
                cancelled = true
            }

            func waitUntilStarted() async {
                if started { return }
                await withCheckedContinuation { startWaiters.append($0) }
            }

            func waitForApproval() async {
                if approved { return }
                await withCheckedContinuation { approveWaiters.append($0) }
            }

            func approve() {
                approved = true
                let waiters = approveWaiters
                approveWaiters.removeAll()
                for waiter in waiters { waiter.resume() }
            }

            func wasCancelled() -> Bool { cancelled }
        }

        let probe = HalfCloseApprovalProbe()
        let (dir, socketPath, service) = try makeIsolatedWorkspace()
        let expectedSecret = "sk-halfclose-111122223333"
        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            approvalConfirmHandler: { _ in
                await probe.markStarted()
                return await withTaskCancellationHandler {
                    await probe.waitForApproval()
                    if Task.isCancelled {
                        await probe.markCancelled()
                        return .deny(.userRejected)
                    }
                    return .approveOnce
                } onCancel: {
                    Task {
                        await probe.markCancelled()
                        await probe.approve()
                    }
                }
            },
            biometricEnabled: false,
            promptTimeout: .seconds(30)
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("halfclose-pool"),
                displayName: "Half Close Pool",
                accessPolicy: .requireApprovalEachTime
            )
        )
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial(expectedSecret)
        )

        let host = MCPServerHost(vault: vault, socketPath: socketPath)
        try await host.start()
        defer { Task { await host.stop() } }

        let client = try UnixMCPTestClient(socketPath: socketPath.rawValue)
        defer { client.close() }

        try client.sendLine(
            #"{"jsonrpc":"2.0","id":55,"method":"tools/call","params":{"name":"get_secret","arguments":{"pool":"halfclose-pool"}}}"#
        )
        try client.shutdownWrite()

        await probe.waitUntilStarted()
        try await Task.sleep(for: .milliseconds(150))
        let cancelledBeforeApprove = await probe.wasCancelled()
        XCTAssertFalse(cancelledBeforeApprove)

        await probe.approve()
        let response = try client.readResponseLine()
        XCTAssertEqual(response["id"], .int(55))
        let result = try XCTUnwrap(response["result"]?.objectValue)
        XCTAssertEqual(result["isError"]?.boolValue ?? false, false)
        let content = try XCTUnwrap(result["content"]?.arrayValue?.first?.objectValue)
        let text = try XCTUnwrap(content["text"]?.stringValue)
        let payloadValue = try JSONDecoder().decode(JSONValue.self, from: Data(text.utf8))
        let payload = try XCTUnwrap(payloadValue.objectValue)
        XCTAssertEqual(payload["secret"], .string(expectedSecret))

        let cancelledAfterResponse = await probe.wasCancelled()
        XCTAssertFalse(cancelledAfterResponse)

        await host.stop()
    }

    private static func bindRawUnixSocket(fd: Int32, path: String) throws {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in bytes.enumerated() {
                buf[idx] = b
            }
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }

    private static func cleanupKeychainService(_ service: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        for _ in 0..<10_000 {
            if SecItemDelete(query as CFDictionary) != errSecSuccess {
                break
            }
        }
    }
}

private struct DecodedToolCall {
    let isError: Bool
    let rawText: String
    let payload: [String: JSONValue]
}

private final class UnixMCPTestClient {
    private var fd: Int32
    private var readBuffer = Data()

    init(socketPath: String) throws {
        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var noSigPipe: Int32 = 1
        _ = setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in bytes.enumerated() {
                buf[idx] = b
            }
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(sock, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            let err = errno
            Darwin.close(sock)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        self.fd = sock
    }

    func close() {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }

    deinit {
        close()
    }

    func sendLine(_ line: String) throws {
        var bytes = Data(line.utf8)
        bytes.append(0x0A)
        var offset = 0
        while offset < bytes.count {
            let n = bytes.withUnsafeBytes { rawBuffer -> Int in
                guard let base = rawBuffer.baseAddress else { return 0 }
                return Darwin.write(fd, base.advanced(by: offset), bytes.count - offset)
            }
            if n > 0 {
                offset += n
            } else if errno == EINTR {
                continue
            } else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
        }
    }

    func shutdownWrite() throws {
        guard fd >= 0 else { return }
        if Darwin.shutdown(fd, SHUT_WR) != 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }

    func readResponseLine() throws -> [String: JSONValue] {
        var chunk = [UInt8](repeating: 0, count: 8192)
        while true {
            if let nlIndex = readBuffer.firstIndex(of: 0x0A) {
                let lineData = Data(readBuffer[..<nlIndex])
                readBuffer.removeSubrange(...nlIndex)
                let decoded = try JSONDecoder().decode(JSONValue.self, from: lineData)
                return try XCTUnwrap(decoded.objectValue)
            }
            let n = chunk.withUnsafeMutableBytes { rawBuffer in
                Darwin.read(fd, rawBuffer.baseAddress, rawBuffer.count)
            }
            if n > 0 {
                readBuffer.append(contentsOf: chunk.prefix(n))
            } else if n == 0 {
                throw NSError(domain: "UnixMCPTestClient", code: 1, userInfo: [NSLocalizedDescriptionKey: "EOF"])
            } else if errno == EINTR {
                continue
            } else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
        }
    }

    func roundTrip(_ line: String) throws -> [String: JSONValue] {
        try sendLine(line)
        return try readResponseLine()
    }

    func callTool(id: Int64, name: String, arguments: [String: JSONValue]) throws -> DecodedToolCall {
        let req: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(id),
            "method": .string("tools/call"),
            "params": .object([
                "name": .string(name),
                "arguments": .object(arguments),
            ]),
        ])
        let line = try req.encodedCompactString()
        let response = try roundTrip(line)
        let result = try XCTUnwrap(response["result"]?.objectValue)
        let isError = result["isError"]?.boolValue ?? false
        let content = try XCTUnwrap(result["content"]?.arrayValue?.first?.objectValue)
        let text = try XCTUnwrap(content["text"]?.stringValue)
        let payloadValue = try JSONDecoder().decode(JSONValue.self, from: Data(text.utf8))
        let payload = try XCTUnwrap(payloadValue.objectValue)
        return DecodedToolCall(isError: isError, rawText: text, payload: payload)
    }

    func expectRejectedByEOF(timeoutMs: Int32) -> Bool {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ready = Darwin.poll(&pfd, 1, timeoutMs)
        guard ready > 0 else { return false }
        var byte: UInt8 = 0
        let n = Darwin.read(fd, &byte, 1)
        return n == 0 || (n < 0 && errno == ECONNRESET)
    }
}
