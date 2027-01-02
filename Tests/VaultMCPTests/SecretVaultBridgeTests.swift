import Darwin
import Foundation
import Security
import XCTest
import VaultCore
import VaultDomain
@testable import VaultMCP

final class SecretVaultBridgeTests: XCTestCase {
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

    private func locateBridgeExecutable() throws -> AbsoluteFilePath {
        let productsDir = Bundle(for: type(of: self)).bundleURL.deletingLastPathComponent()
        let direct = productsDir.appendingPathComponent("secret-vault-mcp")
        if FileManager.default.isExecutableFile(atPath: direct.path) {
            return try AbsoluteFilePath(direct.path)
        }

        let parentDir = productsDir.deletingLastPathComponent().appendingPathComponent("secret-vault-mcp")
        if FileManager.default.isExecutableFile(atPath: parentDir.path) {
            return try AbsoluteFilePath(parentDir.path)
        }

        throw XCTSkip("secret-vault-mcp executable not found next to test bundle at \(productsDir.path)")
    }

    private func makeWorkspace() throws -> (dir: URL, socketPath: AbsoluteFilePath, service: String) {
        let shortID = String(UUID().uuidString.lowercased().prefix(8))
        let dir = URL(fileURLWithPath: "/tmp/sv-b-\(shortID)", isDirectory: true)
        tempDirs.append(dir)
        let service = "com.choguun.osx-secret-vault-mcp.test.bridge.\(shortID)"
        keychainServices.append(service)
        let socketPath = try AbsoluteFilePath(dir.appendingPathComponent("run/v.sock").path)
        return (dir, socketPath, service)
    }

    func testFullDuplexFramingCleanStdinEOFAndParentPeerAttribution() async throws {
        let bridgePath = try locateBridgeExecutable()
        let (dir, socketPath, service) = try makeWorkspace()

        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("openai-bridge"),
                displayName: "OpenAI Bridge",
                accessPolicy: .autoApprove
            )
        )
        let raw1 = "sk-bridge-key-1-aaaaaaaa11111111"
        let raw2 = "sk-bridge-key-2-bbbbbbbb22222222"
        let k1 = try await vault.addKey(poolID: pool.id, label: "Primary", secret: try SecretMaterial(raw1))
        let k2 = try await vault.addKey(poolID: pool.id, label: "Backup", secret: try SecretMaterial(raw2))

        let host = MCPServerHost(
            vault: vault,
            socketPath: socketPath,
            expectedBridgeExecutablePath: bridgePath
        )
        try await host.start()
        defer { Task { await host.stop() } }

        let requests = [
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"bridge-test","version":"1.0"}}}"#,
            #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            #"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_secret","arguments":{"pool":"openai-bridge"}}}"#,
            #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"report_quota_exhausted","arguments":{"pool":"openai-bridge","key_id":"\#(k1.id.rawValue.uuidString)"}}}"#,
        ]

        let run = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--socket", socketPath.rawValue, "--no-autolaunch"],
            stdinPayload: Data((requests.joined(separator: "\n") + "\n").utf8)
        )

        XCTAssertEqual(run.exitCode, 0)
        XCTAssertTrue(run.stderrText.isEmpty, "Unexpected stderr on clean session: \(run.stderrText)")

        let lines = run.stdoutText.split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.count, 4, "Expected 4 responses (notification produces no reply)")

        let resp1 = try decodeJSONObject(lines[0])
        XCTAssertEqual(resp1["id"], .int(1))
        XCTAssertEqual(resp1["result"]?.objectValue?["protocolVersion"], .string("2025-03-26"))

        let resp2 = try decodeJSONObject(lines[1])
        XCTAssertEqual(resp2["id"], .int(2))
        XCTAssertEqual(resp2["result"]?.objectValue?["tools"]?.arrayValue?.count, 4)

        let resp3Payload = try extractToolPayload(lines[2])
        XCTAssertEqual(resp3Payload["key_id"], .string(k1.id.rawValue.uuidString))
        XCTAssertEqual(resp3Payload["secret"], .string(raw1))

        let resp4Payload = try extractToolPayload(lines[3])
        XCTAssertEqual(resp4Payload["outcome"], .string("rotated"))
        XCTAssertEqual(resp4Payload["key_id"], .string(k2.id.rawValue.uuidString))
        XCTAssertEqual(resp4Payload["secret"], .string(raw2))

        let events = try await vault.recentAuditEvents(limit: 20, poolID: pool.id)
        let agentReadEvent = try XCTUnwrap(events.first { $0.action == .secretReadByAgent })
        if case .mcpAgent(let peer) = agentReadEvent.caller {
            XCTAssertTrue(peer.viaSelfRelay)
            XCTAssertEqual(peer.pid, getpid())
            XCTAssertEqual(peer.reportedClientName, "bridge-test")
        } else {
            XCTFail("Expected .mcpAgent caller in audit log")
        }

        await host.stop()
    }

    func testParallelBridgeClientsDeduplicateQuotaRotation() async throws {
        let bridgePath = try locateBridgeExecutable()
        let (dir, socketPath, service) = try makeWorkspace()

        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("parallel-pool"),
                displayName: "Parallel Pool",
                accessPolicy: .autoApprove
            )
        )
        let raw1 = "sk-par-1-aaaaaaaa11111111"
        let raw2 = "sk-par-2-bbbbbbbb22222222"
        let k1 = try await vault.addKey(poolID: pool.id, label: "Key 1", secret: try SecretMaterial(raw1))
        let k2 = try await vault.addKey(poolID: pool.id, label: "Key 2", secret: try SecretMaterial(raw2))

        let host = MCPServerHost(
            vault: vault,
            socketPath: socketPath,
            expectedBridgeExecutablePath: bridgePath
        )
        try await host.start()
        defer { Task { await host.stop() } }

        let reportLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"report_quota_exhausted","arguments":{"pool":"parallel-pool","key_id":"\#(k1.id.rawValue.uuidString)"}}}"# + "\n"
        let payload = Data(reportLine.utf8)

        let results = try await withThrowingTaskGroup(of: BridgeRunResult.self) { group in
            for _ in 0..<4 {
                group.addTask {
                    try Self.runBridge(
                        bridgePath: bridgePath,
                        arguments: ["--socket", socketPath.rawValue, "--no-autolaunch"],
                        stdinPayload: payload
                    )
                }
            }
            var collected: [BridgeRunResult] = []
            for try await item in group {
                collected.append(item)
            }
            return collected
        }

        var rotatedCount = 0
        var alreadyRotatedCount = 0
        for result in results {
            XCTAssertEqual(result.exitCode, 0)
            XCTAssertTrue(result.stderrText.isEmpty)
            let line = result.stdoutText.trimmingCharacters(in: .whitespacesAndNewlines)
            let toolPayload = try extractToolPayload(line)
            XCTAssertEqual(toolPayload["key_id"], .string(k2.id.rawValue.uuidString))
            XCTAssertEqual(toolPayload["secret"], .string(raw2))
            if toolPayload["outcome"] == .string("rotated") {
                rotatedCount += 1
            } else if toolPayload["outcome"] == .string("already_rotated") {
                alreadyRotatedCount += 1
            } else {
                XCTFail("Unexpected outcome: \(toolPayload)")
            }
        }
        XCTAssertEqual(rotatedCount, 1)
        XCTAssertEqual(alreadyRotatedCount, 3)

        await host.stop()
    }

    func testOversizedAndMalformedFramesThroughBridgeKeepHostHealthy() async throws {
        let bridgePath = try locateBridgeExecutable()
        let (dir, socketPath, service) = try makeWorkspace()

        let vault = try await Vault.live(
            appSupportDirectory: dir,
            keychainService: service,
            biometricEnabled: false
        )
        let host = MCPServerHost(
            vault: vault,
            socketPath: socketPath,
            expectedBridgeExecutablePath: bridgePath
        )
        try await host.start()
        defer { Task { await host.stop() } }

        let oversizedLine = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"blob\":\""
            + String(repeating: "A", count: 1_250_000)
            + "\"}\n"
        let malformedLine = "{not json at all\n"
        let combined = Data((oversizedLine + malformedLine).utf8)

        let badRun = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--socket", socketPath.rawValue, "--no-autolaunch"],
            stdinPayload: combined
        )
        XCTAssertEqual(badRun.exitCode, 0)
        XCTAssertTrue(badRun.stderrText.isEmpty)

        let badLines = badRun.stdoutText.split(separator: "\n").map(String.init)
        XCTAssertEqual(badLines.count, 2)
        XCTAssertEqual(try decodeJSONObject(badLines[0])["error"]?.objectValue?["code"], .int(MCPProtocol.invalidRequestCode))
        XCTAssertEqual(try decodeJSONObject(badLines[1])["error"]?.objectValue?["code"], .int(MCPProtocol.parseErrorCode))

        let healthyRun = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--socket", socketPath.rawValue, "--no-autolaunch"],
            stdinPayload: Data(#"{"jsonrpc":"2.0","id":99,"method":"ping"}"#.utf8) + Data([0x0A])
        )
        XCTAssertEqual(healthyRun.exitCode, 0)
        let healthyObj = try decodeJSONObject(healthyRun.stdoutText.trimmingCharacters(in: .whitespacesAndNewlines))
        XCTAssertEqual(healthyObj["id"], .int(99))
        XCTAssertEqual(healthyObj["result"], .object([:]))

        await host.stop()
    }

    func testUnreachableHostWithNoAutolaunchExitsNonZeroWithStderrOnly() throws {
        let bridgePath = try locateBridgeExecutable()
        let missingSocket = "/tmp/sv-missing-\(UUID().uuidString.prefix(8)).sock"

        let result = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--socket", missingSocket, "--no-autolaunch"],
            stdinPayload: Data()
        )
        XCTAssertNotEqual(result.exitCode, 0)
        XCTAssertTrue(result.stdoutText.isEmpty, "Diagnostics must never be written to stdout")
        XCTAssertFalse(result.stderrText.isEmpty)
        XCTAssertTrue(result.stderrText.contains("secret-vault-mcp:"))
    }

    func testUnknownFlagExitsNonZeroWithStderrOnly() throws {
        let bridgePath = try locateBridgeExecutable()
        let result = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--definitely-unknown-flag"],
            stdinPayload: Data()
        )
        XCTAssertEqual(result.exitCode, 2)
        XCTAssertTrue(result.stdoutText.isEmpty)
        XCTAssertTrue(result.stderrText.contains("Unknown argument"))
    }

    func testHelpAndVersionFlagsExitZeroWithStdoutOnly() throws {
        let bridgePath = try locateBridgeExecutable()

        for flag in ["-h", "--help"] {
            let result = try Self.runBridge(
                bridgePath: bridgePath,
                arguments: [flag],
                stdinPayload: Data()
            )
            XCTAssertEqual(result.exitCode, 0)
            XCTAssertTrue(result.stderrText.isEmpty)
            XCTAssertTrue(result.stdoutText.contains("Usage: secret-vault-mcp"))
            XCTAssertTrue(result.stdoutText.contains("--connect-timeout"))
            XCTAssertTrue(result.stdoutText.contains("10.0"))
        }

        let versionResult = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--version"],
            stdinPayload: Data()
        )
        XCTAssertEqual(versionResult.exitCode, 0)
        XCTAssertTrue(versionResult.stderrText.isEmpty)
        XCTAssertTrue(versionResult.stdoutText.contains("0.1.0"))
    }

    func testEmptySocketAndInvalidAppBundleFlagsRejectedWithExit2() throws {
        let bridgePath = try locateBridgeExecutable()

        let emptySocket = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--socket", "", "--no-autolaunch"],
            stdinPayload: Data()
        )
        XCTAssertEqual(emptySocket.exitCode, 2)
        XCTAssertTrue(emptySocket.stdoutText.isEmpty)
        XCTAssertTrue(emptySocket.stderrText.contains("--socket"))

        let invalidBundle = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--app-bundle", "/tmp/does-not-exist.txt", "--no-autolaunch"],
            stdinPayload: Data()
        )
        XCTAssertEqual(invalidBundle.exitCode, 2)
        XCTAssertTrue(invalidBundle.stdoutText.isEmpty)
        XCTAssertTrue(invalidBundle.stderrText.contains("--app-bundle"))
    }

    func testBridgeRejectsInsecureMode0755ParentDirectory() throws {
        let bridgePath = try locateBridgeExecutable()
        let (dir, _, _) = try makeWorkspace()
        let insecureDir = dir.appendingPathComponent("open-dir", isDirectory: true)
        try FileManager.default.createDirectory(at: insecureDir, withIntermediateDirectories: true)
        XCTAssertEqual(chmod(insecureDir.path, 0o755), 0)

        let socketPath = insecureDir.appendingPathComponent("v.sock").path
        let listenerFD = try Self.bindListeningUnixSocket(path: socketPath)
        defer {
            Darwin.close(listenerFD)
            _ = unlink(socketPath)
        }

        let result = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--socket", socketPath, "--no-autolaunch"],
            stdinPayload: Data(#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.utf8) + Data([0x0A])
        )
        XCTAssertNotEqual(result.exitCode, 0)
        XCTAssertTrue(result.stdoutText.isEmpty)
        XCTAssertTrue(result.stderrText.contains("insecure mode 0755"), "Unexpected stderr: \(result.stderrText)")

        var pfd = pollfd(fd: listenerFD, events: Int16(POLLIN), revents: 0)
        XCTAssertEqual(Darwin.poll(&pfd, 1, 50), 0, "Bridge must not connect to socket inside 0755 parent directory")
    }

    func testBridgeRejectsSymlinkParentDirectory() throws {
        let bridgePath = try locateBridgeExecutable()
        let (dir, _, _) = try makeWorkspace()
        let realDir = dir.appendingPathComponent("real-dir", isDirectory: true)
        try FileManager.default.createDirectory(
            at: realDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        XCTAssertEqual(chmod(realDir.path, 0o700), 0)

        let realSocketPath = realDir.appendingPathComponent("v.sock").path
        let listenerFD = try Self.bindListeningUnixSocket(path: realSocketPath)
        defer {
            Darwin.close(listenerFD)
            _ = unlink(realSocketPath)
        }

        let symlinkDir = dir.appendingPathComponent("sym-dir")
        XCTAssertEqual(symlink(realDir.path, symlinkDir.path), 0)
        let symlinkSocketPath = symlinkDir.appendingPathComponent("v.sock").path

        let result = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: ["--socket", symlinkSocketPath, "--no-autolaunch"],
            stdinPayload: Data(#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.utf8) + Data([0x0A])
        )
        XCTAssertNotEqual(result.exitCode, 0)
        XCTAssertTrue(result.stdoutText.isEmpty)
        XCTAssertTrue(result.stderrText.contains("symlink"), "Unexpected stderr: \(result.stderrText)")

        var pfd = pollfd(fd: listenerFD, events: Int16(POLLIN), revents: 0)
        XCTAssertEqual(Darwin.poll(&pfd, 1, 50), 0, "Bridge must not connect through symlink parent directory")
    }

    func testBridgeBinaryLinksZeroForbiddenFrameworks() throws {
        let bridgePath = try locateBridgeExecutable()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/otool")
        process.arguments = ["-L", bridgePath.rawValue]
        let outPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = outPipe
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)

        let output = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let forbidden = [
            "Security.framework",
            "AppKit.framework",
            "SwiftUI.framework",
            "LocalAuthentication.framework",
            "CryptoKit",
        ]
        for framework in forbidden {
            XCTAssertFalse(output.contains(framework), "Bridge unexpectedly linked \(framework):\n\(output)")
        }
    }

    func testAutoLaunchPassesBackgroundArgAndDoesNotForwardAgentEnvironment() throws {
        let bridgePath = try locateBridgeExecutable()
        let (dir, socketPath, _) = try makeWorkspace()
        let runDir = dir.appendingPathComponent("run", isDirectory: true)
        try FileManager.default.createDirectory(
            at: runDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        XCTAssertEqual(chmod(runDir.path, 0o700), 0)

        let uniqueSuffix = String(UUID().uuidString.lowercased().prefix(8))
        let fakeBundle = dir.appendingPathComponent("ProbeVault-\(uniqueSuffix).app", isDirectory: true)
        let macOSDir = fakeBundle.appendingPathComponent("Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)

        let infoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>CFBundleExecutable</key>
            <string>ProbeVault</string>
            <key>CFBundleIdentifier</key>
            <string>com.choguun.osx-secret-vault-mcp.test-probe.\(uniqueSuffix)</string>
            <key>CFBundlePackageType</key>
            <string>APPL</string>
        </dict>
        </plist>
        """
        try Data(infoPlist.utf8).write(to: fakeBundle.appendingPathComponent("Contents/Info.plist"))

        let argsOutput = dir.appendingPathComponent("received-args.txt")
        let envOutput = dir.appendingPathComponent("received-env.txt")
        let launcherScript = """
        #!/bin/sh
        printf '%s\\n' "$@" > "\(argsOutput.path)"
        env > "\(envOutput.path)"
        """
        let executableURL = macOSDir.appendingPathComponent("ProbeVault")
        try Data(launcherScript.utf8).write(to: executableURL)
        XCTAssertEqual(chmod(executableURL.path, 0o755), 0)

        let result = try Self.runBridge(
            bridgePath: bridgePath,
            arguments: [
                "--socket", socketPath.rawValue,
                "--app-bundle", fakeBundle.path,
                "--connect-timeout", "0.8",
            ],
            stdinPayload: Data(),
            extraEnvironment: [
                "SECRET_VAULT_AGENT_CANARY": "must-not-leak",
                "SECRET_VAULT_APP_SUPPORT": "/tmp/spoofed-support",
            ]
        )

        XCTAssertNotEqual(result.exitCode, 0)
        XCTAssertTrue(result.stdoutText.isEmpty)

        let deadline = Date().addingTimeInterval(2.0)
        while !FileManager.default.fileExists(atPath: envOutput.path) && Date() < deadline {
            usleep(25_000)
        }

        let receivedArgs = try String(contentsOf: argsOutput, encoding: .utf8)
            .split(separator: "\n")
            .map(String.init)
        XCTAssertEqual(receivedArgs, ["--background"])

        let receivedEnv = try String(contentsOf: envOutput, encoding: .utf8)
        XCTAssertFalse(receivedEnv.contains("SECRET_VAULT_AGENT_CANARY"))
        XCTAssertFalse(receivedEnv.contains("SECRET_VAULT_APP_SUPPORT"))
    }

    private struct BridgeRunResult {
        let exitCode: Int32
        let stdoutText: String
        let stderrText: String
    }

    private static func runBridge(
        bridgePath: AbsoluteFilePath,
        arguments: [String],
        stdinPayload: Data,
        extraEnvironment: [String: String] = [:]
    ) throws -> BridgeRunResult {
        let process = Process()
        process.executableURL = bridgePath.fileURL
        process.arguments = arguments
        if !extraEnvironment.isEmpty {
            var env = ProcessInfo.processInfo.environment
            for (key, value) in extraEnvironment {
                env[key] = value
            }
            process.environment = env
        }

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardInput = stdinPipe
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        try process.run()

        let writeGroup = DispatchGroup()
        writeGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer {
                try? stdinPipe.fileHandleForWriting.close()
                writeGroup.leave()
            }
            if !stdinPayload.isEmpty {
                try? stdinPipe.fileHandleForWriting.write(contentsOf: stdinPayload)
            }
        }

        let stdoutData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        let stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        writeGroup.wait()
        process.waitUntilExit()

        return BridgeRunResult(
            exitCode: process.terminationStatus,
            stdoutText: String(decoding: stdoutData, as: UTF8.self),
            stderrText: String(decoding: stderrData, as: UTF8.self)
        )
    }

    private func decodeJSONObject(_ line: String) throws -> [String: JSONValue] {
        let value = try JSONDecoder().decode(JSONValue.self, from: Data(line.utf8))
        return try XCTUnwrap(value.objectValue)
    }

    private func extractToolPayload(_ line: String) throws -> [String: JSONValue] {
        let envelope = try decodeJSONObject(line)
        let result = try XCTUnwrap(envelope["result"]?.objectValue)
        let text = try XCTUnwrap(result["content"]?.arrayValue?.first?.objectValue?["text"]?.stringValue)
        return try decodeJSONObject(text)
    }

    private static func bindListeningUnixSocket(path: String) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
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
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRC == 0, Darwin.listen(fd, 8) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        return fd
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
