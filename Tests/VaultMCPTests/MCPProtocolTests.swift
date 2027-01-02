import Darwin
import Foundation
import Security
import XCTest
import VaultCore
import VaultDomain
@testable import VaultMCP

final class MCPProtocolTests: XCTestCase {
    func testVersionNegotiationSupportedAndFallback() {
        XCTAssertEqual(MCPProtocol.negotiateProtocolVersion(requested: "2025-03-26"), "2025-03-26")
        XCTAssertEqual(MCPProtocol.negotiateProtocolVersion(requested: "2024-11-05"), "2024-11-05")
        XCTAssertEqual(MCPProtocol.negotiateProtocolVersion(requested: "2099-01-01"), "2025-03-26")
        XCTAssertEqual(MCPProtocol.negotiateProtocolVersion(requested: nil), "2025-03-26")
    }

    func testDecodeRequestsWithStringIntegerNullIDsAndNotifications() {
        let stringIDLine = Data(#"{"jsonrpc":"2.0","id":"req-abc","method":"ping"}"#.utf8)
        XCTAssertEqual(
            MCPProtocol.decodeRequest(lineData: stringIDLine),
            .request(JSONRPCRequest(id: .string("req-abc"), method: "ping", params: [:]))
        )

        let intIDLine = Data(#"{"jsonrpc":"2.0","id":42,"method":"tools/list","params":{}}"#.utf8)
        XCTAssertEqual(
            MCPProtocol.decodeRequest(lineData: intIDLine),
            .request(JSONRPCRequest(id: .int(42), method: "tools/list", params: [:]))
        )

        let nullIDLine = Data(#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#.utf8)
        XCTAssertEqual(
            MCPProtocol.decodeRequest(lineData: nullIDLine),
            .request(JSONRPCRequest(id: .null, method: "ping", params: [:]))
        )

        let notificationLine = Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8)
        if case .request(let req) = MCPProtocol.decodeRequest(lineData: notificationLine) {
            XCTAssertTrue(req.isNotification)
            XCTAssertNil(req.id)
            XCTAssertEqual(req.method, "notifications/initialized")
        } else {
            XCTFail("Expected valid notification request")
        }
    }

    func testJSONValuePreservesBoolIntUInt64DoubleDistinction() throws {
        let json = Data(
            #"{"b_true":true,"b_false":false,"zero":0,"one":1,"u64_mid":9223372036854775808,"u64_max":18446744073709551615,"float":1.5,"nil":null}"#.utf8
        )
        let decoded = try JSONDecoder().decode(JSONValue.self, from: json)
        let dict = try XCTUnwrap(decoded.objectValue)
        XCTAssertEqual(dict["b_true"], .bool(true))
        XCTAssertEqual(dict["b_false"], .bool(false))
        XCTAssertEqual(dict["zero"], .int(0))
        XCTAssertEqual(dict["one"], .int(1))
        XCTAssertEqual(dict["u64_mid"], .uint(UInt64(Int64.max) + 1))
        XCTAssertEqual(dict["u64_mid"]?.uint64Value, UInt64(Int64.max) + 1)
        XCTAssertNil(dict["u64_mid"]?.int64Value)
        XCTAssertEqual(dict["u64_max"], .uint(UInt64.max))
        XCTAssertEqual(dict["u64_max"]?.uint64Value, UInt64.max)
        XCTAssertEqual(dict["float"], .double(1.5))
        XCTAssertEqual(dict["nil"], .null)

        let reencoded = try JSONValue.unsigned(UInt64.max).encodedCompactString()
        XCTAssertEqual(reencoded, "18446744073709551615")
    }

    func testMalformedJSONAndInvalidRequestsReturnStandardJSONRPCErrors() {
        let malformed = MCPProtocol.decodeRequest(lineData: Data("{not-valid-json".utf8))
        if case .error(let id, let code, _) = malformed {
            XCTAssertEqual(id, .null)
            XCTAssertEqual(code, MCPProtocol.parseErrorCode)
        } else {
            XCTFail("Expected -32700 parse error")
        }

        let arrayPayload = MCPProtocol.decodeRequest(lineData: Data("[1,2,3]".utf8))
        if case .error(let id, let code, _) = arrayPayload {
            XCTAssertEqual(id, .null)
            XCTAssertEqual(code, MCPProtocol.invalidRequestCode)
        } else {
            XCTFail("Expected -32600 for array payload")
        }

        let wrongVersion = MCPProtocol.decodeRequest(
            lineData: Data(#"{"jsonrpc":"1.0","id":7,"method":"ping"}"#.utf8)
        )
        if case .error(let id, let code, _) = wrongVersion {
            XCTAssertEqual(id, .int(7))
            XCTAssertEqual(code, MCPProtocol.invalidRequestCode)
        } else {
            XCTFail("Expected -32600 for jsonrpc 1.0")
        }

        let boolID = MCPProtocol.decodeRequest(
            lineData: Data(#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#.utf8)
        )
        if case .error(let id, let code, _) = boolID {
            XCTAssertEqual(id, .null)
            XCTAssertEqual(code, MCPProtocol.invalidRequestCode)
        } else {
            XCTFail("Expected -32600 for boolean id")
        }

        let arrayParams = MCPProtocol.decodeRequest(
            lineData: Data(#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":[1,2]}"#.utf8)
        )
        if case .error(let id, let code, _) = arrayParams {
            XCTAssertEqual(id, .int(9))
            XCTAssertEqual(code, MCPProtocol.invalidParamsCode)
        } else {
            XCTFail("Expected -32602 for array params")
        }

        let nullParams = MCPProtocol.decodeRequest(
            lineData: Data(#"{"jsonrpc":"2.0","id":10,"method":"ping","params":null}"#.utf8)
        )
        if case .error(let id, let code, _) = nullParams {
            XCTAssertEqual(id, .int(10))
            XCTAssertEqual(code, MCPProtocol.invalidRequestCode)
        } else {
            XCTFail("Expected -32600 for null params")
        }
    }

    func testOversizedLineBoundaryGuard() {
        let exactLimit = Data(repeating: UInt8(ascii: " "), count: MCPProtocol.maxLineBytes)
        if case .error(_, let code, _) = MCPProtocol.decodeRequest(lineData: exactLimit) {
            XCTAssertEqual(code, MCPProtocol.parseErrorCode)
        } else {
            XCTFail("Expected whitespace line at exact limit to pass size guard and hit parse error")
        }

        let oneByteOver = Data(repeating: UInt8(ascii: "a"), count: MCPProtocol.maxLineBytes + 1)
        if case .error(let id, let code, _) = MCPProtocol.decodeRequest(lineData: oneByteOver) {
            XCTAssertEqual(id, .null)
            XCTAssertEqual(code, MCPProtocol.invalidRequestCode)
        } else {
            XCTFail("Expected -32600 for oversized frame")
        }
    }

    func testSingleSourceMCPToolSchemaCompleteness() throws {
        let descriptors = try XCTUnwrap(MCPTool.allDescriptorsJSON.arrayValue)
        XCTAssertEqual(descriptors.count, 4)

        let names = descriptors.compactMap { $0.objectValue?["name"]?.stringValue }
        XCTAssertEqual(names, ["list_pools", "get_pool_status", "get_secret", "report_quota_exhausted"])

        for descriptor in descriptors {
            let obj = try XCTUnwrap(descriptor.objectValue)
            let desc = try XCTUnwrap(obj["description"]?.stringValue)
            XCTAssertFalse(desc.isEmpty)
            let schema = try XCTUnwrap(obj["inputSchema"]?.objectValue)
            XCTAssertEqual(schema["type"], .string("object"))
            XCTAssertNotNil(schema["properties"]?.objectValue)
        }

        let reportSchema = try XCTUnwrap(MCPTool.reportQuotaExhausted.inputSchema.objectValue)
        let required = try XCTUnwrap(reportSchema["required"]?.arrayValue).compactMap(\.stringValue)
        XCTAssertEqual(required, ["pool", "key_id"])

        let props = try XCTUnwrap(reportSchema["properties"]?.objectValue)
        let reasonEnum = try XCTUnwrap(props["reason"]?.objectValue?["enum"]?.arrayValue).compactMap(\.stringValue)
        XCTAssertEqual(reasonEnum, ExhaustionReason.allCases.map(\.rawValue))
    }

    func testISO8601DateParsingVariants() {
        XCTAssertNotNil(MCPProtocolTests.parse("2027-01-01T17:53:34Z"))
        XCTAssertNotNil(MCPProtocolTests.parse("2027-01-01T17:53:34.123Z"))
        XCTAssertNotNil(MCPProtocolTests.parse("2027-01-01T19:53:34+02:00"))
        XCTAssertNil(MCPProtocolTests.parse("not-a-date"))
    }

    func testEnvSyncFailureSanitizationStripsHostPaths() {
        let secretPath = "/Users/alice/private-project/.env.production"
        let cases: [(EnvSyncFailureReason, String)] = [
            (.parentDirectoryMissing(secretPath), "parent_directory_missing"),
            (.symlinkTargetRejected(secretPath), "symlink_target_rejected"),
            (.unsupportedMultilineSecret, "unsupported_multiline_secret"),
            (.permissionDenied(secretPath), "permission_denied"),
            (.ioError("Failed writing \(secretPath)"), "io_error"),
        ]
        for (reason, expectedCode) in cases {
            let code = MCPTool.sanitizeEnvSyncFailure(reason)
            XCTAssertEqual(code, expectedCode)
            XCTAssertFalse(code.contains(secretPath))
            XCTAssertFalse(code.contains("alice"))
        }
    }

    func testSessionLifecycleErrorsAndOversizedStreamRecovery() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcp-proto-session-\(UUID().uuidString)", isDirectory: true)
        let service = "com.choguun.osx-secret-vault-mcp.test.proto.\(UUID().uuidString)"
        defer {
            Self.cleanupKeychainService(service)
            try? FileManager.default.removeItem(at: tempDir)
        }

        let vault = try await Vault.live(
            appSupportDirectory: tempDir,
            keychainService: service,
            biometricEnabled: false
        )

        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        let serverFD = fds[0]
        let clientFD = fds[1]
        defer { Darwin.close(clientFD) }

        let updatedPeers = PeerCapture()
        let initialPeer = AgentPeer(
            pid: getpid(),
            executablePath: "/usr/bin/xctest",
            displayName: "xctest",
            viaSelfRelay: false,
            uid: getuid()
        )
        let channel = SocketChannel(fd: serverFD)
        let sessionTask = Task {
            await MCPSession.run(
                channel: channel,
                initialPeer: initialPeer,
                vault: vault,
                onPeerUpdated: { peer in
                    await updatedPeers.record(peer)
                }
            )
        }

        let client = RawSocketClient(fd: clientFD)

        let initResp = try client.roundTrip(
            #"{"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"claude-code","version":"2.1"}}}"#
        )
        XCTAssertEqual(initResp["id"], .string("init-1"))
        XCTAssertEqual(initResp["result"]?.objectValue?["protocolVersion"], .string("2024-11-05"))

        try client.sendLine(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)

        let pingResp = try client.roundTrip(#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)
        XCTAssertEqual(pingResp["id"], .int(2))
        XCTAssertEqual(pingResp["result"], .object([:]))

        let unknownMethod = try client.roundTrip(#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#)
        XCTAssertEqual(unknownMethod["id"], .int(3))
        XCTAssertEqual(unknownMethod["error"]?.objectValue?["code"], .int(MCPProtocol.methodNotFoundCode))

        let unknownTool = try client.roundTrip(
            #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}"#
        )
        XCTAssertEqual(unknownTool["error"]?.objectValue?["code"], .int(MCPProtocol.invalidParamsCode))

        let badUUID = try client.roundTrip(
            #"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"report_quota_exhausted","arguments":{"pool":"demo","key_id":"not-a-uuid"}}}"#
        )
        XCTAssertEqual(badUUID["error"]?.objectValue?["code"], .int(MCPProtocol.invalidParamsCode))

        let negEpoch = try client.roundTrip(
            #"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"report_quota_exhausted","arguments":{"pool":"demo","key_id":"00000000-0000-0000-0000-000000000001","observed_epoch":-1}}}"#
        )
        XCTAssertEqual(negEpoch["error"]?.objectValue?["code"], .int(MCPProtocol.invalidParamsCode))

        let malformedResp = try client.roundTrip("{broken-json")
        XCTAssertEqual(malformedResp["error"]?.objectValue?["code"], .int(MCPProtocol.parseErrorCode))

        let oversizedLine = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"padding\":\""
            + String(repeating: "x", count: MCPProtocol.maxLineBytes + 200_000)
            + "\"}"
        let oversizedResp = try client.roundTrip(oversizedLine)
        XCTAssertEqual(oversizedResp["id"], .null)
        XCTAssertEqual(oversizedResp["error"]?.objectValue?["code"], .int(MCPProtocol.invalidRequestCode))

        let recoveryPing = try client.roundTrip(#"{"jsonrpc":"2.0","id":8,"method":"ping"}"#)
        XCTAssertEqual(recoveryPing["id"], .int(8))
        XCTAssertEqual(recoveryPing["result"], .object([:]))

        _ = Darwin.shutdown(clientFD, SHUT_WR)
        await sessionTask.value

        let captured = await updatedPeers.latest()
        XCTAssertEqual(captured?.reportedClientName, "claude-code")
        XCTAssertEqual(captured?.reportedClientVersion, "2.1")
    }

    func testDuplicateInitializeNullArgumentsSanitizationAndUInt64Epoch() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcp-proto-sec-\(UUID().uuidString)", isDirectory: true)
        let service = "com.choguun.osx-secret-vault-mcp.test.proto.sec.\(UUID().uuidString)"
        defer {
            Self.cleanupKeychainService(service)
            try? FileManager.default.removeItem(at: tempDir)
        }

        let vault = try await Vault.live(
            appSupportDirectory: tempDir,
            keychainService: service,
            biometricEnabled: false
        )
        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("epoch-pool"),
                displayName: "Epoch Pool",
                accessPolicy: .autoApprove
            )
        )
        let key = try await vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial("sk-epoch-1-aaaaaaaa11111111")
        )
        let backupKey = try await vault.addKey(
            poolID: pool.id,
            label: "Backup",
            secret: try SecretMaterial("sk-epoch-2-bbbbbbbb22222222")
        )

        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        let serverFD = fds[0]
        let clientFD = fds[1]
        defer { Darwin.close(clientFD) }

        let updatedPeers = PeerCapture()
        let initialPeer = AgentPeer(
            pid: getpid(),
            executablePath: "/usr/bin/xctest",
            displayName: "xctest",
            viaSelfRelay: false,
            uid: getuid()
        )
        let channel = SocketChannel(fd: serverFD)
        let sessionTask = Task {
            await MCPSession.run(
                channel: channel,
                initialPeer: initialPeer,
                vault: vault,
                onPeerUpdated: { peer in
                    await updatedPeers.record(peer)
                }
            )
        }

        let client = RawSocketClient(fd: clientFD)

        let dirtyName = "\u{001B}[31mclaude\n\r\t\u{007F}" + String(repeating: "x", count: 200)
        let dirtyVersion = "1.0\u{0007}\u{001B}" + String(repeating: "9", count: 200)
        let initReq: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object([
                "protocolVersion": .string("2025-03-26"),
                "clientInfo": .object([
                    "name": .string(dirtyName),
                    "version": .string(dirtyVersion),
                ]),
            ]),
        ])
        let firstInit = try client.roundTrip(try initReq.encodedCompactString())
        XCTAssertNotNil(firstInit["result"])

        let secondInit = try client.roundTrip(
            #"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"spoofed-agent","version":"9.9"}}}"#
        )
        XCTAssertEqual(secondInit["error"]?.objectValue?["code"], .int(MCPProtocol.invalidRequestCode))

        let nullArgs = try client.roundTrip(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_pools","arguments":null}}"#
        )
        XCTAssertEqual(nullArgs["error"]?.objectValue?["code"], .int(MCPProtocol.invalidRequestCode))

        let longMethod = "\u{001B}bad\nmethod_" + String(repeating: "m", count: 220)
        let unknownMethodReq: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(4),
            "method": .string(longMethod),
        ])
        let unknownMethodResp = try client.roundTrip(try unknownMethodReq.encodedCompactString())
        let methodErrMsg = try XCTUnwrap(unknownMethodResp["error"]?.objectValue?["message"]?.stringValue)
        XCTAssertLessThanOrEqual(methodErrMsg.count, "Method not found: ".count + MCPProtocol.maxDisplayStringLength)
        XCTAssertFalse(methodErrMsg.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F })

        let longTool = "\u{0007}bad\ttool_" + String(repeating: "t", count: 220)
        let unknownToolReq: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(5),
            "method": .string("tools/call"),
            "params": .object([
                "name": .string(longTool),
                "arguments": .object([:]),
            ]),
        ])
        let unknownToolResp = try client.roundTrip(try unknownToolReq.encodedCompactString())
        let toolErrMsg = try XCTUnwrap(unknownToolResp["error"]?.objectValue?["message"]?.stringValue)
        XCTAssertLessThanOrEqual(toolErrMsg.count, "Unknown tool: ".count + MCPProtocol.maxDisplayStringLength)
        XCTAssertFalse(toolErrMsg.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F })

        let maxEpochResp = try client.roundTrip(
            #"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"report_quota_exhausted","arguments":{"pool":"epoch-pool","key_id":"\#(key.id.rawValue.uuidString)","observed_epoch":18446744073709551615}}}"#
        )
        XCTAssertNil(maxEpochResp["error"])
        let resultObj = try XCTUnwrap(maxEpochResp["result"]?.objectValue)
        XCTAssertEqual(resultObj["isError"], .bool(false))
        let contentText = try XCTUnwrap(resultObj["content"]?.arrayValue?.first?.objectValue?["text"]?.stringValue)
        let payload = try XCTUnwrap(try JSONDecoder().decode(JSONValue.self, from: Data(contentText.utf8)).objectValue)
        XCTAssertEqual(payload["outcome"], .string("rotated"))
        XCTAssertEqual(payload["key_id"], .string(backupKey.id.rawValue.uuidString))

        _ = Darwin.shutdown(clientFD, SHUT_WR)
        await sessionTask.value

        let captured = await updatedPeers.latest()
        let capturedName = try XCTUnwrap(captured?.reportedClientName)
        let capturedVersion = try XCTUnwrap(captured?.reportedClientVersion)
        XCTAssertEqual(capturedName.count, MCPProtocol.maxDisplayStringLength)
        XCTAssertEqual(capturedVersion.count, MCPProtocol.maxDisplayStringLength)
        XCTAssertTrue(capturedName.hasPrefix("[31mclaude"))
        XCTAssertNotEqual(capturedName, "spoofed-agent")
        XCTAssertFalse(capturedName.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F })
        XCTAssertFalse(capturedVersion.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F })
    }

    func testSocketChannelWriteTimeoutFailsStalledNonReadingPeer() async throws {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        let writerFD = fds[0]
        let stalledReaderFD = fds[1]
        defer { Darwin.close(stalledReaderFD) }

        var smallBuf: Int32 = 4096
        _ = setsockopt(writerFD, SOL_SOCKET, SO_SNDBUF, &smallBuf, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(stalledReaderFD, SOL_SOCKET, SO_RCVBUF, &smallBuf, socklen_t(MemoryLayout<Int32>.size))

        let channel = SocketChannel(fd: writerFD, writeTimeout: .milliseconds(150))
        defer { channel.close() }

        let largePayload = Data(repeating: UInt8(ascii: "A"), count: 1_024 * 1_024)
        let start = ContinuousClock.now
        do {
            try await channel.writeAll(largePayload)
            XCTFail("Expected writeAll to time out against a non-reading peer")
        } catch let error as SocketChannelError {
            if case .writeTimedOut = error {
            } else {
                XCTFail("Expected writeTimedOut, got \(error)")
            }
        }
        let elapsed = ContinuousClock.now - start
        XCTAssertLessThan(elapsed, .seconds(3))
    }

    private static func parse(_ raw: String) -> Date? {
        MCPTool.parseISO8601Date(raw)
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

private actor PeerCapture {
    private var lastPeer: AgentPeer?

    func record(_ peer: AgentPeer) {
        lastPeer = peer
    }

    func latest() -> AgentPeer? {
        lastPeer
    }
}

private final class RawSocketClient {
    let fd: Int32
    private var readBuffer = Data()

    init(fd: Int32) {
        self.fd = fd
    }

    func sendLine(_ line: String) throws {
        var data = Data(line.utf8)
        data.append(0x0A)
        var offset = 0
        while offset < data.count {
            let remaining = data.count - offset
            let written = data.withUnsafeBytes { rawBuffer -> Int in
                guard let base = rawBuffer.baseAddress else { return 0 }
                return Darwin.write(fd, base.advanced(by: offset), remaining)
            }
            if written > 0 {
                offset += written
            } else if errno == EINTR {
                continue
            } else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
        }
    }

    func readLine() throws -> Data {
        var chunk = [UInt8](repeating: 0, count: 8192)
        while true {
            if let nlIndex = readBuffer.firstIndex(of: 0x0A) {
                let line = Data(readBuffer[..<nlIndex])
                readBuffer.removeSubrange(...nlIndex)
                return line
            }
            let n = chunk.withUnsafeMutableBytes { rawBuffer in
                Darwin.read(fd, rawBuffer.baseAddress, rawBuffer.count)
            }
            if n > 0 {
                readBuffer.append(contentsOf: chunk.prefix(n))
            } else if n == 0 {
                throw NSError(domain: "RawSocketClient", code: 1, userInfo: [NSLocalizedDescriptionKey: "Unexpected EOF"])
            } else if errno == EINTR {
                continue
            } else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
        }
    }

    func roundTrip(_ line: String) throws -> [String: JSONValue] {
        try sendLine(line)
        let responseLine = try readLine()
        let decoded = try JSONDecoder().decode(JSONValue.self, from: responseLine)
        return try XCTUnwrap(decoded.objectValue)
    }
}
