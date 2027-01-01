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

    func testJSONValuePreservesBoolIntDoubleDistinction() throws {
        let json = Data(#"{"b_true":true,"b_false":false,"zero":0,"one":1,"float":1.5,"nil":null}"#.utf8)
        let decoded = try JSONDecoder().decode(JSONValue.self, from: json)
        let dict = try XCTUnwrap(decoded.objectValue)
        XCTAssertEqual(dict["b_true"], .bool(true))
        XCTAssertEqual(dict["b_false"], .bool(false))
        XCTAssertEqual(dict["zero"], .int(0))
        XCTAssertEqual(dict["one"], .int(1))
        XCTAssertEqual(dict["float"], .double(1.5))
        XCTAssertEqual(dict["nil"], .null)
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
