import Foundation

internal enum JSONRPCID: Equatable, Hashable, Sendable {
    case string(String)
    case int(Int64)
    case uint(UInt64)
    case null

    var jsonValue: JSONValue {
        switch self {
        case .string(let value):
            return .string(value)
        case .int(let value):
            return .int(value)
        case .uint(let value):
            return .uint(value)
        case .null:
            return .null
        }
    }
}

internal struct JSONRPCRequest: Equatable, Sendable {
    let id: JSONRPCID?
    let method: String
    let params: [String: JSONValue]

    var isNotification: Bool { id == nil }
}

internal enum JSONRPCParseOutcome: Equatable, Sendable {
    case request(JSONRPCRequest)
    case error(id: JSONRPCID, code: Int64, message: String)
}

internal struct MCPClientInfo: Equatable, Sendable {
    let name: String
    let version: String?
}

internal enum MCPProtocol {
    static let maxLineBytes = 1 * 1024 * 1024
    static let maxDisplayStringLength = 128
    static let supportedProtocolVersions: [String] = ["2025-03-26", "2024-11-05"]
    static let defaultProtocolVersion = "2025-03-26"
    static let serverName = "osx-secret-vault-mcp"
    static let serverVersion = "0.1.0"

    static let parseErrorCode: Int64 = -32700
    static let invalidRequestCode: Int64 = -32600
    static let methodNotFoundCode: Int64 = -32601
    static let invalidParamsCode: Int64 = -32602
    static let internalErrorCode: Int64 = -32603

    static func negotiateProtocolVersion(requested: String?) -> String {
        if let requested, supportedProtocolVersions.contains(requested) {
            return requested
        }
        return defaultProtocolVersion
    }

    static func decodeRequest(lineData: Data) -> JSONRPCParseOutcome {
        guard lineData.count <= maxLineBytes else {
            return .error(
                id: .null,
                code: invalidRequestCode,
                message: "Request exceeds maximum line size of \(maxLineBytes) bytes"
            )
        }

        let value: JSONValue
        do {
            value = try JSONDecoder().decode(JSONValue.self, from: lineData)
        } catch {
            return .error(id: .null, code: parseErrorCode, message: "Parse error")
        }

        guard case .object(let object) = value else {
            return .error(
                id: .null,
                code: invalidRequestCode,
                message: "Invalid Request: expected JSON object"
            )
        }

        let requestID: JSONRPCID?
        if let rawID = object["id"] {
            switch rawID {
            case .string(let s):
                requestID = .string(s)
            case .int(let n):
                requestID = .int(n)
            case .uint(let n):
                requestID = .uint(n)
            case .null:
                requestID = .null
            default:
                return .error(
                    id: .null,
                    code: invalidRequestCode,
                    message: "Invalid Request: id must be a string, integer, or null"
                )
            }
        } else {
            requestID = nil
        }

        guard object["jsonrpc"] == .string("2.0") else {
            return .error(
                id: requestID ?? .null,
                code: invalidRequestCode,
                message: "Invalid Request: jsonrpc must be '2.0'"
            )
        }

        guard case .string(let method) = object["method"], !method.isEmpty else {
            return .error(
                id: requestID ?? .null,
                code: invalidRequestCode,
                message: "Invalid Request: method must be a non-empty string"
            )
        }

        let params: [String: JSONValue]
        if let rawParams = object["params"] {
            switch rawParams {
            case .object(let dict):
                params = dict
            case .array:
                return .error(
                    id: requestID ?? .null,
                    code: invalidParamsCode,
                    message: "Invalid params: expected JSON object"
                )
            default:
                return .error(
                    id: requestID ?? .null,
                    code: invalidRequestCode,
                    message: "Invalid Request: params must be an object"
                )
            }
        } else {
            params = [:]
        }

        return .request(JSONRPCRequest(id: requestID, method: method, params: params))
    }

    static func sanitizeDisplayString(_ raw: String, maxLength: Int = maxDisplayStringLength) -> String {
        var cleanedScalars = String.UnicodeScalarView()
        cleanedScalars.reserveCapacity(min(raw.unicodeScalars.count, maxLength))
        for scalar in raw.unicodeScalars {
            if scalar.value < 0x20 || scalar.value == 0x7F {
                continue
            }
            cleanedScalars.append(scalar)
        }
        let trimmed = String(cleanedScalars).trimmingCharacters(in: .whitespaces)
        if trimmed.count <= maxLength {
            return trimmed
        }
        return String(trimmed.prefix(maxLength))
    }

    static func parseInitializeParams(_ params: [String: JSONValue]) -> (protocolVersion: String, clientInfo: MCPClientInfo?) {
        let requestedVersion = params["protocolVersion"]?.stringValue
        let negotiated = negotiateProtocolVersion(requested: requestedVersion)

        var clientInfo: MCPClientInfo?
        if let infoObject = params["clientInfo"]?.objectValue,
           let rawName = infoObject["name"]?.stringValue {
            let sanitizedName = sanitizeDisplayString(rawName)
            if !sanitizedName.isEmpty {
                let sanitizedVersion = infoObject["version"]?.stringValue.map { sanitizeDisplayString($0) }
                clientInfo = MCPClientInfo(
                    name: sanitizedName,
                    version: (sanitizedVersion?.isEmpty == false) ? sanitizedVersion : nil
                )
            }
        }

        return (negotiated, clientInfo)
    }

    static func initializeResult(protocolVersion: String) -> JSONValue {
        .object([
            "protocolVersion": .string(protocolVersion),
            "capabilities": .object([
                "tools": .object([
                    "listChanged": .bool(false),
                ]),
            ]),
            "serverInfo": .object([
                "name": .string(serverName),
                "version": .string(serverVersion),
            ]),
        ])
    }

    static func encodeResultResponse(id: JSONRPCID, result: JSONValue) -> Data {
        let envelope: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": id.jsonValue,
            "result": result,
        ])
        return encodeFramedJSON(envelope)
    }

    static func encodeErrorResponse(id: JSONRPCID, code: Int64, message: String) -> Data {
        let envelope: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": id.jsonValue,
            "error": .object([
                "code": .int(code),
                "message": .string(message),
            ]),
        ])
        return encodeFramedJSON(envelope)
    }

    static func encodeOversizedFrameError() -> Data {
        encodeErrorResponse(
            id: .null,
            code: invalidRequestCode,
            message: "Request exceeds maximum line size of \(maxLineBytes) bytes"
        )
    }

    private static func encodeFramedJSON(_ value: JSONValue) -> Data {
        var data: Data
        do {
            data = try value.encodedCompactData()
        } catch {
            data = Data(#"{"error":{"code":-32603,"message":"Internal serialization error"},"id":null,"jsonrpc":"2.0"}"#.utf8)
        }
        data.append(0x0A)
        return data
    }
}
