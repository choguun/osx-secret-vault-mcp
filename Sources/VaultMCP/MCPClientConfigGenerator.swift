import Foundation
import VaultDomain

public enum MCPClientKind: String, CaseIterable, Identifiable, Sendable {
    case claudeCode = "claude_code"
    case codex = "codex"
    case cursor = "cursor"
    case antigravity = "antigravity"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .claudeCode:
            return "Claude Code"
        case .codex:
            return "Codex"
        case .cursor:
            return "Cursor"
        case .antigravity:
            return "Antigravity"
        }
    }

    public var configFileHint: String {
        switch self {
        case .claudeCode:
            return "~/.claude.json"
        case .codex:
            return "~/.codex/config.toml"
        case .cursor:
            return "~/.cursor/mcp.json"
        case .antigravity:
            return "~/.gemini/antigravity/mcp_config.json"
        }
    }

    public var format: String {
        switch self {
        case .claudeCode, .cursor, .antigravity:
            return "json"
        case .codex:
            return "toml"
        }
    }
}

public struct ClientConfigSnippet: Equatable, Hashable, Sendable {
    public let client: MCPClientKind
    public let title: String
    public let configFileHint: String
    public let format: String
    public let content: String

    public init(
        client: MCPClientKind,
        title: String,
        configFileHint: String,
        format: String,
        content: String
    ) {
        self.client = client
        self.title = title
        self.configFileHint = configFileHint
        self.format = format
        self.content = content
    }
}

public enum MCPClientConfigGenerator {
    public static func snippet(
        for client: MCPClientKind,
        bridgePath: AbsoluteFilePath
    ) -> ClientConfigSnippet {
        let content: String
        switch client {
        case .claudeCode, .cursor, .antigravity:
            content = renderJSONSnippet(bridgePath: bridgePath.rawValue)
        case .codex:
            content = renderCodexTOMLSnippet(bridgePath: bridgePath.rawValue)
        }
        return ClientConfigSnippet(
            client: client,
            title: client.displayName,
            configFileHint: client.configFileHint,
            format: client.format,
            content: content
        )
    }

    public static func allSnippets(bridgePath: AbsoluteFilePath) -> [ClientConfigSnippet] {
        MCPClientKind.allCases.map { snippet(for: $0, bridgePath: bridgePath) }
    }

    private static func renderJSONSnippet(bridgePath: String) -> String {
        let payload: [String: Any] = [
            "mcpServers": [
                "secret-vault": [
                    "command": bridgePath,
                ],
            ],
        ]
        if let data = try? JSONSerialization.data(
            withJSONObject: payload,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        ) {
            return String(decoding: data, as: UTF8.self) + "\n"
        }
        let escaped = escapeQuotedString(bridgePath)
        return "{\n  \"mcpServers\": {\n    \"secret-vault\": {\n      \"command\": \"\(escaped)\"\n    }\n  }\n}\n"
    }

    private static func renderCodexTOMLSnippet(bridgePath: String) -> String {
        let escaped = escapeQuotedString(bridgePath)
        return """
        [mcp_servers.secret_vault]
        command = "\(escaped)"

        """
    }

    internal static func escapeQuotedString(_ raw: String) -> String {
        var result = ""
        result.reserveCapacity(raw.count)
        for scalar in raw.unicodeScalars {
            switch scalar.value {
            case 0x5C:
                result.append("\\\\")
            case 0x22:
                result.append("\\\"")
            case 0x08:
                result.append("\\b")
            case 0x09:
                result.append("\\t")
            case 0x0A:
                result.append("\\n")
            case 0x0C:
                result.append("\\f")
            case 0x0D:
                result.append("\\r")
            case 0x00...0x1F, 0x7F:
                result.append(String(format: "\\u%04X", scalar.value))
            default:
                result.unicodeScalars.append(scalar)
            }
        }
        return result
    }
}
