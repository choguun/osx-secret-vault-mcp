import Foundation

public enum EnvFilePatcher {
    public static func patch(
        existingContent: String,
        variable: EnvVarName,
        secret: SecretMaterial,
        format: EnvFileFormat
    ) throws(EnvPatchError) -> String {
        let rawSecret = secret.exposeUTF8()
        // Inspect UTF-8 bytes directly because Swift treats "\r\n" as one grapheme cluster.
        if rawSecret.utf8.contains(0x0A) || rawSecret.utf8.contains(0x0D) {
            throw .unsupportedMultilineSecret
        }

        let renderedLine = renderAssignment(
            variable: variable,
            rawSecret: rawSecret,
            format: format
        )

        if existingContent.isEmpty {
            return renderedLine + "\n"
        }

        let defaultLineEnding = existingContent.contains("\r\n") ? "\r\n" : "\n"
        var lines = splitPreservingLineEndings(existingContent)
        var replaced = false

        for index in lines.indices where matchesAssignment(line: lines[index].content, variableName: variable.rawValue) {
            lines[index].content = renderedLine
            replaced = true
        }

        if !replaced {
            if let lastIndex = lines.indices.last, lines[lastIndex].lineEnding.isEmpty {
                lines[lastIndex].lineEnding = defaultLineEnding
            }
            lines.append((content: renderedLine, lineEnding: defaultLineEnding))
        }

        var output = String()
        output.reserveCapacity(existingContent.utf8.count + renderedLine.utf8.count + 2)
        for entry in lines {
            output.append(entry.content)
            output.append(entry.lineEnding)
        }
        return output
    }

    private static func renderAssignment(
        variable: EnvVarName,
        rawSecret: String,
        format: EnvFileFormat
    ) -> String {
        switch format {
        case .dotenv:
            if !rawSecret.utf8.contains(0x27) {
                return "\(variable.rawValue)='\(rawSecret)'"
            }
            let escaped = escapeDotenvDoubleQuoted(rawSecret)
            return "\(variable.rawValue)=\"\(escaped)\""
        case .shellExport:
            let escaped = escapeShellDoubleQuoted(rawSecret)
            return "export \(variable.rawValue)=\"\(escaped)\""
        }
    }

    private static func escapeDotenvDoubleQuoted(_ value: String) -> String {
        var escaped = String()
        escaped.reserveCapacity(value.utf8.count + 8)
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\\":
                escaped.append("\\\\")
            case "\"":
                escaped.append("\\\"")
            default:
                escaped.unicodeScalars.append(scalar)
            }
        }
        return escaped
    }

    private static func escapeShellDoubleQuoted(_ value: String) -> String {
        var escaped = String()
        escaped.reserveCapacity(value.utf8.count + 8)
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\\":
                escaped.append("\\\\")
            case "\"":
                escaped.append("\\\"")
            case "$":
                escaped.append("\\$")
            case "`":
                escaped.append("\\`")
            default:
                escaped.unicodeScalars.append(scalar)
            }
        }
        return escaped
    }

    private static func matchesAssignment(line: String, variableName: String) -> Bool {
        var slice = line[...]
        if slice.hasPrefix("export") {
            let afterExport = slice.dropFirst(6)
            if let first = afterExport.first, first == " " || first == "\t" {
                slice = afterExport.drop(while: { $0 == " " || $0 == "\t" })
            }
        }

        guard slice.hasPrefix(variableName) else {
            return false
        }
        let afterName = slice.dropFirst(variableName.count)
        return afterName.first == "="
    }

    private static func splitPreservingLineEndings(
        _ content: String
    ) -> [(content: String, lineEnding: String)] {
        var result: [(content: String, lineEnding: String)] = []
        var lineStart = content.startIndex
        var index = content.startIndex

        while index < content.endIndex {
            let character = content[index]
            if character == "\r\n" || character == "\n" || character == "\r" {
                let nextIndex = content.index(after: index)
                result.append((
                    content: String(content[lineStart..<index]),
                    lineEnding: String(character)
                ))
                lineStart = nextIndex
                index = nextIndex
            } else {
                index = content.index(after: index)
            }
        }

        if lineStart < content.endIndex {
            result.append((
                content: String(content[lineStart..<content.endIndex]),
                lineEnding: ""
            ))
        }

        return result
    }
}
