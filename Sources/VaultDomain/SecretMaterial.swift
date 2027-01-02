import Foundation

/// Redacted wrapper around raw UTF-8 secret bytes.
/// Intentionally omits `Codable` and `Equatable` so the compiler blocks serializing secrets
/// into persisted snapshots or audit logs. Swift copy-on-write `String` and `Data` buffers
/// cannot guarantee deterministic heap zeroization once exposed to callers such as `JSONEncoder`
/// or UI text views, so this type enforces explicit disclosure boundaries and log redaction
/// rather than claiming hardware-level RAM wiping.
public struct SecretMaterial: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public static let maxByteCount = 64 * 1024

    private let utf8Bytes: Data

    public init(utf8Bytes: Data) throws(ValidationError) {
        guard !utf8Bytes.isEmpty else {
            throw .emptySecretMaterial
        }
        guard utf8Bytes.count <= Self.maxByteCount else {
            throw .secretTooLarge(byteCount: utf8Bytes.count, maxBytes: Self.maxByteCount)
        }
        guard !utf8Bytes.contains(0) else {
            throw .secretContainsNullByte
        }
        guard let decoded = String(bytes: utf8Bytes, encoding: .utf8) else {
            throw .invalidUTF8Secret
        }
        guard !decoded.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw .emptySecretMaterial
        }
        self.utf8Bytes = utf8Bytes
    }

    public init(_ rawValue: String) throws(ValidationError) {
        try self.init(utf8Bytes: Data(rawValue.utf8))
    }

    public var byteCount: Int { utf8Bytes.count }

    public var description: String { "<redacted>" }
    public var debugDescription: String { "<redacted>" }

    public var customMirror: Mirror {
        Mirror(self, children: [])
    }

    public func exposeUTF8() -> String {
        String(decoding: utf8Bytes, as: UTF8.self)
    }

    public func withRawBytes<R>(_ body: (Data) throws -> R) rethrows -> R {
        try body(utf8Bytes)
    }

    public func isContentEqual(to other: SecretMaterial) -> Bool {
        guard utf8Bytes.count == other.utf8Bytes.count else {
            return false
        }
        var diff: UInt8 = 0
        for (lhs, rhs) in zip(utf8Bytes, other.utf8Bytes) {
            diff |= lhs ^ rhs
        }
        return diff == 0
    }
}
