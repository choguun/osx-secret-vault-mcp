import Foundation

public struct PoolID: Hashable, Sendable, Codable, RawRepresentable, CustomStringConvertible {
    public let rawValue: UUID

    public init(rawValue: UUID = UUID()) {
        self.rawValue = rawValue
    }

    public init(_ rawValue: UUID) {
        self.rawValue = rawValue
    }

    public var description: String { rawValue.uuidString }
}

public struct KeyID: Hashable, Sendable, Codable, RawRepresentable, CustomStringConvertible {
    public let rawValue: UUID

    public init(rawValue: UUID = UUID()) {
        self.rawValue = rawValue
    }

    public init(_ rawValue: UUID) {
        self.rawValue = rawValue
    }

    public var description: String { rawValue.uuidString }
}

public struct AuditEventID: Hashable, Sendable, Codable, RawRepresentable, CustomStringConvertible {
    public let rawValue: UUID

    public init(rawValue: UUID = UUID()) {
        self.rawValue = rawValue
    }

    public init(_ rawValue: UUID) {
        self.rawValue = rawValue
    }

    public var description: String { rawValue.uuidString }
}

public struct ApprovalSessionID: Hashable, Sendable, Codable, RawRepresentable, CustomStringConvertible {
    public let rawValue: UUID

    public init(rawValue: UUID = UUID()) {
        self.rawValue = rawValue
    }

    public init(_ rawValue: UUID) {
        self.rawValue = rawValue
    }

    public var description: String { rawValue.uuidString }
}

/// Monotonic per-pool selection counter used to reject stale exhaustion reports (ABA guard).
public struct RotationEpoch: Hashable, Comparable, Sendable, Codable, CustomStringConvertible {
    public let rawValue: UInt64

    public init(_ rawValue: UInt64) {
        self.rawValue = rawValue
    }

    public static let initial = RotationEpoch(0)

    public var next: RotationEpoch {
        RotationEpoch(rawValue &+ 1)
    }

    public var description: String { String(rawValue) }

    public static func < (lhs: RotationEpoch, rhs: RotationEpoch) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.rawValue = try container.decode(UInt64.self)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// Validated MCP pool slug matching `^[a-z0-9][a-z0-9_-]{0,63}$`.
public struct PoolSlug: Hashable, Sendable, Codable, CustomStringConvertible {
    public static let maxLength = 64

    public let rawValue: String

    public init(_ rawValue: String) throws(ValidationError) {
        let bytes = Array(rawValue.utf8)
        guard (1...Self.maxLength).contains(bytes.count) else {
            throw .invalidPoolSlug(rawValue)
        }
        guard Self.isLeadingASCII(bytes[0]) else {
            throw .invalidPoolSlug(rawValue)
        }
        for byte in bytes.dropFirst() where !Self.isBodyASCII(byte) {
            throw .invalidPoolSlug(rawValue)
        }
        self.rawValue = rawValue
    }

    public var description: String { rawValue }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        do {
            self = try PoolSlug(raw)
        } catch {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid PoolSlug: \(raw)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    private static func isLeadingASCII(_ byte: UInt8) -> Bool {
        (0x61...0x7A).contains(byte) || (0x30...0x39).contains(byte)
    }

    private static func isBodyASCII(_ byte: UInt8) -> Bool {
        isLeadingASCII(byte) || byte == 0x5F || byte == 0x2D
    }
}

/// Validated POSIX environment variable name matching `^[A-Za-z_][A-Za-z0-9_]*$`.
public struct EnvVarName: Hashable, Sendable, Codable, CustomStringConvertible {
    public let rawValue: String

    public init(_ rawValue: String) throws(ValidationError) {
        let bytes = Array(rawValue.utf8)
        guard let first = bytes.first, Self.isLeadingASCII(first) else {
            throw .invalidEnvVarName(rawValue)
        }
        for byte in bytes.dropFirst() where !Self.isBodyASCII(byte) {
            throw .invalidEnvVarName(rawValue)
        }
        self.rawValue = rawValue
    }

    public var description: String { rawValue }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        do {
            self = try EnvVarName(raw)
        } catch {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid EnvVarName: \(raw)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    private static func isLeadingASCII(_ byte: UInt8) -> Bool {
        (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte) || byte == 0x5F
    }

    private static func isBodyASCII(_ byte: UInt8) -> Bool {
        isLeadingASCII(byte) || (0x30...0x39).contains(byte)
    }
}

/// Lexically standardized absolute filesystem path. Does not resolve symlinks on disk
/// so downstream file syncers can still detect and reject symlink targets via `O_NOFOLLOW`.
public struct AbsoluteFilePath: Hashable, Sendable, Codable, CustomStringConvertible {
    public let rawValue: String

    public init(_ rawValue: String) throws(ValidationError) {
        guard rawValue.hasPrefix("/"),
              !rawValue.utf8.contains(0),
              !rawValue.utf8.contains(0x0A),
              !rawValue.utf8.contains(0x0D)
        else {
            throw .invalidAbsolutePath(rawValue)
        }
        let standardized = URL(fileURLWithPath: rawValue).standardizedFileURL.path
        guard standardized.hasPrefix("/") else {
            throw .invalidAbsolutePath(rawValue)
        }
        self.rawValue = standardized
    }

    public var fileURL: URL { URL(fileURLWithPath: rawValue) }
    public var description: String { rawValue }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        do {
            self = try AbsoluteFilePath(raw)
        } catch {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid AbsoluteFilePath: \(raw)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public struct KeyFingerprint: Hashable, Sendable, Codable, CustomStringConvertible {
    public let maskedDisplay: String

    private init(maskedDisplay: String) {
        self.maskedDisplay = maskedDisplay
    }

    public static func derive(from secret: SecretMaterial) -> KeyFingerprint {
        let chars = Array(secret.exposeUTF8())
        let masked: String
        if chars.count >= 16 {
            masked = String(chars.prefix(4)) + "..." + String(chars.suffix(4))
        } else if chars.count >= 12 {
            masked = "••••" + String(chars.suffix(4))
        } else if chars.count >= 8 {
            masked = "••••" + String(chars.suffix(2))
        } else {
            masked = "••••"
        }
        return KeyFingerprint(maskedDisplay: masked)
    }

    public var description: String { maskedDisplay }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.maskedDisplay = try container.decode(String.self)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(maskedDisplay)
    }
}

public struct CooldownDuration: Hashable, Comparable, Sendable, Codable {
    public static let minSeconds = 5
    public static let maxSeconds = 7 * 24 * 3600

    public let seconds: Int

    public init(seconds: Int) throws(ValidationError) {
        guard (Self.minSeconds...Self.maxSeconds).contains(seconds) else {
            throw .cooldownOutOfRange(seconds: seconds)
        }
        self.seconds = seconds
    }

    private init(uncheckedSeconds: Int) {
        self.seconds = uncheckedSeconds
    }

    public static func clamped(seconds: Int) -> CooldownDuration {
        CooldownDuration(uncheckedSeconds: min(max(seconds, minSeconds), maxSeconds))
    }

    public static func minutes(_ value: Int) throws(ValidationError) -> CooldownDuration {
        let (total, overflow) = value.multipliedReportingOverflow(by: 60)
        guard !overflow else {
            throw .cooldownOutOfRange(seconds: value < 0 ? Int.min : Int.max)
        }
        return try CooldownDuration(seconds: total)
    }

    public static func hours(_ value: Int) throws(ValidationError) -> CooldownDuration {
        let (total, overflow) = value.multipliedReportingOverflow(by: 3600)
        guard !overflow else {
            throw .cooldownOutOfRange(seconds: value < 0 ? Int.min : Int.max)
        }
        return try CooldownDuration(seconds: total)
    }

    public static let oneMinute = CooldownDuration(uncheckedSeconds: 60)
    public static let fiveMinutes = CooldownDuration(uncheckedSeconds: 5 * 60)
    public static let fifteenMinutes = CooldownDuration(uncheckedSeconds: 15 * 60)
    public static let oneHour = CooldownDuration(uncheckedSeconds: 3600)
    public static let sixHours = CooldownDuration(uncheckedSeconds: 6 * 3600)
    public static let oneDay = CooldownDuration(uncheckedSeconds: 24 * 3600)

    public var timeInterval: TimeInterval { TimeInterval(seconds) }

    public static func < (lhs: CooldownDuration, rhs: CooldownDuration) -> Bool {
        lhs.seconds < rhs.seconds
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let seconds = try container.decode(Int.self)
        do {
            self = try CooldownDuration(seconds: seconds)
        } catch {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "CooldownDuration out of range: \(seconds)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(seconds)
    }
}

public struct SessionDuration: Hashable, Comparable, Sendable, Codable {
    public static let minSeconds = 60
    public static let maxSeconds = 24 * 3600

    public let seconds: Int

    public init(seconds: Int) throws(ValidationError) {
        guard (Self.minSeconds...Self.maxSeconds).contains(seconds) else {
            throw .sessionDurationOutOfRange(seconds: seconds)
        }
        self.seconds = seconds
    }

    private init(uncheckedSeconds: Int) {
        self.seconds = uncheckedSeconds
    }

    public static let fifteenMinutes = SessionDuration(uncheckedSeconds: 15 * 60)
    public static let oneHour = SessionDuration(uncheckedSeconds: 60 * 60)
    public static let eightHours = SessionDuration(uncheckedSeconds: 8 * 60 * 60)

    public var timeInterval: TimeInterval { TimeInterval(seconds) }

    public static func < (lhs: SessionDuration, rhs: SessionDuration) -> Bool {
        lhs.seconds < rhs.seconds
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let seconds = try container.decode(Int.self)
        do {
            self = try SessionDuration(seconds: seconds)
        } catch {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "SessionDuration out of range: \(seconds)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(seconds)
    }
}

public struct RotationCircuitBreakerPolicy: Equatable, Hashable, Sendable, Codable {
    public static let minMaxRotations = 1
    public static let maxMaxRotations = 1_000
    public static let minWindowSeconds = 10
    public static let maxWindowSeconds = 86_400

    public let maxRotations: Int
    public let windowSeconds: Int

    public init(maxRotations: Int, windowSeconds: Int) throws(ValidationError) {
        guard (Self.minMaxRotations...Self.maxMaxRotations).contains(maxRotations) else {
            throw .invalidCircuitBreakerPolicy(
                "maxRotations must be between \(Self.minMaxRotations) and \(Self.maxMaxRotations)"
            )
        }
        guard (Self.minWindowSeconds...Self.maxWindowSeconds).contains(windowSeconds) else {
            throw .invalidCircuitBreakerPolicy(
                "windowSeconds must be between \(Self.minWindowSeconds) and \(Self.maxWindowSeconds)"
            )
        }
        self.maxRotations = maxRotations
        self.windowSeconds = windowSeconds
    }

    private init(uncheckedMaxRotations: Int, windowSeconds: Int) {
        self.maxRotations = uncheckedMaxRotations
        self.windowSeconds = windowSeconds
    }

    public static let `default` = RotationCircuitBreakerPolicy(
        uncheckedMaxRotations: 10,
        windowSeconds: 60
    )

    private enum CodingKeys: String, CodingKey {
        case maxRotations
        case windowSeconds
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let maxRotations = try container.decode(Int.self, forKey: .maxRotations)
        let windowSeconds = try container.decode(Int.self, forKey: .windowSeconds)
        do {
            try self.init(maxRotations: maxRotations, windowSeconds: windowSeconds)
        } catch {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Invalid RotationCircuitBreakerPolicy: \(error)"
                )
            )
        }
    }
}
