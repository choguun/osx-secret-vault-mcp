import Darwin
import Foundation
import VaultDomain

internal enum VaultJSONCoding {
    internal static func makePrettyEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var container = encoder.singleValueContainer()
            try container.encode(date.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true)))
        }
        return encoder
    }

    internal static func makeCompactEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var container = encoder.singleValueContainer()
            try container.encode(date.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true)))
        }
        return encoder
    }

    internal static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let raw = try container.decode(String.self)
            if let parsed = try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(raw) {
                return parsed
            }
            if let parsed = try? Date.ISO8601FormatStyle(includingFractionalSeconds: false).parse(raw) {
                return parsed
            }
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid ISO-8601 date string: \(raw)"
            )
        }
        return decoder
    }
}

internal protocol StateFileStore: Sendable {
    func load() throws(VaultError) -> [SecretPool]
    func save(_ pools: [SecretPool]) throws(VaultError)
}

internal final class AtomicJSONStateStore: StateFileStore {
    private struct SchemaHeader: Decodable {
        let schemaVersion: Int
    }

    private struct PersistedVaultState: Codable {
        let schemaVersion: Int
        let pools: [SecretPool]
    }

    private let filePath: AbsoluteFilePath

    internal init(filePath: AbsoluteFilePath) {
        self.filePath = filePath
    }

    func load() throws(VaultError) -> [SecretPool] {
        let path = filePath.rawValue
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            let err = errno
            if err == ENOENT {
                return []
            }
            if err == ELOOP {
                throw .storageError("Refusing symlink state file at \(path)")
            }
            throw .storageError("Failed to open state file \(path): \(String(cString: strerror(err))) (errno \(err))")
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0 else {
            let err = errno
            throw .storageError("fstat failed on state file \(path): \(String(cString: strerror(err))) (errno \(err))")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw .storageError("State file is not a regular file: \(path)")
        }

        let data: Data
        do {
            data = try AtomicFileWriter.readAll(from: fd, path: path)
        } catch {
            throw error.asVaultError()
        }

        let decoder = VaultJSONCoding.makeDecoder()
        let header: SchemaHeader
        do {
            header = try decoder.decode(SchemaHeader.self, from: data)
        } catch {
            throw .storageError("Corrupt vault state file at \(path): \(error.localizedDescription)")
        }

        guard header.schemaVersion == VaultSnapshot.currentSchemaVersion else {
            throw .staleSnapshotSchema(
                foundVersion: header.schemaVersion,
                supportedVersion: VaultSnapshot.currentSchemaVersion
            )
        }

        let persisted: PersistedVaultState
        do {
            persisted = try decoder.decode(PersistedVaultState.self, from: data)
        } catch {
            throw .storageError("Failed to decode vault state file at \(path): \(error.localizedDescription)")
        }

        try PoolStateMachine.validateAllPoolInvariants(persisted.pools)
        return persisted.pools
    }

    func save(_ pools: [SecretPool]) throws(VaultError) {
        try PoolStateMachine.validateAllPoolInvariants(pools)
        let persisted = PersistedVaultState(
            schemaVersion: VaultSnapshot.currentSchemaVersion,
            pools: pools
        )
        let data: Data
        do {
            data = try VaultJSONCoding.makePrettyEncoder().encode(persisted)
        } catch {
            throw .storageError("Failed to encode vault state: \(error.localizedDescription)")
        }
        try backupExistingStateIfPresent()
        do {
            try AtomicFileWriter.write(data, to: filePath, mode: 0o600)
        } catch {
            throw error.asVaultError()
        }
    }

    private func backupExistingStateIfPresent() throws(VaultError) {
        let path = filePath.rawValue
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            let err = errno
            if err == ENOENT {
                return
            }
            if err == ELOOP {
                throw .storageError("Refusing symlink state file at \(path)")
            }
            throw .storageError("Failed to open existing state file \(path) for backup: \(String(cString: strerror(err))) (errno \(err))")
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0 else {
            let err = errno
            throw .storageError("fstat failed on existing state file \(path): \(String(cString: strerror(err))) (errno \(err))")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw .storageError("State file is not a regular file: \(path)")
        }

        let existingBytes: Data
        do {
            existingBytes = try AtomicFileWriter.readAll(from: fd, path: path)
        } catch {
            throw error.asVaultError()
        }

        let backupPath: AbsoluteFilePath
        do {
            backupPath = try AbsoluteFilePath(path + ".bak")
        } catch {
            throw .validation(error)
        }
        do {
            try AtomicFileWriter.write(existingBytes, to: backupPath, mode: 0o600)
        } catch {
            throw error.asVaultError()
        }
    }
}
