import Darwin
import Foundation
import VaultDomain

internal protocol AuditLogStore: Sendable {
    func append(_ event: AuditEvent) async
    func recent(limit: Int, poolID: PoolID?) async throws(VaultError) -> [AuditEvent]
}

internal actor NDJSONAuditLog: AuditLogStore {
    internal static let defaultMaxFileBytes: UInt64 = 5 * 1024 * 1024
    internal static let defaultMaxArchives = 3

    private let filePath: AbsoluteFilePath
    private let maxFileBytes: UInt64
    private let maxArchives: Int

    internal init(
        filePath: AbsoluteFilePath,
        maxFileBytes: UInt64 = NDJSONAuditLog.defaultMaxFileBytes,
        maxArchives: Int = NDJSONAuditLog.defaultMaxArchives
    ) {
        self.filePath = filePath
        self.maxFileBytes = max(1, maxFileBytes)
        self.maxArchives = max(0, maxArchives)
    }

    func append(_ event: AuditEvent) async {
        guard var lineData = try? VaultJSONCoding.makeCompactEncoder().encode(event) else {
            return
        }
        lineData.append(0x0A)

        let path = filePath.rawValue
        var st = stat()
        if lstat(path, &st) == 0 {
            let fileType = st.st_mode & S_IFMT
            if fileType == S_IFLNK || fileType != S_IFREG {
                return
            }
            let currentSize = UInt64(max(0, st.st_size))
            if currentSize > 0 && currentSize + UInt64(lineData.count) > maxFileBytes {
                rotateFiles()
            }
        }

        let fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR)
        guard fd >= 0 else {
            return
        }
        defer { close(fd) }

        _ = fchmod(fd, 0o600)
        do {
            try AtomicFileWriter.writeAll(lineData, to: fd, path: path)
            try AtomicFileWriter.fsyncDescriptor(fd, path: path)
        } catch {
            return
        }
    }

    func recent(limit: Int, poolID: PoolID?) async throws(VaultError) -> [AuditEvent] {
        guard limit > 0 else {
            return []
        }

        var candidatePaths: [String] = [filePath.rawValue]
        if maxArchives > 0 {
            for index in 1...maxArchives {
                candidatePaths.append("\(filePath.rawValue).\(index)")
            }
        }

        let decoder = VaultJSONCoding.makeDecoder()
        var results: [AuditEvent] = []
        results.reserveCapacity(min(limit, 256))

        for path in candidatePaths {
            if results.count >= limit {
                break
            }

            let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            if fd < 0 {
                let err = errno
                if err == ENOENT {
                    continue
                }
                if err == ELOOP {
                    throw .storageError("Refusing symlink audit log at \(path)")
                }
                throw .storageError(
                    "Failed to open audit log \(path): \(String(cString: strerror(err))) (errno \(err))"
                )
            }

            let data: Data
            do {
                data = try AtomicFileWriter.readAll(from: fd, path: path)
                close(fd)
            } catch {
                close(fd)
                throw error.asVaultError()
            }

            let lines = data.split(separator: 0x0A, omittingEmptySubsequences: true)
            for slice in lines.reversed() {
                if results.count >= limit {
                    break
                }
                guard let event = try? decoder.decode(AuditEvent.self, from: Data(slice)) else {
                    continue
                }
                if let poolID, event.poolID != poolID {
                    continue
                }
                results.append(event)
            }
        }

        return results
    }

    private func rotateFiles() {
        let basePath = filePath.rawValue
        let parentPath = filePath.fileURL.deletingLastPathComponent().path

        if maxArchives == 0 {
            _ = unlink(basePath)
        } else {
            let oldestPath = "\(basePath).\(maxArchives)"
            _ = unlink(oldestPath)

            if maxArchives > 1 {
                for index in stride(from: maxArchives - 1, through: 1, by: -1) {
                    let src = "\(basePath).\(index)"
                    let dst = "\(basePath).\(index + 1)"
                    _ = rename(src, dst)
                }
            }
            _ = rename(basePath, "\(basePath).1")
        }

        let parentFD = open(parentPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        if parentFD >= 0 {
            _ = try? AtomicFileWriter.fsyncDescriptor(parentFD, path: parentPath)
            close(parentFD)
        }
    }
}
