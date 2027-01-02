import Darwin
import Foundation
import VaultDomain

internal enum AtomicFileWriterError: Error, Equatable, Sendable {
    case parentDirectoryMissing(String)
    case symlinkDestinationRejected(String)
    case permissionDenied(String)
    case ioError(String)

    func asVaultError() -> VaultError {
        switch self {
        case .parentDirectoryMissing(let path):
            return .storageError("Parent directory missing: \(path)")
        case .symlinkDestinationRejected(let path):
            return .storageError("Refusing symlink destination: \(path)")
        case .permissionDenied(let path):
            return .storageError("Permission denied: \(path)")
        case .ioError(let message):
            return .storageError(message)
        }
    }

    func asEnvSyncFailureReason() -> EnvSyncFailureReason {
        switch self {
        case .parentDirectoryMissing(let path):
            return .parentDirectoryMissing(path)
        case .symlinkDestinationRejected(let path):
            return .symlinkTargetRejected(path)
        case .permissionDenied(let path):
            return .permissionDenied(path)
        case .ioError(let message):
            return .ioError(message)
        }
    }
}

internal enum AtomicFileWriter {
    internal static func write(
        _ data: Data,
        to destination: AbsoluteFilePath,
        mode: mode_t = 0o600
    ) throws(AtomicFileWriterError) {
        let destPath = destination.rawValue
        let destURL = destination.fileURL
        let parentURL = destURL.deletingLastPathComponent()
        let parentPath = parentURL.path

        let parentFD = open(parentPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard parentFD >= 0 else {
            let err = errno
            if err == ENOENT || err == ENOTDIR {
                throw .parentDirectoryMissing(parentPath)
            }
            if err == EACCES || err == EPERM {
                throw .permissionDenied(parentPath)
            }
            throw .ioError("Failed to open parent directory \(parentPath): \(String(cString: strerror(err))) (errno \(err))")
        }
        defer { close(parentFD) }

        try rejectSymlinkOrNonRegular(at: destPath)

        let tempName = ".\(destURL.lastPathComponent).\(UUID().uuidString).tmp"
        let tempPath = parentURL.appendingPathComponent(tempName, isDirectory: false).path

        let tempFD = open(tempPath, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode)
        guard tempFD >= 0 else {
            let err = errno
            if err == EACCES || err == EPERM {
                throw .permissionDenied(parentPath)
            }
            throw .ioError("Failed to create temp file \(tempPath): \(String(cString: strerror(err))) (errno \(err))")
        }

        var tempClosed = false
        var renamed = false
        defer {
            if !tempClosed {
                close(tempFD)
            }
            if !renamed {
                _ = unlink(tempPath)
            }
        }

        // Enforce exact mode regardless of process umask (e.g. preserving 0640 on .env files).
        guard fchmod(tempFD, mode) == 0 else {
            let err = errno
            throw .ioError("fchmod failed on \(tempPath): \(String(cString: strerror(err))) (errno \(err))")
        }

        try writeAll(data, to: tempFD, path: tempPath)
        try fsyncDescriptor(tempFD, path: tempPath)

        guard close(tempFD) == 0 else {
            let err = errno
            tempClosed = true
            throw .ioError("close failed on \(tempPath): \(String(cString: strerror(err))) (errno \(err))")
        }
        tempClosed = true

        try rejectSymlinkOrNonRegular(at: destPath)

        guard rename(tempPath, destPath) == 0 else {
            let err = errno
            if err == EACCES || err == EPERM {
                throw .permissionDenied(destPath)
            }
            throw .ioError("rename failed for \(destPath): \(String(cString: strerror(err))) (errno \(err))")
        }
        renamed = true

        try fsyncDescriptor(parentFD, path: parentPath)
    }

    internal static func writeAll(
        _ data: Data,
        to fd: Int32,
        path: String
    ) throws(AtomicFileWriterError) {
        if data.isEmpty {
            return
        }
        let result: AtomicFileWriterError? = data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else {
                return nil
            }
            var offset = 0
            let total = rawBuffer.count
            while offset < total {
                let written = Darwin.write(fd, base.advanced(by: offset), total - offset)
                if written > 0 {
                    offset += written
                } else if written < 0 && errno == EINTR {
                    continue
                } else {
                    let err = errno
                    if err == EACCES || err == EPERM {
                        return .permissionDenied(path)
                    }
                    return .ioError("write failed on \(path): \(String(cString: strerror(err))) (errno \(err))")
                }
            }
            return nil
        }
        if let error = result {
            throw error
        }
    }

    internal static func readAll(from fd: Int32, path: String) throws(AtomicFileWriterError) -> Data {
        var output = Data()
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            let count = buffer.withUnsafeMutableBytes { rawBuffer in
                Darwin.read(fd, rawBuffer.baseAddress, rawBuffer.count)
            }
            if count > 0 {
                output.append(contentsOf: buffer.prefix(count))
            } else if count == 0 {
                return output
            } else if errno == EINTR {
                continue
            } else {
                let err = errno
                if err == EACCES || err == EPERM {
                    throw .permissionDenied(path)
                }
                throw .ioError("read failed on \(path): \(String(cString: strerror(err))) (errno \(err))")
            }
        }
    }

    internal static func fsyncDescriptor(_ fd: Int32, path: String) throws(AtomicFileWriterError) {
        while true {
            if fsync(fd) == 0 {
                return
            }
            let err = errno
            if err == EINTR {
                continue
            }
            throw .ioError("fsync failed on \(path): \(String(cString: strerror(err))) (errno \(err))")
        }
    }

    private static func rejectSymlinkOrNonRegular(at path: String) throws(AtomicFileWriterError) {
        var st = stat()
        if lstat(path, &st) == 0 {
            let fileType = st.st_mode & S_IFMT
            if fileType == S_IFLNK {
                throw .symlinkDestinationRejected(path)
            }
            if fileType != S_IFREG {
                throw .ioError("Destination is not a regular file: \(path)")
            }
        } else if errno != ENOENT {
            let err = errno
            if err == EACCES || err == EPERM {
                throw .permissionDenied(path)
            }
            throw .ioError("lstat failed on \(path): \(String(cString: strerror(err))) (errno \(err))")
        }
    }
}
