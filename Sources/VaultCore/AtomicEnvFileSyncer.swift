import Darwin
import Foundation
import VaultDomain

internal protocol EnvFileSyncer: Sendable {
    func sync(
        target: EnvSyncTarget,
        keyID: KeyID,
        secret: SecretMaterial,
        at now: Date
    ) async -> EnvSyncStatus
}

internal actor AtomicEnvFileSyncer: EnvFileSyncer {
    func sync(
        target: EnvSyncTarget,
        keyID: KeyID,
        secret: SecretMaterial,
        at now: Date
    ) async -> EnvSyncStatus {
        let destPath = target.filePath.rawValue
        let parentPath = target.filePath.fileURL.deletingLastPathComponent().path

        var parentStat = stat()
        if stat(parentPath, &parentStat) != 0 {
            let err = errno
            if err == EACCES || err == EPERM {
                return .failed(at: now, reason: .permissionDenied(parentPath))
            }
            return .failed(at: now, reason: .parentDirectoryMissing(parentPath))
        }
        guard (parentStat.st_mode & S_IFMT) == S_IFDIR else {
            return .failed(at: now, reason: .parentDirectoryMissing(parentPath))
        }

        var targetStat = stat()
        if lstat(destPath, &targetStat) == 0 {
            let fileType = targetStat.st_mode & S_IFMT
            if fileType == S_IFLNK {
                return .failed(at: now, reason: .symlinkTargetRejected(destPath))
            }
            if fileType != S_IFREG {
                return .failed(at: now, reason: .ioError("Target is not a regular file: \(destPath)"))
            }
        } else if errno != ENOENT {
            let err = errno
            if err == EACCES || err == EPERM {
                return .failed(at: now, reason: .permissionDenied(destPath))
            }
            return .failed(
                at: now,
                reason: .ioError("lstat failed on \(destPath): \(String(cString: strerror(err))) (errno \(err))")
            )
        }

        let existingData: Data
        let existingContent: String
        let fileMode: mode_t
        let fileExisted: Bool

        let fd = open(destPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd >= 0 {
            defer { close(fd) }
            var fdStat = stat()
            guard fstat(fd, &fdStat) == 0 else {
                let err = errno
                return .failed(
                    at: now,
                    reason: .ioError("fstat failed on \(destPath): \(String(cString: strerror(err))) (errno \(err))")
                )
            }
            guard (fdStat.st_mode & S_IFMT) == S_IFREG else {
                return .failed(at: now, reason: .ioError("Target is not a regular file: \(destPath)"))
            }
            fileMode = fdStat.st_mode & 0o777
            do {
                existingData = try AtomicFileWriter.readAll(from: fd, path: destPath)
            } catch {
                return .failed(at: now, reason: error.asEnvSyncFailureReason())
            }
            guard let decoded = String(data: existingData, encoding: .utf8) else {
                return .failed(at: now, reason: .ioError("Existing .env file is not valid UTF-8: \(destPath)"))
            }
            existingContent = decoded
            fileExisted = true
        } else {
            let err = errno
            if err == ENOENT {
                existingData = Data()
                existingContent = ""
                fileMode = 0o600
                fileExisted = false
            } else if err == ELOOP {
                return .failed(at: now, reason: .symlinkTargetRejected(destPath))
            } else if err == EACCES || err == EPERM {
                return .failed(at: now, reason: .permissionDenied(destPath))
            } else {
                return .failed(
                    at: now,
                    reason: .ioError("open failed on \(destPath): \(String(cString: strerror(err))) (errno \(err))")
                )
            }
        }

        let patchedContent: String
        do {
            patchedContent = try EnvFilePatcher.patch(
                existingContent: existingContent,
                variable: target.variableName,
                secret: secret,
                format: target.format
            )
        } catch {
            switch error {
            case .unsupportedMultilineSecret:
                return .failed(at: now, reason: .unsupportedMultilineSecret)
            }
        }

        let patchedData = Data(patchedContent.utf8)
        if fileExisted && patchedData == existingData {
            return .unchanged(keyID: keyID, at: now)
        }

        do {
            try AtomicFileWriter.write(patchedData, to: target.filePath, mode: fileMode)
        } catch {
            return .failed(at: now, reason: error.asEnvSyncFailureReason())
        }

        return .synced(keyID: keyID, at: now)
    }
}
