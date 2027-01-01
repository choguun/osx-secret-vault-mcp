import Darwin
import Foundation
import VaultDomain

public final class SingleInstanceGuard: @unchecked Sendable {
    public let lockFilePath: AbsoluteFilePath

    private let stateLock = NSLock()
    private var fileDescriptor: Int32

    private init(fileDescriptor: Int32, lockFilePath: AbsoluteFilePath) {
        self.fileDescriptor = fileDescriptor
        self.lockFilePath = lockFilePath
    }

    public static func acquire(paths: VaultPaths) throws(VaultError) -> SingleInstanceGuard? {
        try acquire(at: paths.instanceLockFile)
    }

    public static func acquire(at lockFile: AbsoluteFilePath) throws(VaultError) -> SingleInstanceGuard? {
        let parentDir = lockFile.fileURL.deletingLastPathComponent()
        try VaultPaths.ensureSecureDirectory(at: parentDir)

        // O_CLOEXEC prevents child processes spawned by the app from inheriting the held flock fd.
        let fd = open(lockFile.rawValue, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR)
        guard fd >= 0 else {
            let err = errno
            if err == ELOOP {
                throw .storageError("Refusing symlink lock file at \(lockFile.rawValue)")
            }
            throw .storageError(
                "Failed to open instance lock \(lockFile.rawValue): \(String(cString: strerror(err))) (errno \(err))"
            )
        }

        var st = stat()
        guard fstat(fd, &st) == 0 else {
            let err = errno
            close(fd)
            throw .storageError(
                "fstat failed on instance lock \(lockFile.rawValue): \(String(cString: strerror(err))) (errno \(err))"
            )
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            close(fd)
            throw .storageError("Instance lock path is not a regular file: \(lockFile.rawValue)")
        }
        if (st.st_mode & 0o777) != 0o600 {
            _ = fchmod(fd, 0o600)
        }

        while true {
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                break
            }
            let err = errno
            if err == EINTR {
                continue
            }
            close(fd)
            if err == EWOULDBLOCK || err == EAGAIN {
                return nil
            }
            throw .storageError(
                "flock failed on \(lockFile.rawValue): \(String(cString: strerror(err))) (errno \(err))"
            )
        }

        let pidBytes = Array("\(getpid())\n".utf8)
        if ftruncate(fd, 0) == 0 {
            _ = pidBytes.withUnsafeBytes { buffer in
                pwrite(fd, buffer.baseAddress, buffer.count, 0)
            }
        }

        return SingleInstanceGuard(fileDescriptor: fd, lockFilePath: lockFile)
    }

    public func release() {
        stateLock.lock()
        let fd = fileDescriptor
        fileDescriptor = -1
        stateLock.unlock()

        // Never unlink the lock file on release; unlinking lets a racing process lock a different inode.
        if fd >= 0 {
            _ = flock(fd, LOCK_UN)
            close(fd)
        }
    }

    deinit {
        release()
    }
}
