import CryptoKit
import Darwin
import Foundation
import VaultDomain

public struct VaultPaths: Equatable, Hashable, Sendable {
    public static let maxSocketPathUTF8Bytes = 103

    public let appSupportDirectory: URL
    public let runDirectory: URL
    public let metadataFile: AbsoluteFilePath
    public let auditLogFile: AbsoluteFilePath
    public let instanceLockFile: AbsoluteFilePath
    public let socketPath: AbsoluteFilePath
    public let usesFallbackSocketDirectory: Bool

    public static func defaultAppSupportDirectory() -> URL {
        let base = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("SecretVault", isDirectory: true)
            .standardizedFileURL
    }

    public static func bundledBridgePath(bundle: Bundle = .main) throws(ValidationError) -> AbsoluteFilePath {
        let path = bundle.bundleURL
            .appendingPathComponent("Contents/MacOS/secret-vault-mcp", isDirectory: false)
            .path
        return try AbsoluteFilePath(path)
    }

    public static func resolve(
        appSupportDirectory: URL? = nil,
        prepareDirectories: Bool = true
    ) throws(VaultError) -> VaultPaths {
        let defaultDir = canonicalizeParentPreservingLeaf(defaultAppSupportDirectory())
        let resolvedAppSupport = canonicalizeParentPreservingLeaf(appSupportDirectory ?? defaultDir)
        let isCustomDirectory = appSupportDirectory != nil && resolvedAppSupport.path != defaultDir.path
        let runDirectory = resolvedAppSupport.appendingPathComponent("run", isDirectory: true)

        let metadataFile: AbsoluteFilePath
        let auditLogFile: AbsoluteFilePath
        let instanceLockFile: AbsoluteFilePath
        let primarySocketPath: AbsoluteFilePath
        do {
            metadataFile = try AbsoluteFilePath(
                resolvedAppSupport.appendingPathComponent("vault-state.json", isDirectory: false).path
            )
            auditLogFile = try AbsoluteFilePath(
                resolvedAppSupport.appendingPathComponent("audit.jsonl", isDirectory: false).path
            )
            instanceLockFile = try AbsoluteFilePath(
                runDirectory.appendingPathComponent("instance.lock", isDirectory: false).path
            )
            primarySocketPath = try AbsoluteFilePath(
                runDirectory.appendingPathComponent("v.sock", isDirectory: false).path
            )
        } catch {
            throw .validation(error)
        }

        if prepareDirectories {
            try ensureSecureDirectory(at: resolvedAppSupport)
            try ensureSecureDirectory(at: runDirectory)
        }

        let socketPath: AbsoluteFilePath
        let usesFallback: Bool
        if primarySocketPath.rawValue.utf8.count <= maxSocketPathUTF8Bytes {
            socketPath = primarySocketPath
            usesFallback = false
        } else {
            let uid = getuid()
            let dirName: String
            if isCustomDirectory {
                let hash = shortDeterministicHash(resolvedAppSupport.path)
                dirName = "sv-\(uid)-\(hash)"
            } else {
                dirName = "sv-\(uid)"
            }
            let fallbackDir = URL(fileURLWithPath: "/tmp", isDirectory: true)
                .appendingPathComponent(dirName, isDirectory: true)
            if prepareDirectories {
                try ensureSecureDirectory(at: fallbackDir)
            }

            let candidate: AbsoluteFilePath
            do {
                candidate = try AbsoluteFilePath(
                    fallbackDir.appendingPathComponent("v.sock", isDirectory: false).path
                )
            } catch {
                throw .validation(error)
            }
            guard candidate.rawValue.utf8.count <= maxSocketPathUTF8Bytes else {
                throw .storageError("Fallback socket path exceeds \(maxSocketPathUTF8Bytes) UTF-8 bytes: \(candidate.rawValue)")
            }
            socketPath = candidate
            usesFallback = true
        }

        return VaultPaths(
            appSupportDirectory: resolvedAppSupport,
            runDirectory: runDirectory,
            metadataFile: metadataFile,
            auditLogFile: auditLogFile,
            instanceLockFile: instanceLockFile,
            socketPath: socketPath,
            usesFallbackSocketDirectory: usesFallback
        )
    }

    internal static func ensureSecureDirectory(at url: URL) throws(VaultError) {
        let standardized = url.standardizedFileURL
        let path = standardized.path

        var preStat = stat()
        if lstat(path, &preStat) == 0 {
            if (preStat.st_mode & S_IFMT) == S_IFLNK {
                throw .storageError("Refusing symlink directory at \(path)")
            }
            if (preStat.st_mode & S_IFMT) != S_IFDIR {
                throw .storageError("Expected directory at \(path)")
            }
        } else if errno == ENOENT {
            let parent = standardized.deletingLastPathComponent()
            if parent.path != path && !FileManager.default.fileExists(atPath: parent.path) {
                do {
                    try FileManager.default.createDirectory(
                        at: parent,
                        withIntermediateDirectories: true,
                        attributes: [.posixPermissions: NSNumber(value: 0o700)]
                    )
                } catch {
                    throw .storageError("Failed to create parent directory for \(path): \(error.localizedDescription)")
                }
            }
            if mkdir(path, 0o700) != 0 && errno != EEXIST {
                let err = errno
                throw .storageError("Failed to create directory \(path): \(String(cString: strerror(err))) (errno \(err))")
            }
        } else {
            let err = errno
            throw .storageError("Failed to inspect directory \(path): \(String(cString: strerror(err))) (errno \(err))")
        }

        let fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            let err = errno
            if err == ELOOP {
                throw .storageError("Refusing symlink directory at \(path)")
            }
            throw .storageError("Failed to open directory \(path): \(String(cString: strerror(err))) (errno \(err))")
        }
        defer { close(fd) }

        var fdStat = stat()
        guard fstat(fd, &fdStat) == 0 else {
            let err = errno
            throw .storageError("fstat failed on \(path): \(String(cString: strerror(err))) (errno \(err))")
        }
        guard (fdStat.st_mode & S_IFMT) == S_IFDIR else {
            throw .storageError("Path is not a directory: \(path)")
        }
        guard fdStat.st_uid == getuid() else {
            throw .storageError("Directory \(path) is owned by uid \(fdStat.st_uid), expected \(getuid())")
        }
        if (fdStat.st_mode & 0o777) != 0o700 {
            guard fchmod(fd, 0o700) == 0 else {
                let err = errno
                throw .storageError("fchmod(0700) failed on \(path): \(String(cString: strerror(err))) (errno \(err))")
            }
        }
    }

    internal static func canonicalizeParentPreservingLeaf(_ url: URL) -> URL {
        let standardized = url.standardizedFileURL
        guard standardized.path != "/" else {
            return standardized
        }
        let leaf = standardized.lastPathComponent
        guard !leaf.isEmpty, leaf != "/" else {
            return standardized
        }
        let parentPath = standardized.deletingLastPathComponent().path
        let canonicalParent = canonicalPath(parentPath)
        return URL(fileURLWithPath: canonicalParent, isDirectory: true)
            .appendingPathComponent(leaf, isDirectory: true)
    }

    private static func canonicalPath(_ rawPath: String) -> String {
        if let resolved = posixRealpath(rawPath) {
            return resolved
        }

        if rawPath.hasPrefix("/") {
            let rawComponents = rawPath.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
            if rawComponents.count > 1 {
                for prefixCount in stride(from: rawComponents.count - 1, through: 1, by: -1) {
                    let candidate = "/" + rawComponents[0..<prefixCount].joined(separator: "/")
                    if let resolvedAncestor = posixRealpath(candidate) {
                        var result = URL(fileURLWithPath: resolvedAncestor, isDirectory: true)
                        for component in rawComponents[prefixCount...] {
                            result.appendPathComponent(component, isDirectory: true)
                        }
                        return result.path
                    }
                }
            }
        }

        return URL(fileURLWithPath: rawPath).standardizedFileURL.path
    }

    private static func posixRealpath(_ path: String) -> String? {
        guard let cResolved = realpath(path, nil) else {
            return nil
        }
        defer { free(cResolved) }
        return String(cString: cResolved)
    }

    private static func shortDeterministicHash(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.prefix(4).map { String(format: "%02x", $0) }.joined()
    }
}
