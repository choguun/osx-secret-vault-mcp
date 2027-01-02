import Darwin
import Foundation
import VaultDomain

internal enum PeerAuthenticationError: Error, Equatable, Sendable {
    case credentialLookupFailed(errno: Int32)
    case uidMismatch(peerUID: UInt32, expectedUID: UInt32)
    case pidLookupFailed(errno: Int32)
    case executablePathLookupFailed(pid: Int32)
}

internal struct PeerProcessInfo: Equatable, Sendable {
    let pid: Int32
    let uid: UInt32
    let executablePath: String
}

internal struct PeerAuthenticator: Sendable {
    let expectedBridgeExecutablePath: AbsoluteFilePath?
    let expectedUID: UInt32

    init(
        expectedBridgeExecutablePath: AbsoluteFilePath? = nil,
        expectedUID: UInt32 = getuid()
    ) {
        self.expectedBridgeExecutablePath = expectedBridgeExecutablePath
        self.expectedUID = expectedUID
    }

    func authenticate(socketFD: Int32) throws(PeerAuthenticationError) -> AgentPeer {
        let peerUID = try Self.readPeerUID(socketFD: socketFD)
        guard peerUID == expectedUID else {
            throw .uidMismatch(peerUID: peerUID, expectedUID: expectedUID)
        }

        let peerPID = try Self.readPeerPID(socketFD: socketFD)

        var auditToken: audit_token_t?
        let peerPath: String
        switch Self.readPeerAuditToken(socketFD: socketFD) {
        case .token(let token):
            auditToken = token
            guard let resolved = Self.resolveExecutablePath(auditToken: token) else {
                throw .executablePathLookupFailed(pid: peerPID)
            }
            peerPath = resolved
        case .unsupported:
            guard let resolved = Self.resolveExecutablePath(pid: peerPID) else {
                throw .executablePathLookupFailed(pid: peerPID)
            }
            peerPath = resolved
        case .failed(let err):
            throw .credentialLookupFailed(errno: err)
        }

        let direct = PeerProcessInfo(pid: peerPID, uid: peerUID, executablePath: peerPath)
        let targetUID = expectedUID
        return resolvePeerIdentity(direct: direct) { pid in
            Self.resolveParentProcess(of: pid, childAuditToken: auditToken, expectedUID: targetUID)
        }
    }

    func resolvePeerIdentity(
        direct: PeerProcessInfo,
        parentLookup: (Int32) -> PeerProcessInfo?
    ) -> AgentPeer {
        let normalizedDirectPath = Self.canonicalPath(direct.executablePath)
        let shouldHop = Self.matchesExpectedBridge(
            peerCanonicalPath: normalizedDirectPath,
            expectedBridgePath: expectedBridgeExecutablePath
        )

        if shouldHop,
           let parent = parentLookup(direct.pid),
           parent.pid > 1,
           parent.uid == expectedUID {
            let normalizedParentPath = Self.canonicalPath(parent.executablePath)
            return AgentPeer(
                pid: parent.pid,
                executablePath: normalizedParentPath,
                displayName: Self.displayName(for: normalizedParentPath, pid: parent.pid),
                viaSelfRelay: true,
                uid: direct.uid
            )
        }

        return AgentPeer(
            pid: direct.pid,
            executablePath: normalizedDirectPath,
            displayName: Self.displayName(for: normalizedDirectPath, pid: direct.pid),
            viaSelfRelay: false,
            uid: direct.uid
        )
    }

    static func matchesExpectedBridge(
        peerCanonicalPath: String,
        expectedBridgePath: AbsoluteFilePath?
    ) -> Bool {
        guard let expectedBridgePath else {
            return false
        }
        // Resolve symlinks on both sides because proc_pidpath returns kernel paths such as /private/tmp.
        return peerCanonicalPath == canonicalPath(expectedBridgePath.rawValue)
    }

    static func canonicalPath(_ rawPath: String) -> String {
        if let resolved = posixRealpath(rawPath) {
            return resolved
        }

        if rawPath.hasPrefix("/") {
            let rawComponents = rawPath.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
            if rawComponents.count > 1 {
                for prefixCount in stride(from: rawComponents.count - 1, through: 1, by: -1) {
                    let candidate = "/" + rawComponents[0..<prefixCount].joined(separator: "/")
                    if let resolvedAncestor = posixRealpath(candidate) {
                        var result = URL(fileURLWithPath: resolvedAncestor)
                        for component in rawComponents[prefixCount...] {
                            result.appendPathComponent(component)
                        }
                        return result.standardizedFileURL.path
                    }
                }
            }
        }

        return URL(fileURLWithPath: rawPath).standardizedFileURL.path
    }

    private enum AuditTokenLookup {
        case token(audit_token_t)
        case unsupported
        case failed(errno: Int32)
    }

    private static func posixRealpath(_ path: String) -> String? {
        guard let cResolved = realpath(path, nil) else {
            return nil
        }
        defer { free(cResolved) }
        return String(cString: cResolved)
    }

    private static func displayName(for path: String, pid: Int32) -> String {
        let name = URL(fileURLWithPath: path).lastPathComponent
        return name.isEmpty ? "pid-\(pid)" : name
    }

    private static func readPeerUID(socketFD: Int32) throws(PeerAuthenticationError) -> UInt32 {
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        let rc = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len)
        guard rc == 0 else {
            throw .credentialLookupFailed(errno: errno)
        }
        guard len == socklen_t(MemoryLayout<xucred>.size),
              cred.cr_version == XUCRED_VERSION
        else {
            throw .credentialLookupFailed(errno: EINVAL)
        }
        return cred.cr_uid
    }

    private static func readPeerPID(socketFD: Int32) throws(PeerAuthenticationError) -> Int32 {
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        let rc = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERPID, &pid, &len)
        guard rc == 0 else {
            throw .pidLookupFailed(errno: errno)
        }
        guard len == socklen_t(MemoryLayout<pid_t>.size), pid > 0 else {
            throw .pidLookupFailed(errno: EINVAL)
        }
        return pid
    }

    private static func readPeerAuditToken(socketFD: Int32) -> AuditTokenLookup {
        var token = audit_token_t()
        var len = socklen_t(MemoryLayout<audit_token_t>.size)
        let rc = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len)
        guard rc == 0 else {
            let err = errno
            if err == ENOPROTOOPT || err == EOPNOTSUPP {
                return .unsupported
            }
            return .failed(errno: err)
        }
        guard len == socklen_t(MemoryLayout<audit_token_t>.size) else {
            return .failed(errno: EINVAL)
        }
        return .token(token)
    }

    private static func resolveExecutablePath(auditToken: audit_token_t) -> String? {
        var mutableToken = auditToken
        let maxSize = Int(MAXPATHLEN) * 4
        var buffer = [UInt8](repeating: 0, count: maxSize)
        let byteCount = buffer.withUnsafeMutableBytes { rawBuffer in
            proc_pidpath_audittoken(&mutableToken, rawBuffer.baseAddress, UInt32(maxSize))
        }
        guard byteCount > 0 else {
            return nil
        }
        return String(decoding: buffer.prefix(Int(byteCount)), as: UTF8.self)
    }

    private static func resolveExecutablePath(pid: Int32) -> String? {
        let maxSize = Int(MAXPATHLEN) * 4
        var buffer = [UInt8](repeating: 0, count: maxSize)
        let byteCount = buffer.withUnsafeMutableBytes { rawBuffer in
            proc_pidpath(pid, rawBuffer.baseAddress, UInt32(maxSize))
        }
        guard byteCount > 0 else {
            return nil
        }
        return String(decoding: buffer.prefix(Int(byteCount)), as: UTF8.self)
    }

    private static func resolveParentProcess(
        of pid: Int32,
        childAuditToken: audit_token_t?,
        expectedUID: UInt32
    ) -> PeerProcessInfo? {
        var childInfo = proc_bsdinfo()
        let infoSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &childInfo, infoSize) == infoSize else {
            return nil
        }
        guard childInfo.pbi_uid == expectedUID else {
            return nil
        }
        if let childAuditToken, resolveExecutablePath(auditToken: childAuditToken) == nil {
            return nil
        }
        let parentPID = Int32(childInfo.pbi_ppid)
        guard parentPID > 1 else {
            return nil
        }
        var parentInfo = proc_bsdinfo()
        guard proc_pidinfo(parentPID, PROC_PIDTBSDINFO, 0, &parentInfo, infoSize) == infoSize else {
            return nil
        }
        guard parentInfo.pbi_uid == expectedUID else {
            return nil
        }
        guard let parentPath = resolveExecutablePath(pid: parentPID) else {
            return nil
        }
        return PeerProcessInfo(pid: parentPID, uid: parentInfo.pbi_uid, executablePath: parentPath)
    }
}
