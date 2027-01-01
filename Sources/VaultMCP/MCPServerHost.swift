import Darwin
import Dispatch
import Foundation
import VaultCore
import VaultDomain

public enum MCPHostError: Error, Equatable, Sendable {
    case socketPathTooLong(byteCount: Int, maxBytes: Int)
    case anotherInstanceAlreadyListening(AbsoluteFilePath)
    case insecureSocketDirectory(String)
    case invalidSocketPath(String)
    case bindFailed(errno: Int32, message: String)
    case listenFailed(errno: Int32, message: String)
    case alreadyRunning
}

public enum MCPServerState: Equatable, Sendable {
    case stopped
    case starting
    case running(socketPath: AbsoluteFilePath)
    case failed(String)
}

public struct MCPServerStatus: Equatable, Sendable {
    public let state: MCPServerState
    public let connectedPeers: [AgentPeer]
    public let activeConnectionCount: Int
    public let maxConcurrentConnections: Int

    public init(
        state: MCPServerState,
        connectedPeers: [AgentPeer] = [],
        activeConnectionCount: Int = 0,
        maxConcurrentConnections: Int = MCPServerHost.defaultMaxConcurrentConnections
    ) {
        self.state = state
        self.connectedPeers = connectedPeers
        self.activeConnectionCount = activeConnectionCount
        self.maxConcurrentConnections = maxConcurrentConnections
    }
}

public actor MCPServerHost {
    public static let defaultMaxConcurrentConnections = 32

    private static let umaskLock = NSLock()

    private struct SessionEntry {
        var peer: AgentPeer
        let channel: SocketChannel
        var task: Task<Void, Never>?
    }

    public nonisolated let socketPath: AbsoluteFilePath

    private let vault: Vault
    private let peerAuthenticator: PeerAuthenticator
    private let maxConcurrentConnections: Int

    private var state: MCPServerState = .stopped
    private var acceptQueue: DispatchQueue?
    private var acceptSource: DispatchSourceRead?
    private var acceptCancelContinuation: CheckedContinuation<Void, Never>?
    private var ownsSocketFile = false
    private var sessions: [UUID: SessionEntry] = [:]
    private var statusSubscribers: [UUID: AsyncStream<MCPServerStatus>.Continuation] = [:]

    public init(
        vault: Vault,
        socketPath: AbsoluteFilePath,
        expectedBridgeExecutablePath: AbsoluteFilePath? = nil,
        maxConcurrentConnections: Int = MCPServerHost.defaultMaxConcurrentConnections
    ) {
        self.vault = vault
        self.socketPath = socketPath
        self.peerAuthenticator = PeerAuthenticator(
            expectedBridgeExecutablePath: expectedBridgeExecutablePath
        )
        self.maxConcurrentConnections = max(1, maxConcurrentConnections)
    }

    deinit {
        acceptSource?.cancel()
        for entry in sessions.values {
            entry.channel.close()
            entry.task?.cancel()
        }
        if ownsSocketFile {
            Self.unlinkOwnedSocketIfPresent(at: socketPath)
        }
        for continuation in statusSubscribers.values {
            continuation.finish()
        }
    }

    public func currentStatus() -> MCPServerStatus {
        makeStatus()
    }

    public func statusUpdates() -> AsyncStream<MCPServerStatus> {
        let subscriberID = UUID()
        let initial = makeStatus()
        return AsyncStream { continuation in
            statusSubscribers[subscriberID] = continuation
            continuation.yield(initial)
            continuation.onTermination = { [weak self] _ in
                guard let self else { return }
                Task {
                    await self.removeStatusSubscriber(subscriberID)
                }
            }
        }
    }

    public func start() async throws(MCPHostError) {
        if case .running = state {
            throw .alreadyRunning
        }
        if case .starting = state {
            throw .alreadyRunning
        }

        state = .starting
        broadcastStatus()

        let pathUTF8Count = socketPath.rawValue.utf8.count
        guard pathUTF8Count <= VaultPaths.maxSocketPathUTF8Bytes else {
            let message = "Socket path exceeds \(VaultPaths.maxSocketPathUTF8Bytes) UTF-8 bytes"
            state = .failed(message)
            broadcastStatus()
            throw .socketPathTooLong(byteCount: pathUTF8Count, maxBytes: VaultPaths.maxSocketPathUTF8Bytes)
        }

        let listenFD: Int32
        do {
            try Self.ensureSecureParentDirectory(for: socketPath)
            try Self.probeAndCleanStaleSocket(at: socketPath)
            listenFD = try Self.bindAndListenUnixSocket(at: socketPath)
        } catch {
            state = .failed(String(describing: error))
            broadcastStatus()
            throw error
        }

        let queue = DispatchQueue(label: "com.choguun.osx-secret-vault-mcp.accept")
        let source = DispatchSource.makeReadSource(fileDescriptor: listenFD, queue: queue)
        source.setEventHandler { [weak self] in
            guard let self else { return }
            Self.drainAcceptQueue(listenFD: listenFD, host: self)
        }
        source.setCancelHandler { [weak self] in
            Darwin.close(listenFD)
            guard let self else { return }
            Task {
                await self.notifyAcceptSourceCancelled()
            }
        }

        self.acceptQueue = queue
        self.acceptSource = source
        self.ownsSocketFile = true
        self.state = .running(socketPath: socketPath)
        source.resume()
        broadcastStatus()
    }

    public func stop() async {
        if case .stopped = state, acceptSource == nil, sessions.isEmpty {
            return
        }

        let sourceToCancel = acceptSource
        acceptSource = nil
        acceptQueue = nil

        if let sourceToCancel {
            await withCheckedContinuation { continuation in
                acceptCancelContinuation = continuation
                sourceToCancel.cancel()
            }
        }

        let activeEntries = Array(sessions.values)
        sessions.removeAll()
        for entry in activeEntries {
            entry.channel.close()
            entry.task?.cancel()
        }
        for entry in activeEntries {
            await entry.task?.value
        }

        if ownsSocketFile {
            ownsSocketFile = false
            Self.unlinkOwnedSocketIfPresent(at: socketPath)
        }

        state = .stopped
        broadcastStatus()
    }

    private func notifyAcceptSourceCancelled() {
        if let continuation = acceptCancelContinuation {
            acceptCancelContinuation = nil
            continuation.resume()
        }
    }

    private nonisolated static func drainAcceptQueue(listenFD: Int32, host: MCPServerHost) {
        while true {
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                let err = errno
                if err == EINTR {
                    continue
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    return
                }
                return
            }

            _ = fcntl(clientFD, F_SETFD, FD_CLOEXEC)
            var noSigPipe: Int32 = 1
            _ = setsockopt(
                clientFD,
                SOL_SOCKET,
                SO_NOSIGPIPE,
                &noSigPipe,
                socklen_t(MemoryLayout<Int32>.size)
            )

            Task {
                await host.handleAcceptedClient(fd: clientFD)
            }
        }
    }

    private func handleAcceptedClient(fd: Int32) {
        guard case .running = state else {
            Darwin.close(fd)
            return
        }
        guard sessions.count < maxConcurrentConnections else {
            Darwin.close(fd)
            return
        }

        let peer: AgentPeer
        do {
            peer = try peerAuthenticator.authenticate(socketFD: fd)
        } catch {
            Darwin.close(fd)
            return
        }

        let sessionID = UUID()
        let channel = SocketChannel(fd: fd)
        sessions[sessionID] = SessionEntry(peer: peer, channel: channel, task: nil)

        let vault = self.vault
        let task = Task { [weak self] in
            await MCPSession.run(
                channel: channel,
                initialPeer: peer,
                vault: vault,
                onPeerUpdated: { [weak host = self] updatedPeer in
                    await host?.updateSessionPeer(sessionID: sessionID, peer: updatedPeer)
                }
            )
            await self?.finishSession(sessionID: sessionID)
        }

        sessions[sessionID]?.task = task
        broadcastStatus()
    }

    private func updateSessionPeer(sessionID: UUID, peer: AgentPeer) {
        guard sessions[sessionID] != nil else { return }
        sessions[sessionID]?.peer = peer
        broadcastStatus()
    }

    private func finishSession(sessionID: UUID) {
        guard let removed = sessions.removeValue(forKey: sessionID) else { return }
        removed.channel.close()
        broadcastStatus()
    }

    private func makeStatus() -> MCPServerStatus {
        let peers = sessions.values
            .map(\.peer)
            .sorted { lhs, rhs in
                if lhs.pid != rhs.pid {
                    return lhs.pid < rhs.pid
                }
                return lhs.executablePath < rhs.executablePath
            }
        return MCPServerStatus(
            state: state,
            connectedPeers: peers,
            activeConnectionCount: sessions.count,
            maxConcurrentConnections: maxConcurrentConnections
        )
    }

    private func broadcastStatus() {
        let current = makeStatus()
        for continuation in statusSubscribers.values {
            continuation.yield(current)
        }
    }

    private func removeStatusSubscriber(_ id: UUID) {
        statusSubscribers.removeValue(forKey: id)
    }

    private static func ensureSecureParentDirectory(
        for socketPath: AbsoluteFilePath
    ) throws(MCPHostError) {
        let parentURL = socketPath.fileURL.deletingLastPathComponent().standardizedFileURL
        let path = parentURL.path

        var preStat = stat()
        if lstat(path, &preStat) == 0 {
            if (preStat.st_mode & S_IFMT) == S_IFLNK {
                throw .insecureSocketDirectory("Refusing symlink directory at \(path)")
            }
            if (preStat.st_mode & S_IFMT) != S_IFDIR {
                throw .insecureSocketDirectory("Socket parent path is not a directory: \(path)")
            }
        } else if errno == ENOENT {
            let grandParent = parentURL.deletingLastPathComponent()
            if grandParent.path != path && !FileManager.default.fileExists(atPath: grandParent.path) {
                do {
                    try FileManager.default.createDirectory(
                        at: grandParent,
                        withIntermediateDirectories: true,
                        attributes: [.posixPermissions: NSNumber(value: 0o700)]
                    )
                } catch {
                    throw .insecureSocketDirectory(
                        "Failed to create parent directory for \(path): \(error.localizedDescription)"
                    )
                }
            }
            if mkdir(path, 0o700) != 0 && errno != EEXIST {
                let err = errno
                throw .insecureSocketDirectory(
                    "Failed to create directory \(path): \(String(cString: strerror(err)))"
                )
            }
        } else {
            let err = errno
            throw .insecureSocketDirectory(
                "Failed to inspect directory \(path): \(String(cString: strerror(err)))"
            )
        }

        let dirFD = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            let err = errno
            if err == ELOOP {
                throw .insecureSocketDirectory("Refusing symlink directory at \(path)")
            }
            throw .insecureSocketDirectory(
                "Failed to open directory \(path): \(String(cString: strerror(err)))"
            )
        }
        defer { Darwin.close(dirFD) }

        var fdStat = stat()
        guard fstat(dirFD, &fdStat) == 0 else {
            let err = errno
            throw .insecureSocketDirectory("fstat failed on \(path): \(String(cString: strerror(err)))")
        }
        guard (fdStat.st_mode & S_IFMT) == S_IFDIR else {
            throw .insecureSocketDirectory("Path is not a directory: \(path)")
        }
        guard fdStat.st_uid == getuid() else {
            throw .insecureSocketDirectory(
                "Directory \(path) is owned by uid \(fdStat.st_uid), expected \(getuid())"
            )
        }
        if (fdStat.st_mode & 0o777) != 0o700 {
            guard fchmod(dirFD, 0o700) == 0 else {
                let err = errno
                throw .insecureSocketDirectory(
                    "fchmod(0700) failed on \(path): \(String(cString: strerror(err)))"
                )
            }
        }
    }

    private static func probeAndCleanStaleSocket(
        at socketPath: AbsoluteFilePath
    ) throws(MCPHostError) {
        var st = stat()
        guard lstat(socketPath.rawValue, &st) == 0 else {
            if errno == ENOENT {
                return
            }
            let err = errno
            throw .invalidSocketPath(
                "Failed to inspect socket path \(socketPath.rawValue): \(String(cString: strerror(err)))"
            )
        }

        guard (st.st_mode & S_IFMT) == S_IFSOCK else {
            throw .invalidSocketPath("Existing path is not a Unix domain socket: \(socketPath.rawValue)")
        }

        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else {
            let err = errno
            throw .bindFailed(errno: err, message: String(cString: strerror(err)))
        }
        defer { Darwin.close(probeFD) }

        let flags = fcntl(probeFD, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(probeFD, F_SETFL, flags | O_NONBLOCK)
        }

        var addr = try makeSockAddr(for: socketPath)
        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(probeFD, sockPtr, addrLen)
            }
        }

        if rc == 0 {
            throw .anotherInstanceAlreadyListening(socketPath)
        }

        let err = errno
        if err == ECONNREFUSED {
            if unlink(socketPath.rawValue) != 0 && errno != ENOENT {
                let unlinkErr = errno
                throw .invalidSocketPath(
                    "Failed to remove stale socket \(socketPath.rawValue): \(String(cString: strerror(unlinkErr)))"
                )
            }
            return
        }

        if err == EAGAIN || err == EINPROGRESS || err == EISCONN || err == EWOULDBLOCK {
            throw .anotherInstanceAlreadyListening(socketPath)
        }

        throw .anotherInstanceAlreadyListening(socketPath)
    }

    private static func bindAndListenUnixSocket(
        at socketPath: AbsoluteFilePath
    ) throws(MCPHostError) -> Int32 {
        let listenFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFD >= 0 else {
            let err = errno
            throw .bindFailed(errno: err, message: String(cString: strerror(err)))
        }

        _ = fcntl(listenFD, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(listenFD, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(listenFD, F_SETFL, flags | O_NONBLOCK)
        }

        var addr = try makeSockAddr(for: socketPath)
        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)

        // Guard process-wide umask so bind() creates the socket node with 0600 atomically.
        umaskLock.lock()
        let previousMask = umask(0o077)
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFD, sockPtr, addrLen)
            }
        }
        let bindErr = errno
        _ = umask(previousMask)
        umaskLock.unlock()

        guard bindRC == 0 else {
            Darwin.close(listenFD)
            throw .bindFailed(errno: bindErr, message: String(cString: strerror(bindErr)))
        }

        guard chmod(socketPath.rawValue, 0o600) == 0 else {
            let err = errno
            Darwin.close(listenFD)
            _ = unlink(socketPath.rawValue)
            throw .bindFailed(errno: err, message: "chmod(0600) failed: \(String(cString: strerror(err)))")
        }

        guard Darwin.listen(listenFD, 64) == 0 else {
            let err = errno
            Darwin.close(listenFD)
            _ = unlink(socketPath.rawValue)
            throw .listenFailed(errno: err, message: String(cString: strerror(err)))
        }

        return listenFD
    }

    private static func makeSockAddr(for socketPath: AbsoluteFilePath) throws(MCPHostError) -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let bytes = Array(socketPath.rawValue.utf8)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard bytes.count < capacity else {
            throw .socketPathTooLong(byteCount: bytes.count, maxBytes: capacity - 1)
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuffer in
            rawBuffer.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in bytes.enumerated() {
                rawBuffer[index] = byte
            }
        }
        return addr
    }

    private static func unlinkOwnedSocketIfPresent(at socketPath: AbsoluteFilePath) {
        var st = stat()
        if lstat(socketPath.rawValue, &st) == 0 && (st.st_mode & S_IFMT) == S_IFSOCK {
            _ = unlink(socketPath.rawValue)
        }
    }
}
