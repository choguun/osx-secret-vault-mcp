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

    private struct SocketInode: Equatable, Sendable {
        let dev: dev_t
        let ino: ino_t
    }

    private final class ConnectionSlotTracker: @unchecked Sendable {
        final class Permit: @unchecked Sendable {
            private let tracker: ConnectionSlotTracker
            private let lock = NSLock()
            private var released = false

            init(tracker: ConnectionSlotTracker) {
                self.tracker = tracker
            }

            deinit {
                release()
            }

            func release() {
                lock.lock()
                if released {
                    lock.unlock()
                    return
                }
                released = true
                lock.unlock()
                tracker.releaseSlot()
            }
        }

        private let maxConnections: Int
        private let lock = NSLock()
        private var activeOrPendingCount = 0

        init(maxConnections: Int) {
            self.maxConnections = maxConnections
        }

        func tryAcquire() -> Permit? {
            lock.lock()
            guard activeOrPendingCount < maxConnections else {
                lock.unlock()
                return nil
            }
            activeOrPendingCount += 1
            lock.unlock()
            return Permit(tracker: self)
        }

        private func releaseSlot() {
            lock.lock()
            if activeOrPendingCount > 0 {
                activeOrPendingCount -= 1
            }
            lock.unlock()
        }
    }

    private final class AcceptCancelState: @unchecked Sendable {
        let listenFD: Int32
        var didFinishCancel = false
        var waiters: [@Sendable () -> Void] = []

        init(listenFD: Int32) {
            self.listenFD = listenFD
        }
    }

    private final class AcceptLoop: @unchecked Sendable {
        private let queue: DispatchQueue
        private let source: DispatchSourceRead
        private let cancelState: AcceptCancelState

        private var isCancelled = false
        private var isSuspendedForBackoff = false
        private var backoffWorkItem: DispatchWorkItem?

        init(
            listenFD: Int32,
            onReadable: @escaping @Sendable (AcceptLoop) -> Void
        ) {
            let queue = DispatchQueue(label: "com.choguun.osx-secret-vault-mcp.accept")
            let cancelState = AcceptCancelState(listenFD: listenFD)
            let source = DispatchSource.makeReadSource(fileDescriptor: listenFD, queue: queue)
            self.queue = queue
            self.cancelState = cancelState
            self.source = source

            source.setEventHandler { [weak self] in
                guard let self, !self.isCancelled else { return }
                onReadable(self)
            }
            source.setCancelHandler {
                Darwin.close(cancelState.listenFD)
                cancelState.didFinishCancel = true
                let waiters = cancelState.waiters
                cancelState.waiters.removeAll()
                for waiter in waiters {
                    waiter()
                }
            }
        }

        func start() {
            source.resume()
        }

        func backoffForResourceExhaustion() {
            guard !isCancelled, !isSuspendedForBackoff else { return }
            isSuspendedForBackoff = true
            source.suspend()
            let item = DispatchWorkItem { [weak self] in
                guard let self, !self.isCancelled, self.isSuspendedForBackoff else { return }
                self.backoffWorkItem = nil
                self.isSuspendedForBackoff = false
                self.source.resume()
            }
            backoffWorkItem = item
            queue.asyncAfter(deadline: .now() + .milliseconds(50), execute: item)
        }

        func cancel(completion: (@Sendable () -> Void)? = nil) {
            queue.async {
                self.cancelOnQueue(completion: completion)
            }
        }

        private func cancelOnQueue(completion: (@Sendable () -> Void)?) {
            if cancelState.didFinishCancel {
                completion?()
                return
            }
            if let completion {
                cancelState.waiters.append(completion)
            }
            guard !isCancelled else { return }
            isCancelled = true
            backoffWorkItem?.cancel()
            backoffWorkItem = nil
            if isSuspendedForBackoff {
                isSuspendedForBackoff = false
                source.resume()
            }
            source.cancel()
        }
    }

    private struct SessionEntry {
        var peer: AgentPeer
        let channel: SocketChannel
        let slotPermit: ConnectionSlotTracker.Permit
        var task: Task<Void, Never>?
    }

    public nonisolated let socketPath: AbsoluteFilePath

    private let vault: Vault
    private nonisolated let peerAuthenticator: PeerAuthenticator
    private nonisolated let slotTracker: ConnectionSlotTracker
    private let maxConcurrentConnections: Int

    private var state: MCPServerState = .stopped
    private var generation: UInt64 = 0
    private var acceptLoop: AcceptLoop?
    private var ownedSocketInode: SocketInode?
    private var stoppingTask: Task<Void, Never>?
    private var sessions: [UUID: SessionEntry] = [:]
    private var statusSubscribers: [UUID: AsyncStream<MCPServerStatus>.Continuation] = [:]

    public init(
        vault: Vault,
        socketPath: AbsoluteFilePath,
        expectedBridgeExecutablePath: AbsoluteFilePath? = nil,
        maxConcurrentConnections: Int = MCPServerHost.defaultMaxConcurrentConnections
    ) {
        let clampedMax = max(1, maxConcurrentConnections)
        self.vault = vault
        self.socketPath = socketPath
        self.peerAuthenticator = PeerAuthenticator(
            expectedBridgeExecutablePath: expectedBridgeExecutablePath
        )
        self.slotTracker = ConnectionSlotTracker(maxConnections: clampedMax)
        self.maxConcurrentConnections = clampedMax
    }

    deinit {
        acceptLoop?.cancel()
        for entry in sessions.values {
            entry.channel.close()
            entry.task?.cancel()
            entry.slotPermit.release()
        }
        if let inode = ownedSocketInode {
            Self.unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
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
        while let existingStop = stoppingTask {
            await existingStop.value
        }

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
        let socketInode: SocketInode
        do {
            try Self.ensureSecureParentDirectory(for: socketPath)
            try Self.probeAndCleanStaleSocket(at: socketPath)
            let bound = try Self.bindAndListenUnixSocket(at: socketPath)
            listenFD = bound.fd
            socketInode = bound.inode
        } catch {
            state = .failed(String(describing: error))
            broadcastStatus()
            throw error
        }

        generation &+= 1
        let activeGeneration = generation
        let loop = AcceptLoop(listenFD: listenFD) { [weak self] acceptLoop in
            guard let self else { return }
            Self.drainAcceptQueue(
                listenFD: listenFD,
                acceptLoop: acceptLoop,
                host: self,
                generation: activeGeneration
            )
        }

        self.acceptLoop = loop
        self.ownedSocketInode = socketInode
        self.state = .running(socketPath: socketPath)
        loop.start()
        broadcastStatus()
    }

    public func stop() async {
        if let existingStop = stoppingTask {
            await existingStop.value
            return
        }
        if case .stopped = state, acceptLoop == nil, sessions.isEmpty, ownedSocketInode == nil {
            return
        }

        let task = Task { [self] in
            await self.performStop()
        }
        stoppingTask = task
        await task.value
    }

    private func performStop() async {
        defer {
            stoppingTask = nil
        }

        generation &+= 1
        let loopToCancel = acceptLoop
        acceptLoop = nil
        let inodeToUnlink = ownedSocketInode
        ownedSocketInode = nil

        if let loopToCancel {
            await withCheckedContinuation { continuation in
                loopToCancel.cancel {
                    continuation.resume()
                }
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
            entry.slotPermit.release()
        }

        if let inodeToUnlink {
            Self.unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inodeToUnlink)
        }

        state = .stopped
        broadcastStatus()
    }

    private nonisolated static func drainAcceptQueue(
        listenFD: Int32,
        acceptLoop: AcceptLoop,
        host: MCPServerHost,
        generation: UInt64
    ) {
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
                if err == EMFILE || err == ENFILE {
                    acceptLoop.backoffForResourceExhaustion()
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

            guard let slotPermit = host.slotTracker.tryAcquire() else {
                Darwin.close(clientFD)
                continue
            }

            let peer: AgentPeer
            do {
                peer = try host.peerAuthenticator.authenticate(socketFD: clientFD)
            } catch {
                Darwin.close(clientFD)
                slotPermit.release()
                continue
            }

            Task {
                await host.attachAuthenticatedClient(
                    fd: clientFD,
                    peer: peer,
                    slotPermit: slotPermit,
                    generation: generation
                )
            }
        }
    }

    private func attachAuthenticatedClient(
        fd: Int32,
        peer: AgentPeer,
        slotPermit: ConnectionSlotTracker.Permit,
        generation: UInt64
    ) {
        guard case .running = state, stoppingTask == nil, generation == self.generation else {
            Darwin.close(fd)
            slotPermit.release()
            return
        }

        let sessionID = UUID()
        let channel = SocketChannel(fd: fd)
        sessions[sessionID] = SessionEntry(
            peer: peer,
            channel: channel,
            slotPermit: slotPermit,
            task: nil
        )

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
        removed.slotPermit.release()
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
        guard path != "/" else {
            throw .insecureSocketDirectory("Refusing root directory '/' as socket parent directory")
        }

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
        if err == ENOENT {
            return
        }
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
    ) throws(MCPHostError) -> (fd: Int32, inode: SocketInode) {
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

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFD, sockPtr, addrLen)
            }
        }
        guard bindRC == 0 else {
            let bindErr = errno
            Darwin.close(listenFD)
            throw .bindFailed(errno: bindErr, message: String(cString: strerror(bindErr)))
        }

        var boundStat = stat()
        let boundStatRC = lstat(socketPath.rawValue, &boundStat)
        guard boundStatRC == 0 else {
            let err = errno
            Darwin.close(listenFD)
            throw .bindFailed(errno: err, message: "lstat failed on bound socket: \(String(cString: strerror(err)))")
        }
        guard (boundStat.st_mode & S_IFMT) == S_IFSOCK,
              boundStat.st_uid == getuid()
        else {
            Darwin.close(listenFD)
            throw .bindFailed(errno: EINVAL, message: "Failed to verify bound socket node")
        }
        let inode = SocketInode(dev: boundStat.st_dev, ino: boundStat.st_ino)

        guard chmod(socketPath.rawValue, 0o600) == 0 else {
            let err = errno
            Darwin.close(listenFD)
            unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
            throw .bindFailed(errno: err, message: "chmod(0600) failed: \(String(cString: strerror(err)))")
        }

        var verifiedStat = stat()
        let verifiedStatRC = lstat(socketPath.rawValue, &verifiedStat)
        guard verifiedStatRC == 0 else {
            let err = errno
            Darwin.close(listenFD)
            unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
            throw .bindFailed(errno: err, message: "lstat failed after chmod: \(String(cString: strerror(err)))")
        }
        guard (verifiedStat.st_mode & S_IFMT) == S_IFSOCK,
              (verifiedStat.st_mode & 0o777) == 0o600,
              verifiedStat.st_uid == getuid(),
              verifiedStat.st_dev == inode.dev,
              verifiedStat.st_ino == inode.ino
        else {
            Darwin.close(listenFD)
            unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
            throw .bindFailed(errno: EPERM, message: "Socket permissions verification failed")
        }

        guard Darwin.listen(listenFD, 64) == 0 else {
            let err = errno
            Darwin.close(listenFD)
            unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
            throw .listenFailed(errno: err, message: String(cString: strerror(err)))
        }

        return (listenFD, inode)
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

    private static func unlinkOwnedSocketIfPresent(
        at socketPath: AbsoluteFilePath,
        expectedInode: SocketInode
    ) {
        var st = stat()
        guard lstat(socketPath.rawValue, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_dev == expectedInode.dev,
              st.st_ino == expectedInode.ino
        else {
            return
        }
        _ = unlink(socketPath.rawValue)
    }
}
