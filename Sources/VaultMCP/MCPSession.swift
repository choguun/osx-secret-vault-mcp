import Darwin
import Dispatch
import Foundation
import VaultCore
import VaultDomain

internal enum SocketFrame: Equatable, Sendable {
    case line(Data)
    case oversizedLine(closeConnection: Bool)
}

internal enum NextFrameResult: Equatable, Sendable {
    case frame(SocketFrame)
    case eof
    case cancelled
}

private final class ReadCancellationFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }
}

internal enum SocketChannelError: Error, Sendable {
    case writeFailed(errno: Int32)
    case writeTimedOut
    case closed
}

internal final class SocketChannel: @unchecked Sendable {
    static let defaultWriteTimeout: DispatchTimeInterval = .seconds(30)

    private static let readChunkSize = 16 * 1024
    private static let hardDiscardLimit = MCPProtocol.maxLineBytes * 4

    private final class FDCloseCoordinator: @unchecked Sendable {
        let fd: Int32
        private var openSourceCount: Int

        init(fd: Int32, initialSources: Int) {
            self.fd = fd
            self.openSourceCount = initialSources
        }

        func addSource() {
            openSourceCount += 1
        }

        func sourceDidCancel() {
            openSourceCount -= 1
            if openSourceCount == 0 {
                Darwin.close(fd)
            }
        }
    }

    private let fd: Int32
    private let maxLineBytes: Int
    private let writeTimeout: DispatchTimeInterval
    private let queue: DispatchQueue
    private let readSource: DispatchSourceRead
    private let fdCoordinator: FDCloseCoordinator

    private var isReadSourceResumed = false
    private var isClosed = false
    private var eofReached = false

    private var lineBuffer = Data()
    private var discardingOversizedLine = false
    private var discardedBytes = 0
    private var pendingFrames: [SocketFrame] = []
    private var readContinuation: (id: UUID, continuation: CheckedContinuation<NextFrameResult, Never>)?

    private var activeWriteSource: DispatchSourceWrite?
    private var activeWriteTimeout: DispatchWorkItem?
    private var writeContinuation: CheckedContinuation<Void, any Error>?
    private var writeData = Data()
    private var writeOffset = 0

    init(
        fd: Int32,
        maxLineBytes: Int = MCPProtocol.maxLineBytes,
        writeTimeout: DispatchTimeInterval = SocketChannel.defaultWriteTimeout
    ) {
        self.fd = fd
        self.maxLineBytes = maxLineBytes
        self.writeTimeout = writeTimeout
        self.queue = DispatchQueue(label: "com.choguun.osx-secret-vault-mcp.session.\(fd)")

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        let coordinator = FDCloseCoordinator(fd: fd, initialSources: 1)
        self.fdCoordinator = coordinator
        self.readSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        self.readSource.setEventHandler { [weak self] in
            self?.handleReadable()
        }
        self.readSource.setCancelHandler {
            coordinator.sourceDidCancel()
        }
    }

    deinit {
        if !isClosed {
            activeWriteTimeout?.cancel()
            if !isReadSourceResumed {
                readSource.resume()
            }
            readSource.cancel()
            activeWriteSource?.cancel()
        }
    }

    func nextFrame() async -> SocketFrame? {
        if case .frame(let frame) = await nextFrameCancellable() {
            return frame
        }
        return nil
    }

    func nextFrameCancellable() async -> NextFrameResult {
        let cancelFlag = ReadCancellationFlag()
        let readID = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                queue.async { [weak self] in
                    guard let self else {
                        continuation.resume(returning: .eof)
                        return
                    }
                    if cancelFlag.isCancelled {
                        continuation.resume(returning: .cancelled)
                        return
                    }
                    if !self.pendingFrames.isEmpty {
                        let frame = self.pendingFrames.removeFirst()
                        continuation.resume(returning: .frame(frame))
                        return
                    }
                    if self.isClosed || self.eofReached {
                        continuation.resume(returning: .eof)
                        return
                    }
                    self.readContinuation = (readID, continuation)
                    self.resumeReadSourceIfNeeded()
                }
            }
        } onCancel: {
            cancelFlag.cancel()
            queue.async { [weak self] in
                guard let self else { return }
                if let active = self.readContinuation, active.id == readID {
                    self.readContinuation = nil
                    self.suspendReadSourceIfNeeded()
                    active.continuation.resume(returning: .cancelled)
                }
            }
        }
    }

    func isPeerDisconnected() async -> Bool {
        await withCheckedContinuation { continuation in
            queue.async { [weak self] in
                guard let self, !self.isClosed else {
                    continuation.resume(returning: true)
                    return
                }
                var pfd = pollfd(fd: self.fd, events: Int16(POLLOUT), revents: 0)
                let ready = Darwin.poll(&pfd, 1, 0)
                if ready > 0 && (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                    continuation.resume(returning: true)
                    return
                }
                continuation.resume(returning: false)
            }
        }
    }

    func writeAll(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: SocketChannelError.closed)
                    return
                }
                guard !self.isClosed else {
                    continuation.resume(throwing: SocketChannelError.closed)
                    return
                }
                self.writeData = data
                self.writeOffset = 0
                self.writeContinuation = continuation
                self.drainPendingWrite()
            }
        }
    }

    func close() {
        queue.async {
            self.closeOnQueue()
        }
    }

    private func closeOnQueue() {
        guard !isClosed else { return }
        isClosed = true

        if let active = readContinuation {
            readContinuation = nil
            active.continuation.resume(returning: .eof)
        }
        cancelWriteSourceAndTimeout()
        if let cont = writeContinuation {
            writeContinuation = nil
            writeData.removeAll(keepingCapacity: false)
            cont.resume(throwing: SocketChannelError.closed)
        }

        // DispatchSource must not be cancelled while suspended or libdispatch aborts on deallocation.
        resumeReadSourceIfNeeded()
        readSource.cancel()
    }

    private func resumeReadSourceIfNeeded() {
        guard !isReadSourceResumed else { return }
        isReadSourceResumed = true
        readSource.resume()
    }

    private func suspendReadSourceIfNeeded() {
        guard isReadSourceResumed else { return }
        isReadSourceResumed = false
        readSource.suspend()
    }

    private func handleReadable() {
        guard !isClosed else { return }

        var chunk = [UInt8](repeating: 0, count: Self.readChunkSize)
        while !isClosed && !eofReached {
            let n = chunk.withUnsafeMutableBytes { rawBuffer in
                Darwin.read(fd, rawBuffer.baseAddress, rawBuffer.count)
            }
            if n > 0 {
                processReadChunk(chunk, count: n)
                if !pendingFrames.isEmpty {
                    break
                }
            } else if n == 0 {
                eofReached = true
                if discardingOversizedLine {
                    discardingOversizedLine = false
                    discardedBytes = 0
                    pendingFrames.append(.oversizedLine(closeConnection: true))
                } else if !lineBuffer.isEmpty {
                    let finalLine = stripTrailingCarriageReturn(lineBuffer)
                    lineBuffer.removeAll(keepingCapacity: false)
                    if !finalLine.isEmpty {
                        pendingFrames.append(.line(finalLine))
                    }
                }
                break
            } else {
                let err = errno
                if err == EINTR {
                    continue
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    break
                }
                eofReached = true
                break
            }
        }

        if let active = readContinuation {
            if !pendingFrames.isEmpty {
                let frame = pendingFrames.removeFirst()
                readContinuation = nil
                suspendReadSourceIfNeeded()
                active.continuation.resume(returning: .frame(frame))
            } else if eofReached {
                readContinuation = nil
                suspendReadSourceIfNeeded()
                active.continuation.resume(returning: .eof)
            }
        } else if !pendingFrames.isEmpty || eofReached {
            suspendReadSourceIfNeeded()
        }
    }

    private func processReadChunk(_ chunk: [UInt8], count: Int) {
        var cursor = 0
        while cursor < count {
            if discardingOversizedLine {
                if let nlIndex = chunk[cursor..<count].firstIndex(of: 0x0A) {
                    discardingOversizedLine = false
                    discardedBytes = 0
                    pendingFrames.append(.oversizedLine(closeConnection: false))
                    cursor = nlIndex + 1
                    continue
                }
                discardedBytes += (count - cursor)
                cursor = count
                if discardedBytes >= Self.hardDiscardLimit {
                    discardingOversizedLine = false
                    discardedBytes = 0
                    eofReached = true
                    pendingFrames.append(.oversizedLine(closeConnection: true))
                }
                return
            }

            if let nlIndex = chunk[cursor..<count].firstIndex(of: 0x0A) {
                let segmentLength = nlIndex - cursor
                if lineBuffer.count + segmentLength > maxLineBytes {
                    lineBuffer.removeAll(keepingCapacity: false)
                    pendingFrames.append(.oversizedLine(closeConnection: false))
                } else {
                    if segmentLength > 0 {
                        lineBuffer.append(contentsOf: chunk[cursor..<nlIndex])
                    }
                    let line = stripTrailingCarriageReturn(lineBuffer)
                    lineBuffer.removeAll(keepingCapacity: false)
                    if !line.isEmpty {
                        pendingFrames.append(.line(line))
                    }
                }
                cursor = nlIndex + 1
            } else {
                let remaining = count - cursor
                if lineBuffer.count + remaining > maxLineBytes {
                    lineBuffer.removeAll(keepingCapacity: false)
                    discardingOversizedLine = true
                    discardedBytes = remaining
                } else {
                    lineBuffer.append(contentsOf: chunk[cursor..<count])
                }
                return
            }
        }
    }

    private func stripTrailingCarriageReturn(_ data: Data) -> Data {
        if data.last == 0x0D {
            return data.dropLast()
        }
        return data
    }

    private func drainPendingWrite() {
        guard !isClosed else { return }

        while writeOffset < writeData.count {
            let remaining = writeData.count - writeOffset
            let written = writeData.withUnsafeBytes { rawBuffer -> Int in
                guard let base = rawBuffer.baseAddress else { return 0 }
                return Darwin.write(fd, base.advanced(by: writeOffset), remaining)
            }
            if written > 0 {
                writeOffset += written
            } else if written < 0 {
                let err = errno
                if err == EINTR {
                    continue
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    installWriteSourceIfNeeded()
                    return
                }
                failPendingWrite(SocketChannelError.writeFailed(errno: err))
                return
            } else {
                failPendingWrite(SocketChannelError.writeFailed(errno: EIO))
                return
            }
        }

        cancelWriteSourceAndTimeout()
        let cont = writeContinuation
        writeContinuation = nil
        writeData.removeAll(keepingCapacity: false)
        cont?.resume()
    }

    private func failPendingWrite(_ error: SocketChannelError) {
        cancelWriteSourceAndTimeout()
        let cont = writeContinuation
        writeContinuation = nil
        writeData.removeAll(keepingCapacity: false)
        cont?.resume(throwing: error)
    }

    private func installWriteSourceIfNeeded() {
        if activeWriteSource == nil {
            let coordinator = fdCoordinator
            coordinator.addSource()
            let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
            source.setEventHandler { [weak self] in
                self?.drainPendingWrite()
            }
            source.setCancelHandler {
                coordinator.sourceDidCancel()
            }
            activeWriteSource = source
            source.resume()
        }

        if activeWriteTimeout == nil {
            let timeoutItem = DispatchWorkItem { [weak self] in
                guard let self, !self.isClosed, self.writeContinuation != nil else { return }
                self.failPendingWrite(.writeTimedOut)
            }
            activeWriteTimeout = timeoutItem
            queue.asyncAfter(deadline: .now() + writeTimeout, execute: timeoutItem)
        }
    }

    private func cancelWriteSourceAndTimeout() {
        if let timeoutItem = activeWriteTimeout {
            activeWriteTimeout = nil
            timeoutItem.cancel()
        }
        if let source = activeWriteSource {
            activeWriteSource = nil
            source.cancel()
        }
    }
}

internal enum MCPSession {
    private static let maxBufferedFrames = 64

    private enum ToolCallWatchOutcome: Sendable {
        case completed(Data?)
        case cancelledByClient
        case peerDisconnected
        case bufferOverflow
    }

    private enum WatcherStopReason: Sendable {
        case cancelledByParent
        case cancelledRequest
        case peerDisconnected
        case bufferOverflow
    }

    private enum RaceEvent: Sendable {
        case dispatchFinished(Data?)
        case watcherStopped(reason: WatcherStopReason, buffered: [SocketFrame])
    }

    static func run(
        channel: SocketChannel,
        initialPeer: AgentPeer,
        vault: Vault,
        onPeerUpdated: @escaping @Sendable (AgentPeer) async -> Void
    ) async {
        defer {
            channel.close()
        }

        var peer = initialPeer
        var isInitialized = false
        var bufferedFrames: [SocketFrame] = []

        while !Task.isCancelled {
            let frame: SocketFrame
            if !bufferedFrames.isEmpty {
                frame = bufferedFrames.removeFirst()
            } else {
                switch await channel.nextFrameCancellable() {
                case .frame(let next):
                    frame = next
                case .eof, .cancelled:
                    return
                }
            }

            switch frame {
            case .oversizedLine(let closeConnection):
                let errorBytes = MCPProtocol.encodeOversizedFrameError()
                do {
                    try await channel.writeAll(errorBytes)
                } catch {
                    return
                }
                if closeConnection {
                    return
                }

            case .line(let lineData):
                let outcome = MCPProtocol.decodeRequest(lineData: lineData)
                let responseBytes: Data?

                switch outcome {
                case .error(let id, let code, let message):
                    responseBytes = MCPProtocol.encodeErrorResponse(id: id, code: code, message: message)

                case .request(let request):
                    if request.method == "tools/call", let requestID = request.id {
                        if let cancelIdx = bufferedFrames.firstIndex(where: {
                            isCancellationNotification(frame: $0, matching: requestID)
                        }) {
                            bufferedFrames.remove(at: cancelIdx)
                            continue
                        }

                        let watchOutcome = await executeToolCallWithWatch(
                            request: request,
                            requestID: requestID,
                            peer: peer,
                            vault: vault,
                            channel: channel,
                            bufferedFrames: &bufferedFrames
                        )
                        switch watchOutcome {
                        case .completed(let bytes):
                            responseBytes = bytes
                        case .cancelledByClient:
                            continue
                        case .peerDisconnected, .bufferOverflow:
                            return
                        }
                    } else {
                        responseBytes = await dispatch(
                            request: request,
                            peer: &peer,
                            isInitialized: &isInitialized,
                            vault: vault,
                            onPeerUpdated: onPeerUpdated
                        )
                    }
                }

                if let responseBytes {
                    do {
                        try await channel.writeAll(responseBytes)
                    } catch {
                        return
                    }
                }
            }
        }
    }

    private static func executeToolCallWithWatch(
        request: JSONRPCRequest,
        requestID: JSONRPCID,
        peer: AgentPeer,
        vault: Vault,
        channel: SocketChannel,
        bufferedFrames: inout [SocketFrame]
    ) async -> ToolCallWatchOutcome {
        let existingBufferedCount = bufferedFrames.count
        let (outcome, extraBuffered) = await withTaskGroup(of: RaceEvent.self) { group in
            group.addTask {
                let response = await executeToolCall(
                    request: request,
                    id: requestID,
                    peer: peer,
                    vault: vault
                )
                return .dispatchFinished(response)
            }
            group.addTask {
                var localBuffered: [SocketFrame] = []
                while !Task.isCancelled {
                    switch await channel.nextFrameCancellable() {
                    case .cancelled:
                        return .watcherStopped(reason: .cancelledByParent, buffered: localBuffered)
                    case .eof:
                        if await channel.isPeerDisconnected() {
                            return .watcherStopped(reason: .peerDisconnected, buffered: localBuffered)
                        }
                        while !Task.isCancelled {
                            do {
                                try await Task.sleep(for: .milliseconds(25))
                            } catch {
                                return .watcherStopped(reason: .cancelledByParent, buffered: localBuffered)
                            }
                            if await channel.isPeerDisconnected() {
                                return .watcherStopped(reason: .peerDisconnected, buffered: localBuffered)
                            }
                        }
                        return .watcherStopped(reason: .cancelledByParent, buffered: localBuffered)
                    case .frame(let nextFrame):
                        if isCancellationNotification(frame: nextFrame, matching: requestID) {
                            return .watcherStopped(reason: .cancelledRequest, buffered: localBuffered)
                        }
                        if existingBufferedCount + localBuffered.count >= maxBufferedFrames {
                            return .watcherStopped(reason: .bufferOverflow, buffered: localBuffered)
                        }
                        localBuffered.append(nextFrame)
                    }
                }
                return .watcherStopped(reason: .cancelledByParent, buffered: localBuffered)
            }

            guard let first = await group.next() else {
                return (ToolCallWatchOutcome.peerDisconnected, [SocketFrame]())
            }
            group.cancelAll()
            let second = await group.next()

            switch first {
            case .dispatchFinished(let response):
                var frames: [SocketFrame] = []
                if case .watcherStopped(let reason, let buffered) = second {
                    frames = buffered
                    switch reason {
                    case .peerDisconnected:
                        return (.peerDisconnected, frames)
                    case .bufferOverflow:
                        return (.bufferOverflow, frames)
                    case .cancelledRequest:
                        return (.cancelledByClient, frames)
                    case .cancelledByParent:
                        break
                    }
                }
                return (.completed(response), frames)

            case .watcherStopped(let reason, let buffered):
                switch reason {
                case .cancelledRequest:
                    return (.cancelledByClient, buffered)
                case .peerDisconnected:
                    return (.peerDisconnected, buffered)
                case .bufferOverflow:
                    return (.bufferOverflow, buffered)
                case .cancelledByParent:
                    if case .dispatchFinished(let response) = second {
                        return (.completed(response), buffered)
                    }
                    return (.peerDisconnected, buffered)
                }
            }
        }
        bufferedFrames.append(contentsOf: extraBuffered)
        return outcome
    }

    private static func isCancellationNotification(
        frame: SocketFrame,
        matching targetID: JSONRPCID
    ) -> Bool {
        guard case .line(let data) = frame else {
            return false
        }
        guard case .request(let request) = MCPProtocol.decodeRequest(lineData: data),
              request.isNotification,
              request.method == "notifications/cancelled"
        else {
            return false
        }
        return matchesRequestID(request.params["requestId"], target: targetID)
    }

    private static func matchesRequestID(_ raw: JSONValue?, target: JSONRPCID) -> Bool {
        guard let raw else { return false }
        switch (raw, target) {
        case (.string(let lhs), .string(let rhs)):
            return lhs == rhs
        case (.int(let lhs), .int(let rhs)):
            return lhs == rhs
        case (.uint(let lhs), .uint(let rhs)):
            return lhs == rhs
        case (.int(let lhs), .uint(let rhs)):
            return lhs >= 0 && UInt64(lhs) == rhs
        case (.uint(let lhs), .int(let rhs)):
            return rhs >= 0 && lhs == UInt64(rhs)
        default:
            return false
        }
    }

    private static func dispatch(
        request: JSONRPCRequest,
        peer: inout AgentPeer,
        isInitialized: inout Bool,
        vault: Vault,
        onPeerUpdated: @escaping @Sendable (AgentPeer) async -> Void
    ) async -> Data? {
        switch request.method {
        case "initialize":
            if isInitialized {
                guard let id = request.id else { return nil }
                return MCPProtocol.encodeErrorResponse(
                    id: id,
                    code: MCPProtocol.invalidRequestCode,
                    message: "Invalid Request: session is already initialized"
                )
            }
            isInitialized = true
            let (negotiatedVersion, clientInfo) = MCPProtocol.parseInitializeParams(request.params)
            if let clientInfo {
                peer.reportedClientName = clientInfo.name
                peer.reportedClientVersion = clientInfo.version
                await onPeerUpdated(peer)
            }
            guard let id = request.id else { return nil }
            return MCPProtocol.encodeResultResponse(
                id: id,
                result: MCPProtocol.initializeResult(protocolVersion: negotiatedVersion)
            )

        case "notifications/initialized", "notifications/cancelled":
            guard let id = request.id else { return nil }
            return MCPProtocol.encodeResultResponse(id: id, result: .object([:]))

        case "ping":
            guard let id = request.id else { return nil }
            return MCPProtocol.encodeResultResponse(id: id, result: .object([:]))

        case "tools/list":
            guard let id = request.id else { return nil }
            return MCPProtocol.encodeResultResponse(
                id: id,
                result: .object([
                    "tools": MCPTool.allDescriptorsJSON,
                ])
            )

        case "tools/call":
            guard let id = request.id else { return nil }
            return await executeToolCall(request: request, id: id, peer: peer, vault: vault)

        default:
            guard let id = request.id else { return nil }
            let safeMethod = MCPProtocol.sanitizeDisplayString(request.method)
            return MCPProtocol.encodeErrorResponse(
                id: id,
                code: MCPProtocol.methodNotFoundCode,
                message: "Method not found: \(safeMethod)"
            )
        }
    }

    private static func executeToolCall(
        request: JSONRPCRequest,
        id: JSONRPCID,
        peer: AgentPeer,
        vault: Vault
    ) async -> Data {
        guard let toolName = request.params["name"]?.stringValue, !toolName.isEmpty else {
            return MCPProtocol.encodeErrorResponse(
                id: id,
                code: MCPProtocol.invalidParamsCode,
                message: "Missing or non-string required parameter 'name'"
            )
        }
        guard let tool = MCPTool(rawValue: toolName) else {
            let safeName = MCPProtocol.sanitizeDisplayString(toolName)
            return MCPProtocol.encodeErrorResponse(
                id: id,
                code: MCPProtocol.invalidParamsCode,
                message: "Unknown tool: \(safeName)"
            )
        }

        let toolArguments: [String: JSONValue]
        if let rawArgs = request.params["arguments"] {
            switch rawArgs {
            case .object(let dict):
                toolArguments = dict
            case .null:
                return MCPProtocol.encodeErrorResponse(
                    id: id,
                    code: MCPProtocol.invalidRequestCode,
                    message: "Invalid Request: parameter 'arguments' must not be null"
                )
            default:
                return MCPProtocol.encodeErrorResponse(
                    id: id,
                    code: MCPProtocol.invalidParamsCode,
                    message: "Parameter 'arguments' must be a JSON object"
                )
            }
        } else {
            toolArguments = [:]
        }

        do {
            let result = try await tool.invoke(arguments: toolArguments, vault: vault, peer: peer)
            return MCPProtocol.encodeResultResponse(id: id, result: result.toMCPResultJSON())
        } catch {
            switch error {
            case .invalidParams(let message):
                return MCPProtocol.encodeErrorResponse(
                    id: id,
                    code: MCPProtocol.invalidParamsCode,
                    message: message
                )
            }
        }
    }
}
