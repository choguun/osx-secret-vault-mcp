import Darwin
import Dispatch
import Foundation
import VaultCore
import VaultDomain

internal enum SocketFrame: Equatable, Sendable {
    case line(Data)
    case oversizedLine(closeConnection: Bool)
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
    private var readContinuation: CheckedContinuation<SocketFrame?, Never>?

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
        await withCheckedContinuation { continuation in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(returning: nil)
                    return
                }
                if !self.pendingFrames.isEmpty {
                    let frame = self.pendingFrames.removeFirst()
                    continuation.resume(returning: frame)
                    return
                }
                if self.isClosed || self.eofReached {
                    continuation.resume(returning: nil)
                    return
                }
                self.readContinuation = continuation
                self.resumeReadSourceIfNeeded()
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

        if let cont = readContinuation {
            readContinuation = nil
            cont.resume(returning: nil)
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

        if let cont = readContinuation {
            if !pendingFrames.isEmpty {
                let frame = pendingFrames.removeFirst()
                readContinuation = nil
                suspendReadSourceIfNeeded()
                cont.resume(returning: frame)
            } else if eofReached {
                readContinuation = nil
                suspendReadSourceIfNeeded()
                cont.resume(returning: nil)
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

        while !Task.isCancelled {
            guard let frame = await channel.nextFrame() else {
                break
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
                    responseBytes = await dispatch(
                        request: request,
                        peer: &peer,
                        isInitialized: &isInitialized,
                        vault: vault,
                        onPeerUpdated: onPeerUpdated
                    )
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
}
