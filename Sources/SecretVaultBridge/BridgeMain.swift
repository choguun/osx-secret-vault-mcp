import Darwin
import Dispatch
import Foundation

private struct BridgeOptions {
    var socketPath: String?
    var appBundlePath: String?
    var autoLaunch: Bool = true
    var connectTimeoutSeconds: Double = 10.0
}

private struct ByteBufferQueue {
    private var storage: [UInt8] = []
    private var headIndex: Int = 0

    var count: Int { storage.count - headIndex }
    var isEmpty: Bool { count == 0 }

    mutating func append(_ bytes: UnsafeBufferPointer<UInt8>) {
        guard !bytes.isEmpty else { return }
        if headIndex == storage.count {
            storage.removeAll(keepingCapacity: true)
            headIndex = 0
        }
        storage.append(contentsOf: bytes)
    }

    mutating func writeAvailable(to fd: Int32) -> Int {
        guard !isEmpty else { return 0 }
        let remaining = count
        let written = storage.withUnsafeBytes { rawBuffer -> Int in
            guard let base = rawBuffer.baseAddress else { return 0 }
            return Darwin.write(fd, base.advanced(by: headIndex), remaining)
        }
        if written > 0 {
            headIndex += written
            if headIndex == storage.count {
                storage.removeAll(keepingCapacity: true)
                headIndex = 0
            } else if headIndex >= 32 * 1024 {
                storage.removeFirst(headIndex)
                headIndex = 0
            }
        }
        return written
    }

    mutating func clear() {
        storage.removeAll(keepingCapacity: false)
        headIndex = 0
    }
}

@main
struct BridgeMain {
    private static let version = "0.1.0"
    private static let maxSocketPathUTF8Bytes = 103
    private static let readChunkSize = 32 * 1024
    private static let maxQueuedBytes = 256 * 1024

    static func main() {
        signal(SIGPIPE, SIG_IGN)

        let options: BridgeOptions
        switch parseOptions(arguments: Array(CommandLine.arguments.dropFirst())) {
        case .success(let parsed):
            options = parsed
        case .exitSuccess(let output):
            print(output)
            Foundation.exit(0)
        case .failure(let message):
            writeStderr(message)
            Foundation.exit(2)
        }

        let socketPath = resolveSocketPath(explicit: options.socketPath)
        guard socketPath.utf8.count <= maxSocketPathUTF8Bytes else {
            writeStderr("Socket path exceeds \(maxSocketPathUTF8Bytes) UTF-8 bytes: \(socketPath)")
            Foundation.exit(2)
        }

        let socketFD: Int32
        switch connectWithOptionalAutoLaunch(socketPath: socketPath, options: options) {
        case .success(let fd):
            socketFD = fd
        case .failure(let message):
            writeStderr(message)
            Foundation.exit(1)
        }
        defer { Darwin.close(socketFD) }

        let exitCode = runFullDuplexRelay(socketFD: socketFD)
        Foundation.exit(exitCode)
    }

    private enum ParseResult {
        case success(BridgeOptions)
        case exitSuccess(String)
        case failure(String)
    }

    private enum ConnectOutcome {
        case success(Int32)
        case failure(String)
    }

    private static let usageText = """
    Usage: secret-vault-mcp [options]

    Options:
      --socket <path>            Connect to a specific Unix domain socket
      --app-bundle <path>        Path to SecretVault.app for auto-launch
      --no-autolaunch            Do not launch SecretVault.app if not running
      --connect-timeout <secs>   Auto-launch connect timeout in seconds (default: 10.0)
      --version                  Print version and exit
      -h, --help                 Show this help message and exit
    """

    private static func parseOptions(arguments: [String]) -> ParseResult {
        var options = BridgeOptions()
        var index = 0

        while index < arguments.count {
            let arg = arguments[index]
            switch arg {
            case "-h", "--help":
                return .exitSuccess(usageText)

            case "--version":
                return .exitSuccess("secret-vault-mcp \(version)")

            case "--socket":
                guard index + 1 < arguments.count else {
                    return .failure("Missing value for --socket")
                }
                let value = arguments[index + 1]
                guard !value.isEmpty else {
                    return .failure("Empty value for --socket")
                }
                options.socketPath = value
                index += 2

            case "--app-bundle":
                guard index + 1 < arguments.count else {
                    return .failure("Missing value for --app-bundle")
                }
                let value = arguments[index + 1]
                guard !value.isEmpty else {
                    return .failure("Empty value for --app-bundle")
                }
                guard isValidAppBundleDirectory(path: value) else {
                    return .failure("Invalid --app-bundle path '\(value)': expected an existing .app directory")
                }
                options.appBundlePath = value
                index += 2

            case "--no-autolaunch":
                options.autoLaunch = false
                index += 1

            case "--connect-timeout":
                guard index + 1 < arguments.count,
                      let timeout = Double(arguments[index + 1]),
                      timeout.isFinite,
                      timeout > 0
                else {
                    return .failure("Invalid value for --connect-timeout; expected positive seconds")
                }
                options.connectTimeoutSeconds = timeout
                index += 2

            default:
                return .failure("Unknown argument: \(arg)")
            }
        }

        return .success(options)
    }

    private static func resolveSocketPath(explicit: String?) -> String {
        if let explicit, !explicit.isEmpty {
            return URL(fileURLWithPath: explicit).standardizedFileURL.path
        }

        let appSupportBase = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support", isDirectory: true)

        let primary = appSupportBase
            .appendingPathComponent("SecretVault", isDirectory: true)
            .appendingPathComponent("run", isDirectory: true)
            .appendingPathComponent("v.sock", isDirectory: false)
            .standardizedFileURL.path

        if primary.utf8.count <= maxSocketPathUTF8Bytes {
            return primary
        }
        return "/tmp/sv-\(getuid())/v.sock"
    }

    private enum SocketConnectResult {
        case connected(Int32)
        case failed(Int32)
        case securityFailure(String)
    }

    private static func connectWithOptionalAutoLaunch(
        socketPath: String,
        options: BridgeOptions
    ) -> ConnectOutcome {
        switch connectUnixSocket(path: socketPath) {
        case .connected(let fd):
            return .success(fd)
        case .securityFailure(let message):
            return .failure(message)
        case .failed(let initialErrno):
            let retryable = (initialErrno == ENOENT || initialErrno == ECONNREFUSED)
            guard retryable else {
                return .failure(
                    "Failed to connect to \(socketPath): \(String(cString: strerror(initialErrno))) (errno \(initialErrno))"
                )
            }
            guard options.autoLaunch else {
                return .failure(
                    "Vault MCP host is not listening at \(socketPath) (--no-autolaunch enabled): \(String(cString: strerror(initialErrno)))"
                )
            }
            guard let bundlePath = resolveAppBundlePath(explicit: options.appBundlePath) else {
                return .failure(
                    "Vault MCP host is not listening at \(socketPath) and sibling SecretVault.app bundle was not found"
                )
            }
            if let launchError = launchAppInBackground(bundlePath: bundlePath) {
                return .failure("Failed to launch \(bundlePath): \(launchError)")
            }

            let deadline = Date().addingTimeInterval(options.connectTimeoutSeconds)
            var sleepMicroseconds: useconds_t = 15_000
            var lastErrno = initialErrno

            while Date() < deadline {
                usleep(sleepMicroseconds)
                sleepMicroseconds = min(sleepMicroseconds * 2, 100_000)

                switch connectUnixSocket(path: socketPath) {
                case .connected(let fd):
                    return .success(fd)
                case .securityFailure(let message):
                    return .failure(message)
                case .failed(let err):
                    lastErrno = err
                    if err != ENOENT && err != ECONNREFUSED {
                        return .failure(
                            "Failed to connect to \(socketPath): \(String(cString: strerror(err))) (errno \(err))"
                        )
                    }
                }
            }

            return .failure(
                "Timed out after \(String(format: "%.1f", options.connectTimeoutSeconds))s waiting for \(socketPath): \(String(cString: strerror(lastErrno)))"
            )
        }
    }

    private static func verifySecureSocketParentDirectory(for socketPath: String) -> SocketConnectResult? {
        let parentPath = URL(fileURLWithPath: socketPath)
            .deletingLastPathComponent()
            .standardizedFileURL
            .path

        var parentStat = stat()
        guard lstat(parentPath, &parentStat) == 0 else {
            return .failed(errno)
        }

        let fileType = parentStat.st_mode & S_IFMT
        if fileType == S_IFLNK {
            return .securityFailure("Refusing symlink socket parent directory: \(parentPath)")
        }
        guard fileType == S_IFDIR else {
            return .securityFailure("Socket parent path is not a directory: \(parentPath)")
        }
        let expectedUID = getuid()
        guard parentStat.st_uid == expectedUID else {
            return .securityFailure(
                "Socket parent directory \(parentPath) is owned by uid \(parentStat.st_uid), expected \(expectedUID)"
            )
        }
        let mode = parentStat.st_mode & 0o777
        guard mode == 0o700 else {
            return .securityFailure(
                String(format: "Socket parent directory %@ has insecure mode %04o, expected 0700", parentPath, mode)
            )
        }

        var sockStat = stat()
        if lstat(socketPath, &sockStat) == 0, (sockStat.st_mode & S_IFMT) == S_IFLNK {
            return .securityFailure("Refusing symlink socket path: \(socketPath)")
        }

        return nil
    }

    private static func verifyServerPeerCredentials(socketFD: Int32) -> String? {
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        let rc = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len)
        guard rc == 0 else {
            let err = errno
            return "Failed to verify server peer credentials: \(String(cString: strerror(err))) (errno \(err))"
        }
        guard len == socklen_t(MemoryLayout<xucred>.size),
              cred.cr_version == XUCRED_VERSION
        else {
            return "Server returned invalid peer credentials structure"
        }
        let expectedUID = getuid()
        guard cred.cr_uid == expectedUID else {
            return "Refusing connection to server owned by uid \(cred.cr_uid), expected \(expectedUID)"
        }
        return nil
    }

    private static func connectUnixSocket(path: String) -> SocketConnectResult {
        if let dirError = verifySecureSocketParentDirectory(for: path) {
            return dirError
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            return .failed(errno)
        }

        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard bytes.count < capacity else {
            Darwin.close(fd)
            return .failed(ENAMETOOLONG)
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuffer in
            rawBuffer.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in bytes.enumerated() {
                rawBuffer[index] = byte
            }
        }

        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        while true {
            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.connect(fd, sockPtr, addrLen)
                }
            }
            if rc == 0 {
                if let credError = verifyServerPeerCredentials(socketFD: fd) {
                    Darwin.close(fd)
                    return .securityFailure(credError)
                }
                return .connected(fd)
            }
            let err = errno
            if err == EINTR {
                continue
            }
            Darwin.close(fd)
            return .failed(err)
        }
    }

    private static func isValidAppBundleDirectory(path: String) -> Bool {
        let url = URL(fileURLWithPath: path).standardizedFileURL
        guard url.pathExtension == "app" else { return false }
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) && isDirectory.boolValue
    }

    private static func resolveAppBundlePath(explicit: String?) -> String? {
        if let explicit, !explicit.isEmpty {
            let url = URL(fileURLWithPath: explicit).standardizedFileURL
            return isValidAppBundleDirectory(path: url.path) ? url.path : nil
        }

        let executableRaw = Bundle.main.executablePath ?? CommandLine.arguments[0]
        let executableURL = URL(fileURLWithPath: executableRaw)
            .resolvingSymlinksInPath()
            .standardizedFileURL

        let macOSDir = executableURL.deletingLastPathComponent()
        guard macOSDir.lastPathComponent == "MacOS" else { return nil }
        let contentsDir = macOSDir.deletingLastPathComponent()
        guard contentsDir.lastPathComponent == "Contents" else { return nil }
        let bundleDir = contentsDir.deletingLastPathComponent()
        return isValidAppBundleDirectory(path: bundleDir.path) ? bundleDir.path : nil
    }

    private static func launchAppInBackground(bundlePath: String) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        process.arguments = ["-g", "-a", bundlePath, "--args", "--background"]
        process.environment = sanitizedLaunchEnvironment()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice

        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in
            exited.signal()
        }
        do {
            try process.run()
        } catch {
            return error.localizedDescription
        }
        if exited.wait(timeout: .now() + .seconds(5)) == .timedOut {
            process.terminate()
            _ = exited.wait(timeout: .now() + .milliseconds(500))
            return "/usr/bin/open timed out after 5 seconds"
        }
        if process.terminationStatus != 0 {
            return "/usr/bin/open exited with status \(process.terminationStatus)"
        }
        return nil
    }

    private static func sanitizedLaunchEnvironment() -> [String: String] {
        let current = ProcessInfo.processInfo.environment
        var sanitized: [String: String] = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        ]
        for key in ["HOME", "USER", "LOGNAME", "TMPDIR"] {
            if let value = current[key], !value.isEmpty {
                sanitized[key] = value
            }
        }
        return sanitized
    }

    private static func runFullDuplexRelay(socketFD: Int32) -> Int32 {
        let stdinOrigFlags = fcntl(STDIN_FILENO, F_GETFL, 0)
        let stdoutOrigFlags = fcntl(STDOUT_FILENO, F_GETFL, 0)
        let socketOrigFlags = fcntl(socketFD, F_GETFL, 0)

        if stdinOrigFlags >= 0 {
            _ = fcntl(STDIN_FILENO, F_SETFL, stdinOrigFlags | O_NONBLOCK)
        }
        if stdoutOrigFlags >= 0 {
            _ = fcntl(STDOUT_FILENO, F_SETFL, stdoutOrigFlags | O_NONBLOCK)
        }
        if socketOrigFlags >= 0 {
            _ = fcntl(socketFD, F_SETFL, socketOrigFlags | O_NONBLOCK)
        }

        defer {
            if stdinOrigFlags >= 0 {
                _ = fcntl(STDIN_FILENO, F_SETFL, stdinOrigFlags)
            }
            if stdoutOrigFlags >= 0 {
                _ = fcntl(STDOUT_FILENO, F_SETFL, stdoutOrigFlags)
            }
        }

        var toSocket = ByteBufferQueue()
        var toStdout = ByteBufferQueue()
        var scratch = [UInt8](repeating: 0, count: readChunkSize)

        var stdinEOF = false
        var socketWriteShutDown = false
        var socketEOF = false
        var stdoutBroken = false

        while (!socketEOF || !toStdout.isEmpty) && !stdoutBroken {
            if stdinEOF && toSocket.isEmpty && !socketWriteShutDown {
                _ = Darwin.shutdown(socketFD, SHUT_WR)
                socketWriteShutDown = true
            }

            var pollFDs: [pollfd] = []
            pollFDs.reserveCapacity(3)

            var stdinSlot = -1
            if !stdinEOF && !socketWriteShutDown && toSocket.count < maxQueuedBytes {
                stdinSlot = pollFDs.count
                pollFDs.append(pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0))
            }

            var socketEvents: Int16 = 0
            if !socketEOF && toStdout.count < maxQueuedBytes {
                socketEvents |= Int16(POLLIN)
            }
            if !toSocket.isEmpty && !socketWriteShutDown {
                socketEvents |= Int16(POLLOUT)
            }
            var socketSlot = -1
            if socketEvents != 0 {
                socketSlot = pollFDs.count
                pollFDs.append(pollfd(fd: socketFD, events: socketEvents, revents: 0))
            }

            var stdoutSlot = -1
            if !toStdout.isEmpty {
                stdoutSlot = pollFDs.count
                pollFDs.append(pollfd(fd: STDOUT_FILENO, events: Int16(POLLOUT), revents: 0))
            }

            if pollFDs.isEmpty {
                break
            }

            let ready = pollFDs.withUnsafeMutableBufferPointer { buffer in
                Darwin.poll(buffer.baseAddress, nfds_t(buffer.count), -1)
            }
            if ready < 0 {
                let err = errno
                if err == EINTR {
                    continue
                }
                writeStderr("poll() failed: \(String(cString: strerror(err))) (errno \(err))")
                return 1
            }

            if stdinSlot >= 0 {
                let revents = pollFDs[stdinSlot].revents
                if (revents & Int16(POLLNVAL | POLLERR)) != 0
                    || ((revents & Int16(POLLHUP)) != 0 && (revents & Int16(POLLIN)) == 0) {
                    stdinEOF = true
                } else if (revents & Int16(POLLIN)) != 0 {
                    let n = scratch.withUnsafeMutableBytes { rawBuffer in
                        Darwin.read(STDIN_FILENO, rawBuffer.baseAddress, rawBuffer.count)
                    }
                    if n > 0 {
                        scratch.withUnsafeBufferPointer { fullBuffer in
                            let slice = UnsafeBufferPointer(start: fullBuffer.baseAddress, count: n)
                            toSocket.append(slice)
                        }
                    } else if n == 0 {
                        stdinEOF = true
                    } else {
                        let err = errno
                        if err == EAGAIN || err == EWOULDBLOCK {
                            if (revents & Int16(POLLHUP)) != 0 {
                                stdinEOF = true
                            }
                        } else if err != EINTR {
                            stdinEOF = true
                        }
                    }
                }
            }

            if socketSlot >= 0 {
                let revents = pollFDs[socketSlot].revents
                if (revents & Int16(POLLNVAL | POLLERR)) != 0 {
                    socketEOF = true
                    socketWriteShutDown = true
                    toSocket.clear()
                } else {
                    if !toSocket.isEmpty && !socketWriteShutDown && (revents & Int16(POLLOUT | POLLHUP)) != 0 {
                        if (revents & Int16(POLLHUP)) != 0 && (revents & Int16(POLLOUT)) == 0 {
                            socketWriteShutDown = true
                            toSocket.clear()
                        } else {
                            let written = toSocket.writeAvailable(to: socketFD)
                            if written == 0 {
                                socketWriteShutDown = true
                                toSocket.clear()
                            } else if written < 0 {
                                let err = errno
                                if err == EAGAIN || err == EWOULDBLOCK {
                                    if (revents & Int16(POLLHUP)) != 0 {
                                        socketWriteShutDown = true
                                        toSocket.clear()
                                    }
                                } else if err != EINTR {
                                    socketWriteShutDown = true
                                    toSocket.clear()
                                }
                            }
                        }
                    }

                    if !socketEOF && toStdout.count < maxQueuedBytes && (revents & Int16(POLLIN | POLLHUP)) != 0 {
                        if (revents & Int16(POLLIN)) == 0 {
                            socketEOF = true
                        } else {
                            let n = scratch.withUnsafeMutableBytes { rawBuffer in
                                Darwin.read(socketFD, rawBuffer.baseAddress, rawBuffer.count)
                            }
                            if n > 0 {
                                scratch.withUnsafeBufferPointer { fullBuffer in
                                    let slice = UnsafeBufferPointer(start: fullBuffer.baseAddress, count: n)
                                    toStdout.append(slice)
                                }
                            } else if n == 0 {
                                socketEOF = true
                            } else {
                                let err = errno
                                if err == EAGAIN || err == EWOULDBLOCK {
                                    if (revents & Int16(POLLHUP)) != 0 {
                                        socketEOF = true
                                    }
                                } else if err != EINTR {
                                    socketEOF = true
                                }
                            }
                        }
                    }
                }
            }

            if stdoutSlot >= 0 {
                let revents = pollFDs[stdoutSlot].revents
                if (revents & Int16(POLLNVAL | POLLERR)) != 0
                    || ((revents & Int16(POLLHUP)) != 0 && (revents & Int16(POLLOUT)) == 0) {
                    stdoutBroken = true
                } else if !toStdout.isEmpty && (revents & Int16(POLLOUT | POLLHUP)) != 0 {
                    let written = toStdout.writeAvailable(to: STDOUT_FILENO)
                    if written == 0 {
                        stdoutBroken = true
                    } else if written < 0 {
                        let err = errno
                        if err == EAGAIN || err == EWOULDBLOCK {
                            if (revents & Int16(POLLHUP)) != 0 {
                                stdoutBroken = true
                            }
                        } else if err != EINTR {
                            stdoutBroken = true
                        }
                    }
                }
            }

            if stdinEOF && toSocket.isEmpty && !socketWriteShutDown {
                _ = Darwin.shutdown(socketFD, SHUT_WR)
                socketWriteShutDown = true
            }
        }

        return stdoutBroken ? 1 : 0
    }

    private static func writeStderr(_ message: String) {
        fputs("secret-vault-mcp: \(message)\n", stderr)
    }
}
