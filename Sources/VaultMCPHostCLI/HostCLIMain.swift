import Darwin
import Dispatch
import Foundation
import Security
import VaultCore
import VaultDomain
import VaultMCP

private struct HostCLIError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private enum HostCLIMode {
    case serve
    case benchStdio(Int)
    case printSnippets(String)
}

private final class SignalWaiter: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.choguun.osx-secret-vault-mcp.cli.signals")
    private var sources: [DispatchSourceSignal] = []
    private var continuation: CheckedContinuation<Void, Never>?
    private var triggered = false

    func waitForTerminationSignal() async {
        await withCheckedContinuation { cont in
            queue.async { [self] in
                if self.triggered {
                    cont.resume()
                    return
                }
                self.continuation = cont
                for sig in [SIGINT, SIGTERM] {
                    signal(sig, SIG_IGN)
                    let source = DispatchSource.makeSignalSource(signal: sig, queue: self.queue)
                    source.setEventHandler { [weak self] in
                        self?.fire()
                    }
                    source.resume()
                    self.sources.append(source)
                }
            }
        }
    }

    private func fire() {
        guard !triggered else { return }
        triggered = true
        for source in sources {
            source.cancel()
        }
        sources.removeAll()
        let cont = continuation
        continuation = nil
        cont?.resume()
    }
}

@main
struct HostCLIMain {
    static func main() async {
        signal(SIGPIPE, SIG_IGN)
        do {
            try await run(arguments: Array(CommandLine.arguments.dropFirst()))
        } catch {
            fputs("VaultMCPHostCLI error: \(error)\n", stderr)
            Foundation.exit(1)
        }
    }

    private static func run(arguments: [String]) async throws {
        var appSupportPath: String?
        var keychainService: String?
        var socketOverride: String?
        var bridgePathOverride: String?
        var maxConnections = MCPServerHost.defaultMaxConcurrentConnections
        var seedDemo = false
        var cleanupOnExit = false
        var clientFilter: MCPClientKind?
        var mode: HostCLIMode?

        var index = 0
        while index < arguments.count {
            let arg = arguments[index]
            switch arg {
            case "--app-support":
                guard index + 1 < arguments.count else { throw HostCLIError("Missing value for --app-support") }
                appSupportPath = arguments[index + 1]
                index += 2

            case "--keychain-service":
                guard index + 1 < arguments.count else { throw HostCLIError("Missing value for --keychain-service") }
                keychainService = arguments[index + 1]
                index += 2

            case "--socket":
                guard index + 1 < arguments.count else { throw HostCLIError("Missing value for --socket") }
                socketOverride = arguments[index + 1]
                index += 2

            case "--bridge-path":
                guard index + 1 < arguments.count else { throw HostCLIError("Missing value for --bridge-path") }
                bridgePathOverride = arguments[index + 1]
                index += 2

            case "--max-connections":
                guard index + 1 < arguments.count, let value = Int(arguments[index + 1]), value >= 1 else {
                    throw HostCLIError("Invalid value for --max-connections")
                }
                maxConnections = value
                index += 2

            case "--seed-demo":
                seedDemo = true
                index += 1

            case "--cleanup-on-exit":
                cleanupOnExit = true
                index += 1

            case "--client":
                guard index + 1 < arguments.count, let kind = MCPClientKind(rawValue: arguments[index + 1]) else {
                    throw HostCLIError("Invalid value for --client")
                }
                clientFilter = kind
                index += 2

            case "--serve":
                mode = .serve
                index += 1

            case "--bench-stdio":
                var iterations = 50
                if index + 1 < arguments.count {
                    let next = arguments[index + 1]
                    if let parsed = Int(next) {
                        guard parsed > 0 else {
                            throw HostCLIError("Invalid value for --bench-stdio: expected a positive integer")
                        }
                        iterations = parsed
                        index += 2
                    } else if !next.hasPrefix("--") {
                        throw HostCLIError("Invalid value for --bench-stdio: expected a positive integer")
                    } else {
                        index += 1
                    }
                } else {
                    index += 1
                }
                mode = .benchStdio(iterations)

            case "--print-snippets":
                guard index + 1 < arguments.count else { throw HostCLIError("Missing path for --print-snippets") }
                mode = .printSnippets(arguments[index + 1])
                index += 2

            default:
                throw HostCLIError("Unknown argument: \(arg)")
            }
        }

        guard let selectedMode = mode else {
            throw HostCLIError("No mode provided. Use --serve, --bench-stdio [N], or --print-snippets <bridgePath>.")
        }

        switch selectedMode {
        case .printSnippets(let path):
            try runPrintSnippets(bridgePath: path, clientFilter: clientFilter)

        case .serve:
            let runID = UUID().uuidString.lowercased()
            let appSupportURL = URL(
                fileURLWithPath: appSupportPath ?? "/tmp/vault-mcp-host-\(runID)",
                isDirectory: true
            )
            let service = keychainService ?? "com.choguun.osx-secret-vault-mcp.cli.\(runID)"
            let expectedBridge: AbsoluteFilePath?
            if let bridgePathOverride {
                expectedBridge = try AbsoluteFilePath(bridgePathOverride)
            } else {
                expectedBridge = detectSiblingBridgeExecutablePath()
            }
            try await runServe(
                appSupportURL: appSupportURL,
                keychainService: service,
                socketOverride: socketOverride,
                expectedBridgePath: expectedBridge,
                maxConnections: maxConnections,
                seedDemo: seedDemo,
                cleanupOnExit: cleanupOnExit
            )

        case .benchStdio(let iterations):
            let runID = UUID().uuidString.lowercased()
            let createdTempDir = (appSupportPath == nil)
            let appSupportURL = URL(
                fileURLWithPath: appSupportPath ?? "/tmp/vault-mcp-bench-\(runID)",
                isDirectory: true
            )
            let autoGeneratedKeychainService = (keychainService == nil)
            let service = keychainService ?? "com.choguun.osx-secret-vault-mcp.bench.\(runID)"
            let bridgePath = try resolveBridgeExecutablePath(override: bridgePathOverride)
            defer {
                if autoGeneratedKeychainService || cleanupOnExit {
                    cleanupKeychainService(service)
                }
                if createdTempDir {
                    try? FileManager.default.removeItem(at: appSupportURL)
                }
            }
            try await runBenchStdio(
                appSupportURL: appSupportURL,
                keychainService: service,
                socketOverride: socketOverride,
                bridgePath: bridgePath,
                iterations: iterations
            )
        }
    }

    private static func runPrintSnippets(bridgePath: String, clientFilter: MCPClientKind?) throws {
        let validatedPath = try AbsoluteFilePath(bridgePath)
        if let clientFilter {
            let snippet = MCPClientConfigGenerator.snippet(for: clientFilter, bridgePath: validatedPath)
            fputs(snippet.content, stdout)
            fflush(stdout)
            return
        }

        let snippets = MCPClientConfigGenerator.allSnippets(bridgePath: validatedPath)
        var payload: [String: [String: String]] = [:]
        for snippet in snippets {
            payload[snippet.client.rawValue] = [
                "title": snippet.title,
                "config_file_hint": snippet.configFileHint,
                "format": snippet.format,
                "content": snippet.content,
            ]
        }
        let data = try JSONSerialization.data(
            withJSONObject: payload,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        )
        let output = String(decoding: data, as: UTF8.self) + "\n"
        fputs(output, stdout)
        fflush(stdout)
    }

    private static func runServe(
        appSupportURL: URL,
        keychainService: String,
        socketOverride: String?,
        expectedBridgePath: AbsoluteFilePath?,
        maxConnections: Int,
        seedDemo: Bool,
        cleanupOnExit: Bool
    ) async throws {
        let paths = try VaultPaths.resolve(appSupportDirectory: appSupportURL, prepareDirectories: true)
        guard let instanceGuard = try SingleInstanceGuard.acquire(paths: paths) else {
            throw HostCLIError("Another Vault host instance holds lock \(paths.instanceLockFile.rawValue)")
        }
        defer {
            instanceGuard.release()
            if cleanupOnExit {
                cleanupKeychainService(keychainService)
            }
        }

        let vault = try await Vault.live(
            appSupportDirectory: appSupportURL,
            keychainService: keychainService,
            biometricEnabled: false
        )

        if seedDemo {
            let existing = await vault.snapshot()
            if existing.pools.isEmpty {
                let envFile = try AbsoluteFilePath(appSupportURL.appendingPathComponent("demo.env").path)
                let envTarget = EnvSyncTarget(
                    filePath: envFile,
                    variableName: try EnvVarName("OPENAI_API_KEY"),
                    format: .dotenv
                )
                let visiblePool = try await vault.createPool(
                    CreatePoolInput(
                        slug: try PoolSlug("openai-coding"),
                        displayName: "OpenAI Coding",
                        note: "Seeded demo pool",
                        accessPolicy: .autoApprove,
                        cooldownPolicy: .default,
                        envSyncTargets: [envTarget]
                    )
                )
                _ = try await vault.addKey(
                    poolID: visiblePool.id,
                    label: "Primary Key",
                    secret: try SecretMaterial("sk-demo-openai-primary-111122223333")
                )
                _ = try await vault.addKey(
                    poolID: visiblePool.id,
                    label: "Backup Key",
                    secret: try SecretMaterial("sk-demo-openai-backup-444455556666")
                )

                let hiddenPool = try await vault.createPool(
                    CreatePoolInput(
                        slug: try PoolSlug("hidden-prod"),
                        displayName: "Hidden Production",
                        accessPolicy: .hidden
                    )
                )
                _ = try await vault.addKey(
                    poolID: hiddenPool.id,
                    label: "Hidden Prod Key",
                    secret: try SecretMaterial("sk-demo-hidden-prod-999988887777")
                )
            }
        }

        let socketPath = try socketOverride.map { try AbsoluteFilePath($0) } ?? paths.socketPath
        let host = MCPServerHost(
            vault: vault,
            socketPath: socketPath,
            expectedBridgeExecutablePath: expectedBridgePath,
            maxConcurrentConnections: maxConnections
        )

        try await host.start()
        fputs("READY socket=\(socketPath.rawValue)\n", stdout)
        fflush(stdout)

        let waiter = SignalWaiter()
        await waiter.waitForTerminationSignal()

        await host.stop()
    }

    private static func runBenchStdio(
        appSupportURL: URL,
        keychainService: String,
        socketOverride: String?,
        bridgePath: AbsoluteFilePath,
        iterations: Int
    ) async throws {
        let paths = try VaultPaths.resolve(appSupportDirectory: appSupportURL, prepareDirectories: true)
        let vault = try await Vault.live(
            appSupportDirectory: appSupportURL,
            keychainService: keychainService,
            biometricEnabled: false
        )

        let pool = try await vault.createPool(
            CreatePoolInput(
                slug: try PoolSlug("bench-pool"),
                displayName: "Bench Pool",
                accessPolicy: .autoApprove
            )
        )
        let expectedSecret = "sk-bench-stdio-primary-111122223333"
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Primary",
            secret: try SecretMaterial(expectedSecret)
        )
        _ = try await vault.addKey(
            poolID: pool.id,
            label: "Backup",
            secret: try SecretMaterial("sk-bench-stdio-backup-444455556666")
        )

        let socketPath = try socketOverride.map { try AbsoluteFilePath($0) } ?? paths.socketPath
        let host = MCPServerHost(
            vault: vault,
            socketPath: socketPath,
            expectedBridgeExecutablePath: bridgePath
        )
        try await host.start()

        let clock = ContinuousClock()
        let coldSampleCount = 5
        var coldSamplesMs: [Double] = []
        coldSamplesMs.reserveCapacity(coldSampleCount)

        for i in 0..<coldSampleCount {
            let start = clock.now
            let client = try StdioBridgeClient(bridgePath: bridgePath, socketPath: socketPath)
            let initLine = #"{"jsonrpc":"2.0","id":\#(i + 1),"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"bench-cold","version":"1.0"}}}"#
            let response = try client.roundTrip(line: initLine)
            let elapsed = clock.now - start
            guard response.contains("\"protocolVersion\":\"2025-03-26\"") else {
                client.closeAndWait()
                await host.stop()
                throw HostCLIError("Unexpected initialize response during cold bench: \(response)")
            }
            let exitStatus = client.closeAndWait()
            guard exitStatus == 0 else {
                await host.stop()
                throw HostCLIError("Bridge exited with status \(exitStatus) during cold bench")
            }
            coldSamplesMs.append(durationToMilliseconds(elapsed))
        }

        let persistent = try StdioBridgeClient(bridgePath: bridgePath, socketPath: socketPath)
        let initResponse = try persistent.roundTrip(
            line: #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"bench-persistent","version":"1.0"}}}"#
        )
        guard initResponse.contains("\"protocolVersion\":\"2025-03-26\"") else {
            _ = persistent.closeAndWait()
            await host.stop()
            throw HostCLIError("Persistent initialize failed: \(initResponse)")
        }
        try persistent.sendOnly(line: #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)

        for warmup in 0..<3 {
            let resp = try persistent.roundTrip(
                line: #"{"jsonrpc":"2.0","id":\#(10 + warmup),"method":"tools/call","params":{"name":"get_secret","arguments":{"pool":"bench-pool"}}}"#
            )
            guard resp.contains(expectedSecret) else {
                _ = persistent.closeAndWait()
                await host.stop()
                throw HostCLIError("Warmup get_secret did not return expected secret: \(resp)")
            }
        }

        var rttSamplesMs: [Double] = []
        rttSamplesMs.reserveCapacity(iterations)
        for iter in 0..<iterations {
            let req = #"{"jsonrpc":"2.0","id":\#(100 + iter),"method":"tools/call","params":{"name":"get_secret","arguments":{"pool":"bench-pool"}}}"#
            let start = clock.now
            let resp = try persistent.roundTrip(line: req)
            let elapsed = clock.now - start
            guard resp.contains(expectedSecret) else {
                _ = persistent.closeAndWait()
                await host.stop()
                throw HostCLIError("Bench get_secret mismatch at iter \(iter): \(resp)")
            }
            rttSamplesMs.append(durationToMilliseconds(elapsed))
        }

        let persistentExit = persistent.closeAndWait()
        await host.stop()

        guard persistentExit == 0 else {
            throw HostCLIError("Persistent bridge exited with status \(persistentExit)")
        }

        let coldStats = percentileStats(coldSamplesMs)
        let rttStats = percentileStats(rttSamplesMs)
        print(
            String(
                format: "BENCH_BRIDGE_COLD_INITIALIZE samples=%d first=%.3fms min=%.3fms p50=%.3fms p95=%.3fms max=%.3fms",
                coldSampleCount, coldSamplesMs[0], coldStats.min, coldStats.p50, coldStats.p95, coldStats.max
            )
        )
        print(
            String(
                format: "BENCH_STDIO_GET_SECRET iterations=%d min=%.3fms p50=%.3fms p95=%.3fms max=%.3fms",
                iterations, rttStats.min, rttStats.p50, rttStats.p95, rttStats.max
            )
        )
    }

    private static func detectSiblingBridgeExecutablePath() -> AbsoluteFilePath? {
        let executableRaw = Bundle.main.executablePath ?? CommandLine.arguments[0]
        let selfURL = URL(fileURLWithPath: executableRaw)
            .resolvingSymlinksInPath()
            .standardizedFileURL
        let sibling = selfURL.deletingLastPathComponent().appendingPathComponent("secret-vault-mcp")
        guard FileManager.default.isExecutableFile(atPath: sibling.path) else {
            return nil
        }
        return try? AbsoluteFilePath(sibling.path)
    }

    private static func resolveBridgeExecutablePath(override: String?) throws -> AbsoluteFilePath {
        if let override {
            return try AbsoluteFilePath(override)
        }
        if let sibling = detectSiblingBridgeExecutablePath() {
            return sibling
        }
        let executableRaw = Bundle.main.executablePath ?? CommandLine.arguments[0]
        let selfURL = URL(fileURLWithPath: executableRaw)
            .resolvingSymlinksInPath()
            .standardizedFileURL
        throw HostCLIError("Could not locate secret-vault-mcp next to \(selfURL.path); pass --bridge-path")
    }

    private static func durationToMilliseconds(_ duration: Duration) -> Double {
        let components = duration.components
        return Double(components.seconds) * 1_000.0 + Double(components.attoseconds) / 1_000_000_000_000_000.0
    }

    private static func percentileStats(_ samples: [Double]) -> (min: Double, p50: Double, p95: Double, max: Double) {
        let sorted = samples.sorted()
        guard !sorted.isEmpty else { return (0, 0, 0, 0) }
        func pct(_ p: Double) -> Double {
            let idx = min(sorted.count - 1, max(0, Int(ceil(p * Double(sorted.count))) - 1))
            return sorted[idx]
        }
        return (sorted[0], pct(0.50), pct(0.95), sorted[sorted.count - 1])
    }

    private static func cleanupKeychainService(_ service: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        for _ in 0..<10_000 {
            let status = SecItemDelete(query as CFDictionary)
            if status != errSecSuccess {
                break
            }
        }
    }
}

private final class StdioBridgeClient {
    private let process = Process()
    private let stdinPipe = Pipe()
    private let stdoutPipe = Pipe()
    private let stderrPipe = Pipe()
    private var readBuffer = Data()
    private var closed = false

    init(bridgePath: AbsoluteFilePath, socketPath: AbsoluteFilePath) throws {
        process.executableURL = bridgePath.fileURL
        process.arguments = ["--socket", socketPath.rawValue, "--no-autolaunch"]
        process.standardInput = stdinPipe
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe
        try process.run()
    }

    func sendOnly(line: String) throws {
        var bytes = Data(line.utf8)
        bytes.append(0x0A)
        try stdinPipe.fileHandleForWriting.write(contentsOf: bytes)
    }

    func roundTrip(line: String) throws -> String {
        try sendOnly(line: line)
        return try readLine()
    }

    @discardableResult
    func closeAndWait() -> Int32 {
        guard !closed else { return process.terminationStatus }
        closed = true
        try? stdinPipe.fileHandleForWriting.close()
        process.waitUntilExit()
        return process.terminationStatus
    }

    private func readLine() throws -> String {
        let fd = stdoutPipe.fileHandleForReading.fileDescriptor
        var chunk = [UInt8](repeating: 0, count: 4096)

        while true {
            if let nlIndex = readBuffer.firstIndex(of: 0x0A) {
                let lineData = readBuffer.prefix(upTo: nlIndex)
                readBuffer.removeSubrange(...nlIndex)
                return String(decoding: lineData, as: UTF8.self)
            }

            let n = chunk.withUnsafeMutableBytes { rawBuffer in
                Darwin.read(fd, rawBuffer.baseAddress, rawBuffer.count)
            }
            if n > 0 {
                readBuffer.append(contentsOf: chunk.prefix(n))
            } else if n == 0 {
                let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                let errText = String(decoding: errData, as: UTF8.self)
                throw HostCLIError("Unexpected EOF from secret-vault-mcp. stderr: \(errText)")
            } else if errno == EINTR {
                continue
            } else {
                let err = errno
                throw HostCLIError("Read from secret-vault-mcp failed: \(String(cString: strerror(err)))")
            }
        }
    }
}
