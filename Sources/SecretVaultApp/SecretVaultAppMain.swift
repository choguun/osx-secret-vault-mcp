import AppKit
import Darwin
import Dispatch
import Foundation
import Observation
import SwiftUI
import VaultCore
import VaultDomain
import VaultMCP

internal struct LaunchOptions: Equatable, Sendable {
    static let defaultApprovalTimeoutSeconds: TimeInterval = 60
    static let maxApprovalTimeoutSeconds: TimeInterval = 86_400

    var appSupportDirectory: URL?
    var keychainService: String?
    var socketPath: String?
    var background: Bool = false
    var testDriverSocketPath: String?
    var revealTTLSeconds: TimeInterval = VaultAppModel.defaultRevealTTLSeconds
    var clipboardTTLSeconds: TimeInterval = ClipboardGuard.defaultClearAfterSeconds
    var simulateTouchID: Bool = false
    var approvalTimeoutSeconds: TimeInterval = LaunchOptions.defaultApprovalTimeoutSeconds

    var effectiveBiometricEnabled: Bool {
        !(testDriverSocketPath != nil && simulateTouchID)
    }

    var effectiveApprovalTimeoutSeconds: TimeInterval {
        guard testDriverSocketPath != nil else {
            return Self.defaultApprovalTimeoutSeconds
        }
        guard approvalTimeoutSeconds.isFinite, approvalTimeoutSeconds > 0 else {
            return Self.defaultApprovalTimeoutSeconds
        }
        return min(approvalTimeoutSeconds, Self.maxApprovalTimeoutSeconds)
    }

    static func parse(
        arguments: [String] = Array(CommandLine.arguments.dropFirst()),
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> LaunchOptions {
        var options = LaunchOptions()
        if let envSupport = environment["SECRET_VAULT_APP_SUPPORT"], !envSupport.isEmpty {
            options.appSupportDirectory = URL(fileURLWithPath: envSupport, isDirectory: true).standardizedFileURL
        }
        if let envService = environment["SECRET_VAULT_KEYCHAIN_SERVICE"], !envService.isEmpty {
            options.keychainService = envService
        }
        if let envSocket = environment["SECRET_VAULT_SOCKET"], !envSocket.isEmpty {
            options.socketPath = envSocket
        }
        if environment["SECRET_VAULT_BACKGROUND"] == "1" {
            options.background = true
        }

        var index = 0
        while index < arguments.count {
            let arg = arguments[index]
            switch arg {
            case "--app-support":
                if index + 1 < arguments.count {
                    options.appSupportDirectory = URL(
                        fileURLWithPath: arguments[index + 1],
                        isDirectory: true
                    ).standardizedFileURL
                    index += 2
                } else {
                    index += 1
                }
            case "--keychain-service":
                if index + 1 < arguments.count {
                    options.keychainService = arguments[index + 1]
                    index += 2
                } else {
                    index += 1
                }
            case "--socket":
                if index + 1 < arguments.count {
                    options.socketPath = arguments[index + 1]
                    index += 2
                } else {
                    index += 1
                }
            case "--background":
                options.background = true
                index += 1
            case "--test-driver-socket":
                if index + 1 < arguments.count {
                    options.testDriverSocketPath = arguments[index + 1]
                    index += 2
                } else {
                    index += 1
                }
            case "--reveal-ttl-seconds":
                if index + 1 < arguments.count,
                   let parsed = Double(arguments[index + 1]),
                   parsed.isFinite,
                   parsed > 0 {
                    options.revealTTLSeconds = parsed
                    index += 2
                } else {
                    index += 1
                }
            case "--clipboard-ttl-seconds":
                if index + 1 < arguments.count,
                   let parsed = Double(arguments[index + 1]),
                   parsed.isFinite,
                   parsed > 0 {
                    options.clipboardTTLSeconds = parsed
                    index += 2
                } else {
                    index += 1
                }
            case "--simulate-touch-id":
                options.simulateTouchID = true
                index += 1
            case "--approval-timeout-seconds":
                if index + 1 < arguments.count,
                   let parsed = Double(arguments[index + 1]),
                   parsed.isFinite,
                   parsed > 0 {
                    options.approvalTimeoutSeconds = min(parsed, Self.maxApprovalTimeoutSeconds)
                    index += 2
                } else {
                    index += 1
                }
            default:
                index += 1
            }
        }
        return options
    }
}

@MainActor
internal final class ApprovalEventRelay {
    private nonisolated let continuation: AsyncStream<ApprovalPromptEvent>.Continuation
    private var consumerTask: Task<Void, Never>?

    init(handler: @escaping @MainActor (ApprovalPromptEvent) -> Void) {
        let (stream, continuation) = AsyncStream<ApprovalPromptEvent>.makeStream()
        self.continuation = continuation
        self.consumerTask = Task { @MainActor in
            for await event in stream {
                guard !Task.isCancelled else { break }
                handler(event)
            }
        }
    }

    deinit {
        continuation.finish()
    }

    nonisolated func makeCallback() -> @Sendable (ApprovalPromptEvent) -> Void {
        let continuation = self.continuation
        return { event in
            continuation.yield(event)
        }
    }

    func stop() {
        continuation.finish()
        consumerTask?.cancel()
        consumerTask = nil
    }
}

@MainActor
@Observable
internal final class AppRuntime: TestDriverHostDelegate {
    let options: LaunchOptions
    private(set) var appModel: VaultAppModel?
    private(set) var startupError: String?

    private var instanceGuard: SingleInstanceGuard?
    private var vault: Vault?
    private var approvalCoordinator: ApprovalCoordinator?
    private var approvalEventRelay: ApprovalEventRelay?
    private var screenLockObserver: ScreenLockObserver?
    private var mcpHost: MCPServerHost?
    private var testDriverServer: TestDriverServer?
    private var bootTask: Task<Void, Never>?
    private var bootStarted = false
    private var shutdownStarted = false

    private weak var mainWindow: NSWindow?
    private var fallbackWindow: NSWindow?
    private var openSwiftUIWindow: (() -> Void)?

    init(options: LaunchOptions) {
        self.options = options
    }

    func registerOpenWindowAction(_ action: @escaping () -> Void) {
        openSwiftUIWindow = action
    }

    func registerMainWindow(_ window: NSWindow) {
        mainWindow = window
        appModel?.attachMainWindow(window)
    }

    func startIfNeeded() {
        guard !shutdownStarted && !bootStarted && bootTask == nil else { return }
        bootStarted = true
        bootTask = Task { @MainActor [weak self] in
            await self?.performBoot()
        }
    }

    func beginShutdown() -> (
        host: MCPServerHost?,
        instanceGuard: SingleInstanceGuard?,
        pendingBoot: Task<Void, Never>?
    ) {
        guard !shutdownStarted else { return (nil, nil, nil) }
        shutdownStarted = true

        let pendingBoot = bootTask
        bootTask?.cancel()
        bootTask = nil

        testDriverServer?.stop()
        testDriverServer = nil

        screenLockObserver?.stop()
        screenLockObserver = nil

        approvalEventRelay?.stop()
        approvalEventRelay = nil

        approvalCoordinator?.cancelAll()
        approvalCoordinator = nil

        appModel?.clipboardGuard.clearNowIfOwned()
        appModel?.stopObserving()
        vault = nil

        let host = mcpHost
        mcpHost = nil
        let guardToRelease = instanceGuard
        instanceGuard = nil
        return (host, guardToRelease, pendingBoot)
    }

    func shutdown() async {
        let (host, guardToRelease, pendingBoot) = beginShutdown()
        await pendingBoot?.value
        if let host {
            await host.stop()
        }
        guardToRelease?.release()
    }

    func openMainWindow() {
        if NSApplication.shared.activationPolicy() != .regular {
            NSApplication.shared.setActivationPolicy(.regular)
        }
        if let window = existingMainWindow() {
            window.makeKeyAndOrderFront(nil)
            NSApplication.shared.activate(ignoringOtherApps: true)
            return
        }
        if let openSwiftUIWindow {
            openSwiftUIWindow()
            NSApplication.shared.activate(ignoringOtherApps: true)
            return
        }
        _ = driverEnsureMainWindow()
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    func driverMainWindowIsVisible() -> Bool {
        if let window = existingMainWindow() {
            return window.isVisible
        }
        return false
    }

    func driverEnsureMainWindow() -> NSWindow? {
        if let existing = existingMainWindow() {
            if !existing.isVisible {
                existing.orderFrontRegardless()
            }
            return existing
        }
        if let openSwiftUIWindow {
            openSwiftUIWindow()
            if let created = existingMainWindow() {
                created.orderFrontRegardless()
                return created
            }
        }
        guard let model = appModel else { return nil }
        let hostingView = NSHostingView(rootView: MainVaultWindowView(model: model))
        let window = NSWindow(
            contentRect: NSRect(x: 120, y: 120, width: 1060, height: 700),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Secret Vault"
        window.isReleasedWhenClosed = false
        window.contentView = hostingView
        window.orderFrontRegardless()
        fallbackWindow = window
        mainWindow = window
        model.attachMainWindow(window)
        return window
    }

    func driverOpenMainWindow() {
        openMainWindow()
    }

    func driverRequestQuit() {
        Self.performOnMainRunLoop {
            NSApplication.shared.terminate(nil)
        }
    }

    func driverTriggerScreenLock() async {
        screenLockObserver?.triggerLock()
        let deadline = ContinuousClock().now + .milliseconds(500)
        while ContinuousClock().now < deadline {
            let sessionsEmpty: Bool
            if let vault {
                sessionsEmpty = await vault.activeApprovalSessions().isEmpty
            } else {
                sessionsEmpty = true
            }
            let promptDismissed = approvalCoordinator?.activePrompt == nil
            if sessionsEmpty && promptDismissed {
                break
            }
            try? await Task.sleep(for: .milliseconds(10))
        }
        await appModel?.refreshActiveSessions()
        await appModel?.refreshAuditEvents()
    }

    private func presentWindowForApproval() {
        if options.testDriverSocketPath != nil {
            _ = driverEnsureMainWindow()
        } else {
            openMainWindow()
        }
    }

    nonisolated static func performOnMainRunLoop(_ block: @escaping @Sendable @MainActor () -> Void) {
        let mainRunLoop = CFRunLoopGetMain()
        CFRunLoopPerformBlock(mainRunLoop, CFRunLoopMode.commonModes.rawValue) {
            MainActor.assumeIsolated {
                block()
            }
        }
        CFRunLoopWakeUp(mainRunLoop)
    }

    private func existingMainWindow() -> NSWindow? {
        if let mainWindow, mainWindow.contentView != nil {
            return mainWindow
        }
        if let fallbackWindow, fallbackWindow.contentView != nil {
            return fallbackWindow
        }
        return NSApplication.shared.windows.first { window in
            guard window.contentView != nil, !(window is NSPanel) else { return false }
            let className = String(describing: type(of: window))
            guard !className.contains("StatusBar"), !className.contains("Popover") else { return false }
            return window.title == "Secret Vault"
        }
    }

    private func performBoot() async {
        defer { bootTask = nil }
        guard !Task.isCancelled && !shutdownStarted else { return }

        var createdHost: MCPServerHost?
        var createdModel: VaultAppModel?
        var createdDriver: TestDriverServer?
        var createdCoordinator: ApprovalCoordinator?
        var createdApprovalEventRelay: ApprovalEventRelay?
        var createdScreenLockObserver: ScreenLockObserver?

        do {
            let paths = try VaultPaths.resolve(
                appSupportDirectory: options.appSupportDirectory,
                prepareDirectories: true
            )

            guard let acquiredGuard = try SingleInstanceGuard.acquire(paths: paths) else {
                activateExistingInstanceIfNeeded()
                Darwin.exit(0)
            }
            self.instanceGuard = acquiredGuard

            let bridgePath = try Self.resolveBridgePath()
            let socketPath: AbsoluteFilePath
            if let override = options.socketPath {
                socketPath = try AbsoluteFilePath(override)
            } else {
                socketPath = paths.socketPath
            }

            let coordinator = ApprovalCoordinator(
                promptTimeoutSeconds: options.effectiveApprovalTimeoutSeconds,
                isTouchIDSimulated: !options.effectiveBiometricEnabled
            )
            coordinator.onPromptPresented = { [weak self] _ in
                self?.presentWindowForApproval()
            }
            createdCoordinator = coordinator
            self.approvalCoordinator = coordinator

            let approvalEventRelay = ApprovalEventRelay { [weak self, weak coordinator] event in
                coordinator?.handlePromptEvent(event)
                if case .sessionsChanged(let sessions) = event {
                    self?.appModel?.applyActiveSessions(sessions)
                }
            }
            createdApprovalEventRelay = approvalEventRelay
            self.approvalEventRelay = approvalEventRelay

            let serviceName = options.keychainService ?? Vault.defaultKeychainServiceName
            let vault = try await Vault.live(
                appSupportDirectory: options.appSupportDirectory,
                keychainService: serviceName,
                approvalConfirmHandler: coordinator.makeConfirmHandler(),
                biometricEnabled: options.effectiveBiometricEnabled,
                promptTimeout: .seconds(options.effectiveApprovalTimeoutSeconds),
                onApprovalEvent: approvalEventRelay.makeCallback()
            )
            guard !Task.isCancelled && !shutdownStarted else {
                approvalEventRelay.stop()
                if self.approvalEventRelay === approvalEventRelay {
                    self.approvalEventRelay = nil
                }
                coordinator.cancelAll()
                return
            }
            self.vault = vault

            let lockObserver = vault.makeScreenLockObserver(observeDistributedScreenLock: true)
            lockObserver.observe(
                center: NSWorkspace.shared.notificationCenter,
                notificationNames: [
                    NSWorkspace.screensDidSleepNotification,
                    NSWorkspace.willSleepNotification,
                ]
            )
            createdScreenLockObserver = lockObserver
            self.screenLockObserver = lockObserver

            let host = MCPServerHost(
                vault: vault,
                socketPath: socketPath,
                expectedBridgeExecutablePath: bridgePath
            )
            createdHost = host
            self.mcpHost = host
            try await host.start()
            guard !Task.isCancelled && !shutdownStarted else {
                lockObserver.stop()
                approvalEventRelay.stop()
                if self.approvalEventRelay === approvalEventRelay {
                    self.approvalEventRelay = nil
                }
                coordinator.cancelAll()
                if self.mcpHost === host {
                    self.mcpHost = nil
                }
                await host.stop()
                return
            }

            let clipboardGuard = ClipboardGuard(clearAfterSeconds: options.clipboardTTLSeconds)
            let model = VaultAppModel(
                vault: vault,
                mcpHost: host,
                bridgePath: bridgePath,
                clipboardGuard: clipboardGuard,
                approvalCoordinator: coordinator,
                revealTTLSeconds: options.revealTTLSeconds
            )
            createdModel = model
            await model.refreshFromVault()
            guard !Task.isCancelled && !shutdownStarted else {
                lockObserver.stop()
                approvalEventRelay.stop()
                if self.approvalEventRelay === approvalEventRelay {
                    self.approvalEventRelay = nil
                }
                coordinator.cancelAll()
                model.stopObserving()
                if self.mcpHost === host {
                    self.mcpHost = nil
                }
                await host.stop()
                return
            }

            if let driverPathRaw = options.testDriverSocketPath {
                let driverSocketPath = try AbsoluteFilePath(driverPathRaw)
                let server = TestDriverServer(
                    socketPath: driverSocketPath,
                    mcpSocketPath: socketPath,
                    appModel: model,
                    hostDelegate: self
                )
                createdDriver = server
                try server.start()
                guard !Task.isCancelled && !shutdownStarted else {
                    server.stop()
                    lockObserver.stop()
                    approvalEventRelay.stop()
                    if self.approvalEventRelay === approvalEventRelay {
                        self.approvalEventRelay = nil
                    }
                    coordinator.cancelAll()
                    model.stopObserving()
                    if self.mcpHost === host {
                        self.mcpHost = nil
                    }
                    await host.stop()
                    return
                }
                self.testDriverServer = server
            }

            if let window = existingMainWindow() {
                model.attachMainWindow(window)
            }
            model.startObserving()
            self.appModel = model
        } catch {
            createdDriver?.stop()
            if self.testDriverServer === createdDriver {
                self.testDriverServer = nil
            }
            createdScreenLockObserver?.stop()
            if self.screenLockObserver === createdScreenLockObserver {
                self.screenLockObserver = nil
            }
            createdApprovalEventRelay?.stop()
            if self.approvalEventRelay === createdApprovalEventRelay {
                self.approvalEventRelay = nil
            }
            createdCoordinator?.cancelAll()
            if self.approvalCoordinator === createdCoordinator {
                self.approvalCoordinator = nil
            }
            createdModel?.stopObserving()
            if let host = createdHost {
                if self.mcpHost === host {
                    self.mcpHost = nil
                }
                await host.stop()
            }
            guard !Task.isCancelled && !shutdownStarted else { return }

            if let vaultError = error as? VaultError {
                startupError = VaultAppModel.formatError(vaultError)
            } else if let validationError = error as? ValidationError {
                startupError = VaultAppModel.formatValidationError(validationError)
            } else {
                startupError = error.localizedDescription
            }
        }
    }

    private func activateExistingInstanceIfNeeded() {
        guard !options.background,
              let bundleID = Bundle.main.bundleIdentifier
        else {
            return
        }
        let currentPID = getpid()
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: bundleID) where app.processIdentifier != currentPID {
            app.activate(options: [])
            break
        }
    }

    private static func resolveBridgePath() throws -> AbsoluteFilePath {
        if Bundle.main.bundleURL.pathExtension == "app" {
            return try VaultPaths.bundledBridgePath(bundle: .main)
        }
        let executableRaw = Bundle.main.executablePath ?? CommandLine.arguments[0]
        let selfURL = URL(fileURLWithPath: executableRaw)
            .resolvingSymlinksInPath()
            .standardizedFileURL
        let sibling = selfURL.deletingLastPathComponent().appendingPathComponent("secret-vault-mcp")
        if FileManager.default.isExecutableFile(atPath: sibling.path) {
            return try AbsoluteFilePath(sibling.path)
        }
        return try AbsoluteFilePath("/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp")
    }
}

@MainActor
internal final class SecretVaultAppDelegate: NSObject, NSApplicationDelegate {
    weak var runtime: AppRuntime?
    private var signalSources: [DispatchSourceSignal] = []
    private var isTerminating = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        installTerminationSignals()

        if let runtime {
            if runtime.options.background && runtime.options.testDriverSocketPath == nil {
                NSApplication.shared.setActivationPolicy(.accessory)
            } else {
                NSApplication.shared.setActivationPolicy(.regular)
            }
            runtime.startIfNeeded()
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !isTerminating else {
            return .terminateLater
        }
        isTerminating = true
        guard let runtime else {
            return .terminateNow
        }
        let (host, guardToRelease, pendingBoot) = runtime.beginShutdown()
        guard host != nil || pendingBoot != nil else {
            guardToRelease?.release()
            return .terminateNow
        }
        // Detach off MainActor and reply via CFRunLoopPerformBlock (not DispatchQueue.main)
        // so termination never deadlocks when terminate(nil) is invoked from a main-queue block.
        Task.detached(priority: .userInitiated) {
            await pendingBoot?.value
            if let host {
                await host.stop()
            }
            guardToRelease?.release()
            AppRuntime.performOnMainRunLoop {
                NSApplication.shared.reply(toApplicationShouldTerminate: true)
            }
        }
        return .terminateLater
    }

    private func installTerminationSignals() {
        signalSources = Self.makeSignalSources()
    }

    private nonisolated static func makeSignalSources() -> [DispatchSourceSignal] {
        let signalQueue = DispatchQueue(label: "com.choguun.osx-secret-vault-mcp.app.signals")
        var sources: [DispatchSourceSignal] = []
        for sig in [SIGTERM, SIGINT] {
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: signalQueue)
            source.setEventHandler {
                AppRuntime.performOnMainRunLoop {
                    NSApplication.shared.terminate(nil)
                }
            }
            source.resume()
            sources.append(source)
        }
        return sources
    }
}

private struct WindowRegistrationHook: NSViewRepresentable {
    let onAttach: (NSWindow) -> Void

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async {
            if let window = view.window {
                onAttach(window)
            }
        }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async {
            if let window = nsView.window {
                onAttach(window)
            }
        }
    }
}

private struct MainWindowRootView: View {
    @Environment(\.openWindow) private var openWindow
    let runtime: AppRuntime

    var body: some View {
        Group {
            if let model = runtime.appModel {
                MainVaultWindowView(model: model)
            } else if let error = runtime.startupError {
                VStack(spacing: 14) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 38))
                        .foregroundStyle(.red)
                    Text("Failed to Start Secret Vault")
                        .font(.title3.bold())
                    Text(error)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 460)
                }
                .padding(32)
                .frame(minWidth: 640, minHeight: 420)
            } else {
                VStack(spacing: 12) {
                    ProgressView()
                    Text("Starting Secret Vault...")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(minWidth: 920, minHeight: 620)
            }
        }
        .background(
            WindowRegistrationHook { window in
                runtime.registerMainWindow(window)
            }
        )
        .onAppear {
            runtime.registerOpenWindowAction {
                openWindow(id: SecretVaultAppMain.mainWindowID)
            }
            runtime.startIfNeeded()
        }
    }
}

private struct MenuBarRootView: View {
    @Environment(\.openWindow) private var openWindow
    let runtime: AppRuntime

    var body: some View {
        Group {
            if let model = runtime.appModel {
                MenuBarPopoverView(model: model) {
                    runtime.registerOpenWindowAction {
                        openWindow(id: SecretVaultAppMain.mainWindowID)
                    }
                    runtime.openMainWindow()
                }
            } else if let error = runtime.startupError {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Secret Vault Failed to Start")
                        .font(.headline)
                    Text(error)
                        .font(.caption)
                        .foregroundStyle(.red)
                    Button("Quit") {
                        NSApplication.shared.terminate(nil)
                    }
                }
                .padding(14)
                .frame(width: 320)
            } else {
                VStack(spacing: 8) {
                    ProgressView()
                    Text("Starting Secret Vault...")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(20)
                .frame(width: 240)
            }
        }
        .onAppear {
            runtime.registerOpenWindowAction {
                openWindow(id: SecretVaultAppMain.mainWindowID)
            }
            runtime.startIfNeeded()
        }
    }
}

@main
struct SecretVaultAppMain: App {
    static let mainWindowID = "vault"

    @NSApplicationDelegateAdaptor(SecretVaultAppDelegate.self) private var appDelegate
    private let runtime: AppRuntime

    init() {
        let options = LaunchOptions.parse()
        let runtime = AppRuntime(options: options)
        self.runtime = runtime
        appDelegate.runtime = runtime
    }

    var body: some Scene {
        Window("Secret Vault", id: Self.mainWindowID) {
            MainWindowRootView(runtime: runtime)
        }
        .defaultSize(width: 1060, height: 700)
        .defaultLaunchBehavior(
            (runtime.options.background && runtime.options.testDriverSocketPath == nil)
                ? .suppressed
                : .presented
        )

        MenuBarExtra("Secret Vault", systemImage: "key.shield.fill") {
            MenuBarRootView(runtime: runtime)
        }
        .menuBarExtraStyle(.window)
    }
}
