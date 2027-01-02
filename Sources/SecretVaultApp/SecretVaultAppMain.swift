import AppKit
import Darwin
import Dispatch
import Foundation
import Observation
import os
import SwiftUI
import VaultCore
import VaultDomain
import VaultMCP

internal struct LaunchOptions: Equatable, Sendable {
    static let defaultApprovalTimeoutSeconds: TimeInterval = 60
#if DEBUG
    static let maxApprovalTimeoutSeconds: TimeInterval = 86_400
#endif

    var appSupportDirectory: URL?
    var keychainService: String?
    var socketPath: String?
    var background: Bool = false
    var revealTTLSeconds: TimeInterval = VaultAppModel.defaultRevealTTLSeconds
    var clipboardTTLSeconds: TimeInterval = ClipboardGuard.defaultClearAfterSeconds
#if DEBUG
    var testDriverSocketPath: String?
    var simulateTouchID: Bool = false
    var approvalTimeoutSeconds: TimeInterval = LaunchOptions.defaultApprovalTimeoutSeconds
#endif

    var isTestDriverActive: Bool {
#if DEBUG
        testDriverSocketPath != nil
#else
        false
#endif
    }

    var effectiveBiometricEnabled: Bool {
#if DEBUG
        !(testDriverSocketPath != nil && simulateTouchID)
#else
        true
#endif
    }

    var effectiveApprovalTimeoutSeconds: TimeInterval {
#if DEBUG
        guard testDriverSocketPath != nil else {
            return Self.defaultApprovalTimeoutSeconds
        }
        guard approvalTimeoutSeconds.isFinite, approvalTimeoutSeconds > 0 else {
            return Self.defaultApprovalTimeoutSeconds
        }
        return min(approvalTimeoutSeconds, Self.maxApprovalTimeoutSeconds)
#else
        Self.defaultApprovalTimeoutSeconds
#endif
    }

    static func isLaunchedAsLoginItem(
        event: NSAppleEventDescriptor? = NSAppleEventManager.shared().currentAppleEvent
    ) -> Bool {
        guard let event,
              event.eventClass == AEEventClass(kCoreEventClass),
              event.eventID == AEEventID(kAEOpenApplication)
        else {
            return false
        }
        return event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue
            == DescType(keyAELaunchedAsLogInItem)
    }

    static func parse(
        arguments: [String] = Array(CommandLine.arguments.dropFirst()),
        environment: [String: String] = ProcessInfo.processInfo.environment,
        launchedAsLoginItem: Bool = LaunchOptions.isLaunchedAsLoginItem()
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
        if environment["SECRET_VAULT_BACKGROUND"] == "1" || launchedAsLoginItem {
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
#if DEBUG
            case "--test-driver-socket":
                if index + 1 < arguments.count {
                    options.testDriverSocketPath = arguments[index + 1]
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
#endif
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

internal final class ReopenNotificationObserver: NSObject, @unchecked Sendable {
    private let center: DistributedNotificationCenter
    private let onReopen: @Sendable () -> Void
    private let lock = NSLock()
    private var stopped = false

    init(
        center: DistributedNotificationCenter = .default(),
        name: Notification.Name,
        object: String,
        onReopen: @escaping @Sendable () -> Void
    ) {
        self.center = center
        self.onReopen = onReopen
        super.init()
        center.addObserver(
            self,
            selector: #selector(handleNotification(_:)),
            name: name,
            object: object,
            suspensionBehavior: .deliverImmediately
        )
    }

    @objc private func handleNotification(_ notification: Notification) {
        lock.lock()
        let isStopped = stopped
        lock.unlock()
        guard !isStopped else { return }
        onReopen()
    }

    func stop() {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        lock.unlock()
        center.removeObserver(self)
    }

    deinit {
        stop()
    }
}

@MainActor
@Observable
internal final class AppRuntime {
    static let reopenWindowNotificationName = Notification.Name("com.choguun.osx-secret-vault-mcp.reopenWindow")
    private static let startupLogger = Logger(
        subsystem: "com.choguun.osx-secret-vault-mcp",
        category: "startup"
    )

    let options: LaunchOptions
    private(set) var appModel: VaultAppModel?
    private(set) var startupError: String?
    private(set) var launchedAsLoginItem = false

    var effectiveBackground: Bool {
        options.background || launchedAsLoginItem
    }

    private var instanceGuard: SingleInstanceGuard?
    private var reopenObserver: ReopenNotificationObserver?
    private var vault: Vault?
    private var approvalCoordinator: ApprovalCoordinator?
    private var approvalEventRelay: ApprovalEventRelay?
    private var screenLockObserver: ScreenLockObserver?
    private var mcpHost: MCPServerHost?
#if DEBUG
    private var testDriverServer: TestDriverServer?
#endif
    private var bootTask: Task<Void, Never>?
    private var bootStarted = false
    private var shutdownStarted = false
    private var pendingOpenMainWindow = false
    private var explicitWindowOpenRequested = false

    private weak var mainWindow: NSWindow?
    private var fallbackWindow: NSWindow?
    private var openSwiftUIWindow: (() -> Void)?

    init(options: LaunchOptions) {
        self.options = options
    }

    func markLaunchedAsLoginItem() {
        launchedAsLoginItem = true
    }

    func suppressAutoOpenedMainWindowIfNeeded() {
        guard !explicitWindowOpenRequested,
              approvalCoordinator?.activePrompt == nil
        else {
            return
        }
        if let window = existingMainWindow(), window.isVisible {
            window.orderOut(nil)
        }
    }

    func retryBoot() {
        guard !shutdownStarted && bootTask == nil && appModel == nil else { return }
        bootStarted = false
        startupError = nil
        startIfNeeded()
    }

    func openAppSupportFolder() {
        let targetURL = resolvedAppSupportDirectoryURL()
        if FileManager.default.fileExists(atPath: targetURL.path) {
            NSWorkspace.shared.open(targetURL)
        } else {
            let parentURL = targetURL.deletingLastPathComponent()
            if FileManager.default.fileExists(atPath: parentURL.path) {
                NSWorkspace.shared.open(parentURL)
            } else {
                NSWorkspace.shared.open(targetURL)
            }
        }
    }

    func resolvedAppSupportDirectoryURL() -> URL {
        if let resolved = try? VaultPaths.resolve(
            appSupportDirectory: options.appSupportDirectory,
            prepareDirectories: false
        ) {
            return resolved.appSupportDirectory
        }
        return (options.appSupportDirectory ?? VaultPaths.defaultAppSupportDirectory()).standardizedFileURL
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

#if DEBUG
        testDriverServer?.stop()
        testDriverServer = nil
#endif

        reopenObserver?.stop()
        reopenObserver = nil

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
        guard !shutdownStarted else { return }
        explicitWindowOpenRequested = true
        if NSApplication.shared.activationPolicy() != .regular {
            NSApplication.shared.setActivationPolicy(.regular)
        }
        if let window = existingMainWindow() {
            if window.isMiniaturized {
                window.deminiaturize(nil)
            }
            window.makeKeyAndOrderFront(nil)
            NSApplication.shared.activate(ignoringOtherApps: true)
            return
        }
        if let openSwiftUIWindow {
            openSwiftUIWindow()
            if let window = existingMainWindow() {
                if window.isMiniaturized {
                    window.deminiaturize(nil)
                }
                window.makeKeyAndOrderFront(nil)
            }
            NSApplication.shared.activate(ignoringOtherApps: true)
            return
        }
        if let window = ensureMainWindow() {
            window.makeKeyAndOrderFront(nil)
            NSApplication.shared.activate(ignoringOtherApps: true)
        } else {
            pendingOpenMainWindow = true
        }
    }

    @discardableResult
    func ensureMainWindow() -> NSWindow? {
        if let existing = existingMainWindow() {
            if existing.isMiniaturized {
                existing.deminiaturize(nil)
            }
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
        let hostingView: NSView
        if let model = appModel {
            hostingView = NSHostingView(rootView: MainVaultWindowView(model: model))
        } else if startupError != nil {
            hostingView = NSHostingView(rootView: MainWindowRootView(runtime: self))
        } else {
            return nil
        }
        let window = NSWindow(
            contentRect: NSRect(x: 120, y: 120, width: 1060, height: 700),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Secret Vault"
        window.isReleasedWhenClosed = false
        window.contentView = hostingView
        if !options.isTestDriverActive {
            window.center()
        }
        window.orderFrontRegardless()
        fallbackWindow = window
        mainWindow = window
        appModel?.attachMainWindow(window)
        return window
    }

    private func presentWindowForApproval() {
        if options.isTestDriverActive {
            _ = ensureMainWindow()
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

        var createdGuard: SingleInstanceGuard?
        var createdReopenObserver: ReopenNotificationObserver?
        var createdHost: MCPServerHost?
        var createdModel: VaultAppModel?
#if DEBUG
        var createdDriver: TestDriverServer?
#endif
        var createdCoordinator: ApprovalCoordinator?
        var createdApprovalEventRelay: ApprovalEventRelay?
        var createdScreenLockObserver: ScreenLockObserver?

        do {
            let paths = try VaultPaths.resolve(
                appSupportDirectory: options.appSupportDirectory,
                prepareDirectories: true
            )

            guard let acquiredGuard = try SingleInstanceGuard.acquire(paths: paths) else {
                if !effectiveBackground {
                    DistributedNotificationCenter.default().postNotificationName(
                        Self.reopenWindowNotificationName,
                        object: paths.appSupportDirectory.path,
                        userInfo: nil,
                        deliverImmediately: true
                    )
                    activateExistingInstanceIfNeeded()
                }
                Darwin.exit(0)
            }
            createdGuard = acquiredGuard
            self.instanceGuard = acquiredGuard

            let reopenObserver = ReopenNotificationObserver(
                name: Self.reopenWindowNotificationName,
                object: paths.appSupportDirectory.path
            ) { [weak self] in
                AppRuntime.performOnMainRunLoop {
                    self?.openMainWindow()
                }
            }
            createdReopenObserver = reopenObserver
            self.reopenObserver = reopenObserver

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

            let lockObserver = vault.makeScreenLockObserver(
                observeDistributedScreenLock: true,
                onLock: { [weak self] in
                    AppRuntime.performOnMainRunLoop {
                        self?.appModel?.clipboardGuard.clearNowIfOwned()
                        self?.appModel?.hideRevealedSecret()
                    }
                }
            )
            lockObserver.observe(
                center: NSWorkspace.shared.notificationCenter,
                notificationNames: [
                    NSWorkspace.screensDidSleepNotification,
                    NSWorkspace.willSleepNotification,
                    NSWorkspace.sessionDidResignActiveNotification,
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

#if DEBUG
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
#endif

            if let window = existingMainWindow() {
                model.attachMainWindow(window)
            }
            model.startObserving()
            self.appModel = model
            if pendingOpenMainWindow {
                pendingOpenMainWindow = false
                openMainWindow()
            }
        } catch {
#if DEBUG
            createdDriver?.stop()
            if self.testDriverServer === createdDriver {
                self.testDriverServer = nil
            }
#endif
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
            createdReopenObserver?.stop()
            if self.reopenObserver === createdReopenObserver {
                self.reopenObserver = nil
            }
            if let acquiredGuard = createdGuard {
                if self.instanceGuard === acquiredGuard {
                    self.instanceGuard = nil
                }
                acquiredGuard.release()
            } else if let existingGuard = self.instanceGuard {
                self.instanceGuard = nil
                existingGuard.release()
            }
            self.vault = nil
            guard !Task.isCancelled && !shutdownStarted else { return }

            let formattedError: String
            if let vaultError = error as? VaultError {
                formattedError = VaultAppModel.formatError(vaultError)
            } else if let validationError = error as? ValidationError {
                formattedError = VaultAppModel.formatValidationError(validationError)
            } else {
                formattedError = error.localizedDescription
            }
            startupError = formattedError
            Self.startupLogger.error("Secret Vault startup failed: \(formattedError, privacy: .public)")
            fputs("SecretVault startup failed: \(formattedError)\n", stderr)
            if pendingOpenMainWindow {
                pendingOpenMainWindow = false
                openMainWindow()
            }
        }
    }

    private func activateExistingInstanceIfNeeded() {
        guard !effectiveBackground,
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

#if DEBUG
extension AppRuntime: TestDriverHostDelegate {
    func driverMainWindowIsVisible() -> Bool {
        if let window = existingMainWindow() {
            return window.isVisible
        }
        return false
    }

    func driverEnsureMainWindow() -> NSWindow? {
        ensureMainWindow()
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
}
#endif

@MainActor
internal final class SecretVaultAppDelegate: NSObject, NSApplicationDelegate {
    weak var runtime: AppRuntime?
    private var signalSources: [DispatchSourceSignal] = []
    private var isTerminating = false

    func applicationWillFinishLaunching(_ notification: Notification) {
        if let runtime, LaunchOptions.isLaunchedAsLoginItem() {
            runtime.markLaunchedAsLoginItem()
            if !runtime.options.isTestDriverActive {
                NSApplication.shared.setActivationPolicy(.accessory)
            }
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        installTerminationSignals()

        if let runtime {
            if LaunchOptions.isLaunchedAsLoginItem() {
                runtime.markLaunchedAsLoginItem()
            }
            if runtime.effectiveBackground && !runtime.options.isTestDriverActive {
                NSApplication.shared.setActivationPolicy(.accessory)
                runtime.suppressAutoOpenedMainWindowIfNeeded()
            } else {
                NSApplication.shared.setActivationPolicy(.regular)
            }
            runtime.startIfNeeded()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        runtime?.openMainWindow()
        return true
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
                    HStack(spacing: 12) {
                        Button("Retry Startup") {
                            runtime.retryBoot()
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Open Data Folder") {
                            runtime.openAppSupportFolder()
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(.top, 4)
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
                    HStack(spacing: 8) {
                        Button("Retry Startup") {
                            runtime.retryBoot()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        Button("Open Data Folder") {
                            runtime.openAppSupportFolder()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        Spacer()
                        Button("Quit") {
                            NSApplication.shared.terminate(nil)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                .padding(14)
                .frame(width: 340)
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

private struct MenuBarLabelView: View {
    let runtime: AppRuntime

    var body: some View {
        Label(
            "Secret Vault",
            systemImage: runtime.startupError != nil
                ? "exclamationmark.triangle.fill"
                : "key.shield.fill"
        )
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
            (runtime.effectiveBackground && !runtime.options.isTestDriverActive)
                ? .suppressed
                : .presented
        )
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Secret Pool...") {
                    guard let model = runtime.appModel, !model.isModalOrApprovalActive else { return }
                    runtime.openMainWindow()
                    model.isPresentingCreatePool = true
                }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(runtime.appModel == nil || runtime.appModel?.isModalOrApprovalActive == true)

                Divider()

                Button("Export Encrypted Backup...") {
                    guard let model = runtime.appModel, !model.isBusy, !model.isModalOrApprovalActive else { return }
                    runtime.openMainWindow()
                    model.activeBackupSheet = .export
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])
                .disabled(
                    runtime.appModel == nil
                        || runtime.appModel?.isBusy == true
                        || runtime.appModel?.isModalOrApprovalActive == true
                )
            }

            CommandGroup(after: .toolbar) {
                Button("Refresh Vault") {
                    guard let model = runtime.appModel, !model.isBusy else { return }
                    Task {
                        await model.refreshFromVault()
                    }
                }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(runtime.appModel == nil || runtime.appModel?.isBusy == true)

                Divider()

                Button("Audit Log") {
                    guard let model = runtime.appModel, !model.isModalOrApprovalActive else { return }
                    runtime.openMainWindow()
                    model.selectedSection = .auditLog
                }
                .keyboardShortcut("a", modifiers: [.command, .shift])
                .disabled(runtime.appModel == nil || runtime.appModel?.isModalOrApprovalActive == true)

                Button("MCP Setup") {
                    guard let model = runtime.appModel, !model.isModalOrApprovalActive else { return }
                    runtime.openMainWindow()
                    model.selectedSection = .mcpSetup
                }
                .keyboardShortcut("m", modifiers: [.command, .shift])
                .disabled(runtime.appModel == nil || runtime.appModel?.isModalOrApprovalActive == true)
            }

            CommandGroup(after: .windowList) {
                Button("Show Vault Window") {
                    runtime.openMainWindow()
                }
                .keyboardShortcut("0", modifiers: .command)
            }
        }

        MenuBarExtra {
            MenuBarRootView(runtime: runtime)
        } label: {
            MenuBarLabelView(runtime: runtime)
        }
        .menuBarExtraStyle(.window)
    }
}
