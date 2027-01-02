#if DEBUG
import AppKit
import Darwin
import Dispatch
import Foundation
import SwiftUI
import VaultCore
import VaultDomain
import VaultMCP

@MainActor
internal protocol TestDriverHostDelegate: AnyObject {
    func driverMainWindowIsVisible() -> Bool
    func driverEnsureMainWindow() -> NSWindow?
    func driverOpenMainWindow()
    func driverRequestQuit()
    func driverTriggerScreenLock() async
}

internal extension TestDriverHostDelegate {
    func driverTriggerScreenLock() async {}
}

internal enum TestDriverServerError: Error, CustomStringConvertible {
    case socketPathTooLong(Int)
    case insecureDirectory(String)
    case bindFailed(String)
    case listenFailed(String)

    var description: String {
        switch self {
        case .socketPathTooLong(let count):
            return "Test driver socket path exceeds \(VaultPaths.maxSocketPathUTF8Bytes) UTF-8 bytes (\(count))"
        case .insecureDirectory(let message):
            return message
        case .bindFailed(let message):
            return message
        case .listenFailed(let message):
            return message
        }
    }
}

internal final class TestDriverServer: @unchecked Sendable {
    private static let maxRequestLineBytes = 1024 * 1024
    private static let maxConcurrentConnections = 8

    private struct SocketInode {
        let dev: dev_t
        let ino: ino_t
    }

    private let socketPath: AbsoluteFilePath
    private let mcpSocketPath: AbsoluteFilePath
    private let appModel: VaultAppModel
    private weak var hostDelegate: (any TestDriverHostDelegate)?

    private let acceptQueue = DispatchQueue(label: "com.choguun.osx-secret-vault-mcp.test-driver.accept")
    private let stateLock = NSLock()
    private var acceptSource: DispatchSourceRead?
    private var listenFD: Int32 = -1
    private var ownedInode: SocketInode?
    private var activeConnections = 0
    private var stopped = false

    init(
        socketPath: AbsoluteFilePath,
        mcpSocketPath: AbsoluteFilePath,
        appModel: VaultAppModel,
        hostDelegate: any TestDriverHostDelegate
    ) {
        self.socketPath = socketPath
        self.mcpSocketPath = mcpSocketPath
        self.appModel = appModel
        self.hostDelegate = hostDelegate
    }

    deinit {
        stop()
    }

    func start() throws {
        let byteCount = socketPath.rawValue.utf8.count
        guard byteCount <= VaultPaths.maxSocketPathUTF8Bytes else {
            throw TestDriverServerError.socketPathTooLong(byteCount)
        }

        try Self.ensureSecureParentDirectory(for: socketPath)
        try Self.cleanStaleSocketIfPresent(at: socketPath)
        let bound = try Self.bindAndListen(at: socketPath)

        let source = DispatchSource.makeReadSource(fileDescriptor: bound.fd, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            self?.drainAcceptQueue(listenFD: bound.fd)
        }
        source.setCancelHandler {
            Darwin.close(bound.fd)
        }

        stateLock.lock()
        self.listenFD = bound.fd
        self.ownedInode = bound.inode
        self.acceptSource = source
        self.stopped = false
        stateLock.unlock()

        source.resume()
    }

    func stop() {
        stateLock.lock()
        if stopped {
            stateLock.unlock()
            return
        }
        stopped = true
        let source = acceptSource
        acceptSource = nil
        listenFD = -1
        let inode = ownedInode
        ownedInode = nil
        stateLock.unlock()

        source?.cancel()
        if let inode {
            Self.unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
        }
    }

    private func drainAcceptQueue(listenFD: Int32) {
        while true {
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD < 0 {
                let err = errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK { return }
                return
            }

            _ = fcntl(clientFD, F_SETFD, FD_CLOEXEC)
            // BSD accept() inherits O_NONBLOCK from listenFD; clear it for blocking client I/O.
            let clientFlags = fcntl(clientFD, F_GETFL, 0)
            if clientFlags >= 0 && (clientFlags & O_NONBLOCK) != 0 {
                _ = fcntl(clientFD, F_SETFL, clientFlags & ~O_NONBLOCK)
            }
            var noSigPipe: Int32 = 1
            _ = setsockopt(
                clientFD,
                SOL_SOCKET,
                SO_NOSIGPIPE,
                &noSigPipe,
                socklen_t(MemoryLayout<Int32>.size)
            )

            guard Self.verifyPeerUID(socketFD: clientFD) else {
                Darwin.close(clientFD)
                continue
            }

            stateLock.lock()
            let canAccept = !stopped && activeConnections < Self.maxConcurrentConnections
            if canAccept {
                activeConnections += 1
            }
            stateLock.unlock()

            guard canAccept else {
                Darwin.close(clientFD)
                continue
            }

            Task.detached(priority: .userInitiated) { [weak self] in
                defer {
                    Darwin.close(clientFD)
                    self?.releaseConnectionSlot()
                }
                guard let self else { return }
                await self.serveClient(fd: clientFD)
            }
        }
    }

    private func releaseConnectionSlot() {
        stateLock.lock()
        if activeConnections > 0 {
            activeConnections -= 1
        }
        stateLock.unlock()
    }

    private func serveClient(fd: Int32) async {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)

        while true {
            if let newlineIndex = buffer.firstIndex(of: 0x0A) {
                let lineData = Data(buffer.prefix(upTo: newlineIndex))
                buffer.removeSubrange(...newlineIndex)

                if lineData.isEmpty {
                    continue
                }

                let (responsePayload, shouldQuit) = await handleRequestLine(lineData)
                Self.writeLine(responsePayload, to: fd)
                if shouldQuit {
                    Task { @MainActor [weak self] in
                        try? await Task.sleep(for: .milliseconds(25))
                        self?.hostDelegate?.driverRequestQuit()
                    }
                    return
                }
                continue
            }

            if buffer.count > Self.maxRequestLineBytes {
                let err = Self.encodeJSON(["ok": false, "error": "Request line exceeds 1 MiB limit"])
                Self.writeLine(err, to: fd)
                return
            }

            let n = chunk.withUnsafeMutableBytes { rawBuffer in
                Darwin.read(fd, rawBuffer.baseAddress, rawBuffer.count)
            }
            if n > 0 {
                buffer.append(contentsOf: chunk.prefix(n))
            } else if n == 0 {
                if !buffer.isEmpty {
                    let (responsePayload, shouldQuit) = await handleRequestLine(buffer)
                    Self.writeLine(responsePayload, to: fd)
                    if shouldQuit {
                        Task { @MainActor [weak self] in
                            try? await Task.sleep(for: .milliseconds(25))
                            self?.hostDelegate?.driverRequestQuit()
                        }
                    }
                }
                return
            } else {
                let err = errno
                if err == EINTR { continue }
                return
            }
        }
    }

    @MainActor
    private func handleRequestLine(_ data: Data) async -> (Data, Bool) {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return (Self.encodeJSON(["ok": false, "error": "Malformed JSON request"]), false)
        }
        let command = (object["cmd"] as? String) ?? (object["command"] as? String) ?? ""
        guard !command.isEmpty else {
            return (Self.encodeJSON(["ok": false, "error": "Missing 'cmd' field"]), false)
        }

        if command == "quit" {
            return (Self.encodeJSON(["ok": true]), true)
        }

        let responseDict = await executeOnMainActor(command: command, payload: object)
        return (Self.encodeJSON(responseDict), false)
    }

    @MainActor
    private func executeOnMainActor(command: String, payload: [String: Any]) async -> [String: Any] {
        switch command {
        case "ping":
            return [
                "ok": true,
                "mcp_socket": mcpSocketPath.rawValue,
                "window_visible": hostDelegate?.driverMainWindowIsVisible() ?? false,
                "pid": Int(getpid()),
            ]

        case "read_state":
            await appModel.refreshFromVault()
            return buildStateResponse()

        case "select_section":
            return await handleSelectSection(payload)

        case "submit_form":
            return await handleSubmitForm(payload)

        case "click_action":
            return await handleClickAction(payload)

        case "capture_window":
            guard let path = payload["path"] as? String, !path.isEmpty else {
                return ["ok": false, "error": "Missing 'path' for capture_window"]
            }
            return await captureMainWindow(to: path)

        case "capture_menubar":
            guard let path = payload["path"] as? String, !path.isEmpty else {
                return ["ok": false, "error": "Missing 'path' for capture_menubar"]
            }
            return await captureMenuBarPopover(to: path)

        case "resolve_approval":
            return await handleResolveApproval(payload)

        case "trigger_screen_lock":
            await hostDelegate?.driverTriggerScreenLock()
            return [
                "ok": true,
                "active_session_count": appModel.activeSessions.count,
                "has_active_approval": appModel.approvalCoordinator.activePrompt != nil,
            ]

        case "revoke_sessions":
            return await handleRevokeSessions(payload)

        case "cleanup_orphans":
            return await handleCleanupOrphans(payload)

        case "export_backup":
            return await handleExportBackup(payload)

        case "import_backup":
            return await handleImportBackup(payload)

        default:
            return ["ok": false, "error": "Unknown command '\(command)'"]
        }
    }

    @MainActor
    private func buildStateResponse() -> [String: Any] {
        let selectedSectionValue: String
        switch appModel.selectedSection {
        case .pool(let poolID):
            if let slug = appModel.snapshot.pool(id: poolID)?.slug.rawValue {
                selectedSectionValue = "pool:\(slug)"
            } else {
                selectedSectionValue = "none"
            }
        case .auditLog:
            selectedSectionValue = "audit"
        case .mcpSetup:
            selectedSectionValue = "mcp_setup"
        case nil:
            selectedSectionValue = "none"
        }

        let poolsPayload: [[String: Any]] = appModel.snapshot.pools.map { pool in
            let readiness = appModel.readiness(for: pool)
            let readinessName: String
            let activeKeyID: String?
            let activeHint: String?
            switch readiness {
            case .empty:
                readinessName = "empty"
                activeKeyID = nil
                activeHint = nil
            case .ready(let active, _, _):
                readinessName = "ready"
                activeKeyID = active.id.rawValue.uuidString
                activeHint = active.fingerprint.maskedDisplay
            case .allExhausted:
                readinessName = "all_exhausted"
                activeKeyID = nil
                activeHint = nil
            case .allUnavailable:
                readinessName = "all_unavailable"
                activeKeyID = nil
                activeHint = nil
            }

            let slotsPayload: [[String: Any]] = pool.slots.map { slot in
                let effective = appModel.effectiveAvailability(of: slot)
                let availabilityName: String
                switch effective {
                case .healthy: availabilityName = "healthy"
                case .coolingDown: availabilityName = "cooling_down"
                case .exhausted: availabilityName = "exhausted"
                case .disabled: availabilityName = "disabled"
                case .missingFromKeychain: availabilityName = "missing_from_keychain"
                }
                return [
                    "id": slot.id.rawValue.uuidString,
                    "label": slot.label,
                    "hint": slot.fingerprint.maskedDisplay,
                    "availability": availabilityName,
                    "is_active": slot.id.rawValue.uuidString == activeKeyID,
                    "quota_hit_count": slot.quotaHitCount,
                    "read_count": slot.readCount,
                ]
            }

            let envStatusesPayload: [[String: Any]] = pool.envSyncTargets.map { target in
                var entry: [String: Any] = [
                    "variable_name": target.variableName.rawValue,
                    "format": target.format.rawValue,
                ]
                switch target.lastSyncStatus {
                case .pending:
                    entry["status"] = "pending"
                    entry["failure_reason"] = NSNull()
                case .synced:
                    entry["status"] = "synced"
                    entry["failure_reason"] = NSNull()
                case .unchanged:
                    entry["status"] = "unchanged"
                    entry["failure_reason"] = NSNull()
                case .skippedAllExhausted:
                    entry["status"] = "skipped_all_exhausted"
                    entry["failure_reason"] = NSNull()
                case .failed(_, let reason):
                    entry["status"] = "failed"
                    entry["failure_reason"] = VaultAppModel.formatFailureReason(reason)
                }
                return entry
            }

            let breakerStatus = appModel.circuitBreakerStatus(for: pool)
            let breakerPayload: [String: Any]
            switch breakerStatus {
            case .disabled:
                breakerPayload = [
                    "enabled": false,
                    "status": "disabled",
                ]
            case .closed(let recentCount, let limit, let windowSeconds):
                breakerPayload = [
                    "enabled": true,
                    "status": "closed",
                    "recent_count": recentCount,
                    "max_rotations": limit,
                    "window_seconds": windowSeconds,
                ]
            case .open(let retryAfterSeconds, let limit, let windowSeconds):
                breakerPayload = [
                    "enabled": true,
                    "status": "open",
                    "retry_after_seconds": retryAfterSeconds,
                    "max_rotations": limit,
                    "window_seconds": windowSeconds,
                ]
            }

            return [
                "id": pool.id.rawValue.uuidString,
                "slug": pool.slug.rawValue,
                "display_name": pool.displayName,
                "access_policy": Self.policyTag(pool.accessPolicy),
                "cooldown_base_seconds": pool.cooldownPolicy.baseSeconds,
                "circuit_breaker": breakerPayload,
                "epoch": pool.epoch.rawValue,
                "readiness": readinessName,
                "active_key_id": activeKeyID ?? NSNull(),
                "active_hint": activeHint ?? NSNull(),
                "slot_count": pool.slots.count,
                "slots": slotsPayload,
                "env_statuses": envStatusesPayload,
            ]
        }

        let mcpStateName: String
        let mcpSocketValue: Any
        switch appModel.mcpStatus.state {
        case .stopped:
            mcpStateName = "stopped"
            mcpSocketValue = NSNull()
        case .starting:
            mcpStateName = "starting"
            mcpSocketValue = NSNull()
        case .running(let path):
            mcpStateName = "running"
            mcpSocketValue = path.rawValue
        case .failed:
            mcpStateName = "failed"
            mcpSocketValue = NSNull()
        }

        let peersPayload: [[String: Any]] = appModel.mcpStatus.connectedPeers.map { peer in
            [
                "pid": Int(peer.pid),
                "display_name": peer.displayName,
                "executable_path": peer.executablePath,
                "via_self_relay": peer.viaSelfRelay,
                "reported_client_name": peer.reportedClientName ?? NSNull(),
                "reported_client_version": peer.reportedClientVersion ?? NSNull(),
            ]
        }

        let auditPayload: [[String: Any]] = appModel.filteredAuditEvents.prefix(50).map { event in
            let callerLabel: String
            switch event.caller {
            case .humanApp:
                callerLabel = "human"
            case .mcpAgent(let peer):
                callerLabel = "mcp:\(peer.displayName):\(peer.pid)"
            }
            return [
                "action": event.action.rawValue,
                "outcome": event.outcome.rawValue,
                "pool_slug": event.poolSlug?.rawValue ?? NSNull(),
                "caller": callerLabel,
                "hint": event.keyFingerprint?.maskedDisplay ?? NSNull(),
                "detail": event.detail ?? NSNull(),
            ]
        }

        let auditPoolFilterSlug: Any = {
            guard let id = appModel.auditPoolFilter,
                  let pool = appModel.snapshot.pool(id: id)
            else {
                return NSNull()
            }
            return pool.slug.rawValue
        }()

        let currentSnippet = appModel.clientConfigSnippet(for: appModel.selectedSnippetClient)

        let activeApprovalPayload: Any = {
            guard let prompt = appModel.approvalCoordinator.activePrompt else {
                return NSNull()
            }
            return [
                "id": prompt.id.uuidString,
                "pool_slug": prompt.request.poolSlug.rawValue,
                "pool_display_name": prompt.request.poolDisplayName,
                "operation": prompt.request.operationDescription,
                "peer_display_name": prompt.request.peer.displayName,
                "peer_executable": prompt.request.peer.executablePath,
                "peer_pid": Int(prompt.request.peer.pid),
                "via_self_relay": prompt.request.peer.viaSelfRelay,
                "reported_client_name": prompt.request.peer.reportedClientName ?? NSNull(),
                "reported_key_hint": prompt.request.reportedKeyHint?.maskedDisplay ?? NSNull(),
                "exhaustion_reason": prompt.request.exhaustionReason?.rawValue ?? NSNull(),
                "allows_session": prompt.allowsSessionApproval,
                "queue_count": appModel.approvalCoordinator.queuedCount,
                "total_pending_count": appModel.approvalCoordinator.totalPendingCount,
            ] as [String: Any]
        }()

        let activeSessionsPayload: [[String: Any]] = appModel.activeSessions.map { session in
            [
                "id": session.id.rawValue.uuidString,
                "pool_slug": session.poolSlug.rawValue,
                "agent_display_name": session.agentDisplayName,
                "agent_executable": session.grantKey.executablePath,
                "pid": Int(session.grantKey.pid),
                "expires_at": session.expiresAt.ISO8601Format(),
            ]
        }

        let report = appModel.reconciliationReport
        let reconciliationPayload: [String: Any] = [
            "newly_missing_count": report.newlyMissingKeys.count,
            "restored_count": report.restoredKeys.count,
            "orphan_count": report.orphanedKeyIDs.count,
            "newly_missing_ids": report.newlyMissingKeys.map(\.rawValue.uuidString),
            "orphan_ids": report.orphanedKeyIDs.map(\.rawValue.uuidString),
        ]

        return [
            "ok": true,
            "selected_section": selectedSectionValue,
            "pools": poolsPayload,
            "mcp_state": mcpStateName,
            "mcp_socket": mcpSocketValue,
            "connected_peers": peersPayload,
            "active_approval": activeApprovalPayload,
            "active_sessions": activeSessionsPayload,
            "reconciliation": reconciliationPayload,
            "revealed_key_id": appModel.revealedSecret?.keyID.rawValue.uuidString ?? NSNull(),
            "revealed_pool_id": appModel.revealedSecret?.poolID.rawValue.uuidString ?? NSNull(),
            "is_secret_revealed": appModel.revealedSecret != nil,
            "is_cooldown_ticker_running": appModel.isCooldownTickerRunning,
            "audit_count": appModel.filteredAuditEvents.count,
            "total_audit_count": appModel.auditEvents.count,
            "audit_events": auditPayload,
            "audit_pool_filter": auditPoolFilterSlug,
            "selected_snippet_client": appModel.selectedSnippetClient.rawValue,
            "current_snippet": currentSnippet.content,
            "banner_error": appModel.bannerError ?? NSNull(),
            "status_message": appModel.statusMessage ?? NSNull(),
            "pasteboard_types": appModel.clipboardGuard.currentPasteboardTypes(),
            "pasteboard_has_value": appModel.clipboardGuard.hasPasteboardStringValue(),
        ]
    }

    @MainActor
    private func handleSelectSection(_ payload: [String: Any]) async -> [String: Any] {
        guard let section = payload["section"] as? String else {
            return ["ok": false, "error": "Missing 'section'"]
        }

        switch section {
        case "pool":
            guard let pool = resolvePool(from: payload, slugKey: "slug") else {
                return ["ok": false, "error": "Pool not found"]
            }
            appModel.selectedSection = .pool(pool.id)
            return ["ok": true, "selected_section": "pool:\(pool.slug.rawValue)"]

        case "audit":
            let resolvedPoolFilter: PoolID?
            if let filterSlug = payload["pool_slug"] as? String, !filterSlug.isEmpty {
                guard let slug = try? PoolSlug(filterSlug),
                      let pool = appModel.snapshot.pool(slug: slug)
                else {
                    return ["ok": false, "error": "Pool '\(filterSlug)' not found for audit filter"]
                }
                resolvedPoolFilter = pool.id
            } else {
                resolvedPoolFilter = nil
            }
            let resolvedActionFilter: AuditAction?
            if let actionRaw = payload["action"] as? String, !actionRaw.isEmpty {
                guard let parsedAction = AuditAction(rawValue: actionRaw) else {
                    return ["ok": false, "error": "Unknown audit action filter '\(actionRaw)'"]
                }
                resolvedActionFilter = parsedAction
            } else {
                resolvedActionFilter = nil
            }
            appModel.auditPoolFilter = resolvedPoolFilter
            appModel.auditActionFilter = resolvedActionFilter
            appModel.selectedSection = .auditLog
            await appModel.refreshAuditEvents()
            return ["ok": true, "selected_section": "audit", "audit_count": appModel.filteredAuditEvents.count]

        case "mcp_setup":
            if let clientRaw = payload["client"] as? String, !clientRaw.isEmpty {
                guard let client = MCPClientKind(rawValue: clientRaw) else {
                    return ["ok": false, "error": "Unknown MCP client '\(clientRaw)'"]
                }
                appModel.selectedSnippetClient = client
            }
            appModel.selectedSection = .mcpSetup
            return [
                "ok": true,
                "selected_section": "mcp_setup",
                "selected_snippet_client": appModel.selectedSnippetClient.rawValue,
            ]

        default:
            return ["ok": false, "error": "Unknown section '\(section)'"]
        }
    }

    @MainActor
    private func handleSubmitForm(_ payload: [String: Any]) async -> [String: Any] {
        guard let form = payload["form"] as? String else {
            return ["ok": false, "error": "Missing 'form'"]
        }

        switch form {
        case "create_pool":
            guard let slugRaw = payload["slug"] as? String,
                  let displayName = payload["display_name"] as? String
            else {
                return ["ok": false, "error": "create_pool requires 'slug' and 'display_name'"]
            }
            let note = (payload["note"] as? String) ?? ""
            let policyRaw = (payload["policy"] as? String) ?? "auto_approve"
            let sessionSeconds = (payload["session_seconds"] as? Int) ?? SessionDuration.fifteenMinutes.seconds
            let cooldownSeconds: Int
            if let secs = payload["cooldown_seconds"] as? Int {
                cooldownSeconds = secs
            } else if let mins = payload["cooldown_minutes"] as? Int {
                cooldownSeconds = mins * 60
            } else {
                cooldownSeconds = CooldownDuration.oneHour.seconds
            }

            let slug: PoolSlug
            let policy: MCPAccessPolicy
            let cooldownPolicy: CooldownPolicy
            let circuitBreaker: RotationCircuitBreakerPolicy?
            do {
                slug = try PoolSlug(slugRaw)
                policy = try Self.parsePolicy(policyRaw, sessionSeconds: sessionSeconds)
                let duration = try CooldownDuration(seconds: cooldownSeconds)
                cooldownPolicy = CooldownPolicy(baseCooldown: duration)
                if let maxRotations = payload["circuit_breaker_max_rotations"] as? Int {
                    let windowSeconds = (payload["circuit_breaker_window_seconds"] as? Int) ?? 60
                    circuitBreaker = try RotationCircuitBreakerPolicy(
                        maxRotations: maxRotations,
                        windowSeconds: windowSeconds
                    )
                } else {
                    circuitBreaker = nil
                }
            } catch let error as ValidationError {
                return ["ok": false, "error": VaultAppModel.formatValidationError(error)]
            } catch {
                return ["ok": false, "error": error.localizedDescription]
            }

            var createdPool: SecretPool?
            let ok = await appModel.run { vault in
                createdPool = try await vault.createPool(
                    CreatePoolInput(
                        slug: slug,
                        displayName: displayName,
                        note: note,
                        accessPolicy: policy,
                        cooldownPolicy: cooldownPolicy,
                        circuitBreaker: circuitBreaker
                    )
                )
            }
            guard ok, let createdPool else {
                return ["ok": false, "error": appModel.bannerError ?? "Failed to create pool"]
            }
            appModel.selectedSection = .pool(createdPool.id)
            return [
                "ok": true,
                "pool_id": createdPool.id.rawValue.uuidString,
                "slug": createdPool.slug.rawValue,
            ]

        case "add_key":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug") else {
                return ["ok": false, "error": "Pool not found for add_key"]
            }
            guard let label = payload["label"] as? String,
                  let secretText = payload["secret"] as? String
            else {
                return ["ok": false, "error": "add_key requires 'label' and 'secret'"]
            }

            let material: SecretMaterial
            do {
                material = try SecretMaterial(secretText)
            } catch {
                return ["ok": false, "error": VaultAppModel.formatValidationError(error)]
            }

            var addedSlot: KeySlot?
            let ok = await appModel.run { vault in
                addedSlot = try await vault.addKey(
                    poolID: pool.id,
                    label: label,
                    secret: material
                )
            }
            guard ok, let addedSlot else {
                return ["ok": false, "error": appModel.bannerError ?? "Failed to add key"]
            }
            let activeID = appModel.snapshot.pool(id: pool.id)?.activeKeyID?.rawValue.uuidString
            return [
                "ok": true,
                "key_id": addedSlot.id.rawValue.uuidString,
                "hint": addedSlot.fingerprint.maskedDisplay,
                "active_key_id": activeID ?? NSNull(),
            ]

        case "add_env_target":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug") else {
                return ["ok": false, "error": "Pool not found for add_env_target"]
            }
            guard let filePathRaw = payload["file_path"] as? String,
                  let varNameRaw = payload["variable_name"] as? String
            else {
                return ["ok": false, "error": "add_env_target requires 'file_path' and 'variable_name'"]
            }
            let formatRaw = (payload["format"] as? String) ?? "dotenv"
            let format: EnvFileFormat
            switch formatRaw {
            case "dotenv", ".env":
                format = .dotenv
            case "shell_export", "shellExport", "export":
                format = .shellExport
            default:
                return ["ok": false, "error": "Unsupported env target format '\(formatRaw)'"]
            }

            let target: EnvSyncTarget
            do {
                target = EnvSyncTarget(
                    filePath: try AbsoluteFilePath(filePathRaw),
                    variableName: try EnvVarName(varNameRaw),
                    format: format
                )
            } catch {
                return ["ok": false, "error": VaultAppModel.formatValidationError(error)]
            }

            let ok = await appModel.run { vault in
                guard let latest = await vault.snapshot().pool(id: pool.id) else {
                    throw VaultError.poolIDNotFound(pool.id)
                }
                let updatedTargets = latest.envSyncTargets + [target]
                _ = try await vault.updatePool(
                    id: latest.id,
                    UpdatePoolInput(
                        slug: latest.slug,
                        displayName: latest.displayName,
                        note: latest.note,
                        accessPolicy: latest.accessPolicy,
                        cooldownPolicy: latest.cooldownPolicy,
                        circuitBreaker: latest.circuitBreaker,
                        envSyncTargets: updatedTargets
                    )
                )
            }
            guard ok else {
                return ["ok": false, "error": appModel.bannerError ?? "Failed to add env sync target"]
            }
            return ["ok": true, "target_id": target.id.uuidString]

        default:
            return ["ok": false, "error": "Unknown form '\(form)'"]
        }
    }

    @MainActor
    private func handleClickAction(_ payload: [String: Any]) async -> [String: Any] {
        guard let action = payload["action"] as? String else {
            return ["ok": false, "error": "Missing 'action'"]
        }

        switch action {
        case "open_window":
            hostDelegate?.driverOpenMainWindow()
            return ["ok": true, "window_visible": hostDelegate?.driverMainWindowIsVisible() ?? false]

        case "hide_reveal":
            appModel.hideRevealedSecret()
            return ["ok": true, "is_secret_revealed": false]

        case "refresh_audit":
            await appModel.refreshAuditEvents()
            return ["ok": true, "audit_count": appModel.filteredAuditEvents.count]

        case "copy_snippet":
            appModel.copyConfigSnippet(for: appModel.selectedSnippetClient)
            return ["ok": true]

        case "manual_rotate":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug") else {
                return ["ok": false, "error": "Pool not found"]
            }
            let targetKeyID: KeyID? = (payload["target_key_id"] as? String)
                .flatMap(UUID.init(uuidString:))
                .map { KeyID($0) }
            let ok = await appModel.run { vault in
                _ = try await vault.manualRotate(poolID: pool.id, targetKeyID: targetKeyID)
            }
            guard ok else {
                return ["ok": false, "error": appModel.bannerError ?? "Rotate failed"]
            }
            let updatedActive = appModel.snapshot.pool(id: pool.id)?.activeKeyID?.rawValue.uuidString
            return ["ok": true, "active_key_id": updatedActive ?? NSNull()]

        case "reveal_key":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug"),
                  let keyID = resolveKeyID(in: pool, from: payload)
            else {
                return ["ok": false, "error": "Pool or key not found"]
            }
            await appModel.revealSecretTemporarily(poolID: pool.id, keyID: keyID)
            guard let revealed = appModel.revealedSecret else {
                return ["ok": false, "error": appModel.bannerError ?? "Failed to reveal key"]
            }
            return [
                "ok": true,
                "revealed_key_id": revealed.keyID.rawValue.uuidString,
                "is_secret_revealed": true,
            ]

        case "copy_key":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug"),
                  let keyID = resolveKeyID(in: pool, from: payload)
            else {
                return ["ok": false, "error": "Pool or key not found"]
            }
            await appModel.copySecret(poolID: pool.id, keyID: keyID)
            if let error = appModel.bannerError {
                return ["ok": false, "error": error]
            }
            return [
                "ok": true,
                "pasteboard_types": appModel.clipboardGuard.currentPasteboardTypes(),
                "pasteboard_has_value": appModel.clipboardGuard.hasPasteboardStringValue(),
            ]

        case "reset_cooldown":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug"),
                  let keyID = resolveKeyID(in: pool, from: payload)
            else {
                return ["ok": false, "error": "Pool or key not found"]
            }
            let ok = await appModel.run { vault in
                _ = try await vault.resetCooldown(poolID: pool.id, keyID: keyID)
            }
            return ok ? ["ok": true] : ["ok": false, "error": appModel.bannerError ?? "Reset cooldown failed"]

        case "reset_circuit_breaker":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug") else {
                return ["ok": false, "error": "Pool not found"]
            }
            let ok = await appModel.run { vault in
                _ = try await vault.resetCircuitBreaker(poolID: pool.id)
            }
            return ok ? ["ok": true] : ["ok": false, "error": appModel.bannerError ?? "Reset circuit breaker failed"]

        case "retry_env_sync":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug") else {
                return ["ok": false, "error": "Pool not found"]
            }
            let ok = await appModel.run { vault in
                _ = try await vault.retryEnvSync(poolID: pool.id)
            }
            return ok ? ["ok": true] : ["ok": false, "error": appModel.bannerError ?? "Retry env sync failed"]

        case "set_key_disabled":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug"),
                  let keyID = resolveKeyID(in: pool, from: payload),
                  let disabled = payload["disabled"] as? Bool
            else {
                return ["ok": false, "error": "set_key_disabled requires pool, key, and boolean 'disabled'"]
            }
            let ok = await appModel.run { vault in
                _ = try await vault.setKeyDisabled(poolID: pool.id, keyID: keyID, disabled: disabled)
            }
            return ok ? ["ok": true] : ["ok": false, "error": appModel.bannerError ?? "Disable toggle failed"]

        case "delete_key":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug"),
                  let keyID = resolveKeyID(in: pool, from: payload)
            else {
                return ["ok": false, "error": "Pool or key not found"]
            }
            let ok = await appModel.run { vault in
                try await vault.deleteKey(poolID: pool.id, keyID: keyID)
            }
            return ok ? ["ok": true] : ["ok": false, "error": appModel.bannerError ?? "Delete key failed"]

        case "delete_pool":
            guard let pool = resolvePool(from: payload, slugKey: "pool_slug") else {
                return ["ok": false, "error": "Pool not found"]
            }
            let ok = await appModel.run { vault in
                try await vault.deletePool(id: pool.id)
            }
            return ok ? ["ok": true] : ["ok": false, "error": appModel.bannerError ?? "Delete pool failed"]

        default:
            return ["ok": false, "error": "Unknown action '\(action)'"]
        }
    }

    @MainActor
    private func handleResolveApproval(_ payload: [String: Any]) async -> [String: Any] {
        guard let decisionRaw = payload["decision"] as? String else {
            return ["ok": false, "error": "Missing 'decision' for resolve_approval"]
        }

        let requestedPromptID: UUID?
        if let rawPromptID = payload["prompt_id"], !(rawPromptID is NSNull) {
            guard let promptIDString = rawPromptID as? String,
                  let parsedID = UUID(uuidString: promptIDString)
            else {
                return ["ok": false, "error": "Invalid 'prompt_id' for resolve_approval"]
            }
            requestedPromptID = parsedID
        } else {
            requestedPromptID = nil
        }

        guard let active = appModel.approvalCoordinator.activePrompt else {
            return ["ok": false, "error": "No active approval prompt"]
        }

        let decision: ApprovalConfirmationDecision
        switch decisionRaw {
        case "deny":
            decision = .deny(.userRejected)
        case "approve_once":
            decision = .approveOnce
        case "approve_session":
            if (requestedPromptID == nil || requestedPromptID == active.id) && !active.allowsSessionApproval {
                return ["ok": false, "error": "Active approval prompt does not allow session grants"]
            }
            decision = .approveForSession
        default:
            return ["ok": false, "error": "Invalid decision '\(decisionRaw)'"]
        }

        let resolved: Bool
        if let requestedPromptID {
            resolved = appModel.approvalCoordinator.resolvePrompt(id: requestedPromptID, with: decision)
        } else {
            resolved = appModel.approvalCoordinator.resolveActive(with: decision)
        }
        guard resolved else {
            if let requestedPromptID {
                return ["ok": false, "error": "Approval prompt '\(requestedPromptID.uuidString)' is not active"]
            }
            return ["ok": false, "error": "Active approval prompt was already dismissed"]
        }

        await Task.yield()
        try? await Task.sleep(for: .milliseconds(40))
        await appModel.refreshActiveSessions()
        await appModel.refreshAuditEvents()

        return [
            "ok": true,
            "resolved_id": (requestedPromptID ?? active.id).uuidString,
            "decision": decisionRaw,
            "remaining_queue_count": appModel.approvalCoordinator.queuedCount,
            "active_session_count": appModel.activeSessions.count,
        ]
    }

    @MainActor
    private func handleRevokeSessions(_ payload: [String: Any]) async -> [String: Any] {
        if let rawSessionID = payload["session_id"], !(rawSessionID is NSNull) {
            guard let sessionIDString = rawSessionID as? String,
                  let uuid = UUID(uuidString: sessionIDString)
            else {
                return ["ok": false, "error": "Invalid 'session_id' UUID"]
            }
            let removed = await appModel.revokeApprovalSession(id: ApprovalSessionID(uuid))
            return [
                "ok": true,
                "removed": removed,
                "active_session_count": appModel.activeSessions.count,
            ]
        }

        let targetPoolID: PoolID?
        if let slugRaw = payload["pool_slug"] as? String, !slugRaw.isEmpty {
            guard let slug = try? PoolSlug(slugRaw),
                  let pool = appModel.snapshot.pool(slug: slug)
            else {
                return ["ok": false, "error": "Pool '\(slugRaw)' not found"]
            }
            targetPoolID = pool.id
        } else {
            targetPoolID = nil
        }

        await appModel.revokeApprovalSessions(poolID: targetPoolID)
        return [
            "ok": true,
            "active_session_count": appModel.activeSessions.count,
        ]
    }

    @MainActor
    private func handleCleanupOrphans(_ payload: [String: Any]) async -> [String: Any] {
        let idsToDelete: [KeyID]
        if let rawIDs = payload["key_ids"] as? [String] {
            var parsed: [KeyID] = []
            for raw in rawIDs {
                guard let uuid = UUID(uuidString: raw) else {
                    return ["ok": false, "error": "Invalid key UUID '\(raw)'"]
                }
                parsed.append(KeyID(uuid))
            }
            idsToDelete = parsed
        } else {
            idsToDelete = appModel.reconciliationReport.orphanedKeyIDs
        }

        let ok = await appModel.deleteOrphanedKeychainItems(idsToDelete)
        guard ok else {
            return ["ok": false, "error": appModel.bannerError ?? "Failed to clean up orphans"]
        }
        return [
            "ok": true,
            "deleted_count": idsToDelete.count,
            "remaining_orphan_count": appModel.reconciliationReport.orphanedKeyIDs.count,
        ]
    }

    @MainActor
    private func handleExportBackup(_ payload: [String: Any]) async -> [String: Any] {
        guard let pathRaw = payload["path"] as? String, !pathRaw.isEmpty else {
            return ["ok": false, "error": "Missing 'path' for export_backup"]
        }
        guard let passphraseRaw = payload["passphrase"] as? String else {
            return ["ok": false, "error": "Missing 'passphrase' for export_backup"]
        }

        let filePath: AbsoluteFilePath
        let passphrase: SecretMaterial
        do {
            filePath = try AbsoluteFilePath(pathRaw)
            passphrase = try SecretMaterial(passphraseRaw)
        } catch {
            return ["ok": false, "error": VaultAppModel.formatValidationError(error)]
        }

        if let error = await appModel.runReturningError({ vault in
            try await vault.exportEncryptedBackupToFile(at: filePath, passphrase: passphrase)
        }) {
            return ["ok": false, "error": error]
        }

        return [
            "ok": true,
            "path": filePath.rawValue,
        ]
    }

    @MainActor
    private func handleImportBackup(_ payload: [String: Any]) async -> [String: Any] {
        guard let pathRaw = payload["path"] as? String, !pathRaw.isEmpty else {
            return ["ok": false, "error": "Missing 'path' for import_backup"]
        }
        guard let passphraseRaw = payload["passphrase"] as? String else {
            return ["ok": false, "error": "Missing 'passphrase' for import_backup"]
        }
        let modeRaw = (payload["mode"] as? String) ?? BackupRestoreMode.merge.rawValue
        guard let mode = BackupRestoreMode(rawValue: modeRaw) else {
            return ["ok": false, "error": "Invalid backup restore mode '\(modeRaw)'"]
        }

        let filePath: AbsoluteFilePath
        let passphrase: SecretMaterial
        do {
            filePath = try AbsoluteFilePath(pathRaw)
            passphrase = try SecretMaterial(passphraseRaw)
        } catch {
            return ["ok": false, "error": VaultAppModel.formatValidationError(error)]
        }

        var report: BackupImportReport?
        if let error = await appModel.runReturningError({ vault in
            report = try await vault.importEncryptedBackupFromFile(
                at: filePath,
                passphrase: passphrase,
                mode: mode
            )
        }) {
            return ["ok": false, "error": error]
        }

        guard let report else {
            return ["ok": false, "error": "Backup import did not return a report"]
        }
        return [
            "ok": true,
            "imported_pool_count": report.importedPoolCount,
            "imported_key_count": report.importedKeyCount,
            "skipped_pool_slugs": report.skippedPoolSlugs.map(\.rawValue),
            "skipped_missing_secrets_count": report.skippedMissingSecretsCount,
        ]
    }

    @MainActor
    private func captureMainWindow(to rawPath: String) async -> [String: Any] {
        guard let window = hostDelegate?.driverEnsureMainWindow() else {
            return ["ok": false, "error": "Main window is unavailable"]
        }

        if window.frame.width < 920 || window.frame.height < 620 {
            window.setContentSize(NSSize(width: 1060, height: 700))
        }
        window.orderFrontRegardless()

        await Task.yield()
        try? await Task.sleep(for: .milliseconds(120))

        guard let targetView = window.contentView?.superview ?? window.contentView else {
            return ["ok": false, "error": "Main window has no content view"]
        }

        targetView.layoutSubtreeIfNeeded()
        window.displayIfNeeded()

        return writeViewSnapshot(targetView, to: rawPath)
    }

    @MainActor
    private func captureMenuBarPopover(to rawPath: String) async -> [String: Any] {
        let rootView = MenuBarPopoverView(model: appModel, onOpenMainWindow: {})
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.14), lineWidth: 1)
            )
            .padding(8)
            .background(Color(nsColor: .windowBackgroundColor))

        let hostingView = NSHostingView(rootView: rootView)
        hostingView.frame = NSRect(x: 0, y: 0, width: 376, height: 420)
        hostingView.layoutSubtreeIfNeeded()

        let fittedHeight = min(max(ceil(hostingView.fittingSize.height), 180), 680)
        let frame = NSRect(x: -4000, y: -4000, width: 376, height: fittedHeight)

        let window = NSWindow(
            contentRect: frame,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        window.isOpaque = true
        window.backgroundColor = NSColor.windowBackgroundColor
        hostingView.frame = NSRect(x: 0, y: 0, width: 376, height: fittedHeight)
        window.contentView = hostingView
        window.orderBack(nil)

        defer {
            window.orderOut(nil)
            window.close()
        }

        await Task.yield()
        try? await Task.sleep(for: .milliseconds(90))

        hostingView.layoutSubtreeIfNeeded()
        window.displayIfNeeded()

        return writeViewSnapshot(hostingView, to: rawPath)
    }

    @MainActor
    private func writeViewSnapshot(_ view: NSView, to rawPath: String) -> [String: Any] {
        let bounds = view.bounds
        guard bounds.width > 0, bounds.height > 0 else {
            return ["ok": false, "error": "Target view has empty bounds"]
        }
        guard let bitmapRep = view.bitmapImageRepForCachingDisplay(in: bounds) else {
            return ["ok": false, "error": "Failed to allocate bitmapImageRepForCachingDisplay"]
        }
        view.cacheDisplay(in: bounds, to: bitmapRep)
        guard let pngData = bitmapRep.representation(using: .png, properties: [:]) else {
            return ["ok": false, "error": "Failed to encode PNG representation"]
        }

        let outputURL = URL(fileURLWithPath: rawPath).standardizedFileURL
        do {
            try FileManager.default.createDirectory(
                at: outputURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try pngData.write(to: outputURL, options: .atomic)
        } catch {
            return ["ok": false, "error": "Failed to write PNG: \(error.localizedDescription)"]
        }

        return [
            "ok": true,
            "path": outputURL.path,
            "width": bitmapRep.pixelsWide,
            "height": bitmapRep.pixelsHigh,
            "bytes": pngData.count,
        ]
    }

    @MainActor
    private func resolvePool(from payload: [String: Any], slugKey: String) -> SecretPool? {
        if let idRaw = payload["pool_id"] as? String,
           let uuid = UUID(uuidString: idRaw),
           let pool = appModel.snapshot.pool(id: PoolID(uuid)) {
            return pool
        }
        let slugCandidate = (payload[slugKey] as? String) ?? (payload["slug"] as? String)
        if let slugRaw = slugCandidate,
           let slug = try? PoolSlug(slugRaw),
           let pool = appModel.snapshot.pool(slug: slug) {
            return pool
        }
        return appModel.selectedPool
    }

    @MainActor
    private func resolveKeyID(in pool: SecretPool, from payload: [String: Any]) -> KeyID? {
        if let keyRaw = payload["key_id"] as? String,
           let uuid = UUID(uuidString: keyRaw) {
            return KeyID(uuid)
        }
        if let slotIndex = payload["slot_index"] as? Int,
           pool.slots.indices.contains(slotIndex) {
            return pool.slots[slotIndex].id
        }
        if let activeID = appModel.activeSlotID(for: pool) {
            return activeID
        }
        return pool.slots.first?.id
    }

    private static func policyTag(_ policy: MCPAccessPolicy) -> String {
        switch policy {
        case .hidden: return "hidden"
        case .autoApprove: return "auto_approve"
        case .requireApprovalEachTime: return "require_approval_each_time"
        case .requireApprovalPerSession: return "require_approval_per_session"
        }
    }

    private static func parsePolicy(_ raw: String, sessionSeconds: Int) throws -> MCPAccessPolicy {
        switch raw {
        case "auto_approve", "autoApprove":
            return .autoApprove
        case "require_approval_each_time", "requireApprovalEachTime":
            return .requireApprovalEachTime
        case "require_approval_per_session", "requireApprovalPerSession":
            let duration = try SessionDuration(seconds: sessionSeconds)
            return .requireApprovalPerSession(duration: duration)
        case "hidden":
            return .hidden
        default:
            throw TestDriverServerError.bindFailed("Unknown access policy '\(raw)'")
        }
    }

    private static func encodeJSON(_ object: [String: Any]) -> Data {
        if let data = try? JSONSerialization.data(
            withJSONObject: object,
            options: [.sortedKeys, .withoutEscapingSlashes]
        ) {
            return data
        }
        return Data(#"{"ok":false,"error":"Failed to serialize response"}"#.utf8)
    }

    private static func writeLine(_ payload: Data, to fd: Int32) {
        var bytes = payload
        bytes.append(0x0A)
        bytes.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < rawBuffer.count {
                let written = Darwin.write(fd, base.advanced(by: offset), rawBuffer.count - offset)
                if written > 0 {
                    offset += written
                } else if written < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
    }

    private static func verifyPeerUID(socketFD: Int32) -> Bool {
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        let rc = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len)
        guard rc == 0,
              len == socklen_t(MemoryLayout<xucred>.size),
              cred.cr_version == XUCRED_VERSION
        else {
            return false
        }
        return cred.cr_uid == getuid()
    }

    private static func ensureSecureParentDirectory(for socketPath: AbsoluteFilePath) throws {
        let parentURL = socketPath.fileURL.deletingLastPathComponent().standardizedFileURL
        let path = parentURL.path
        guard path != "/" else {
            throw TestDriverServerError.insecureDirectory("Refusing root directory as test driver socket parent")
        }

        var st = stat()
        if lstat(path, &st) == 0 {
            if (st.st_mode & S_IFMT) == S_IFLNK {
                throw TestDriverServerError.insecureDirectory("Refusing symlink parent directory at \(path)")
            }
            if (st.st_mode & S_IFMT) != S_IFDIR {
                throw TestDriverServerError.insecureDirectory("Socket parent path is not a directory: \(path)")
            }
        } else if errno == ENOENT {
            try FileManager.default.createDirectory(
                at: parentURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: 0o700)]
            )
        } else {
            throw TestDriverServerError.insecureDirectory(
                "Failed to inspect \(path): \(String(cString: strerror(errno)))"
            )
        }

        let dirFD = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            throw TestDriverServerError.insecureDirectory("Failed to open directory \(path)")
        }
        defer { Darwin.close(dirFD) }

        var fdStat = stat()
        guard fstat(dirFD, &fdStat) == 0,
              (fdStat.st_mode & S_IFMT) == S_IFDIR,
              fdStat.st_uid == getuid()
        else {
            throw TestDriverServerError.insecureDirectory("Directory ownership check failed for \(path)")
        }
        if (fdStat.st_mode & 0o777) != 0o700 {
            guard fchmod(dirFD, 0o700) == 0 else {
                throw TestDriverServerError.insecureDirectory("fchmod(0700) failed for \(path)")
            }
        }
    }

    private static func cleanStaleSocketIfPresent(at socketPath: AbsoluteFilePath) throws {
        var st = stat()
        guard lstat(socketPath.rawValue, &st) == 0 else {
            if errno == ENOENT { return }
            throw TestDriverServerError.bindFailed("lstat failed on \(socketPath.rawValue)")
        }
        guard (st.st_mode & S_IFMT) == S_IFSOCK else {
            throw TestDriverServerError.bindFailed("Existing path is not a Unix socket: \(socketPath.rawValue)")
        }
        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else {
            throw TestDriverServerError.bindFailed("Failed to create probe socket")
        }
        defer { Darwin.close(probeFD) }

        _ = fcntl(probeFD, F_SETFD, FD_CLOEXEC)
        let probeFlags = fcntl(probeFD, F_GETFL, 0)
        if probeFlags >= 0 {
            _ = fcntl(probeFD, F_SETFL, probeFlags | O_NONBLOCK)
        }

        var addr = try makeSockAddr(for: socketPath)
        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(probeFD, sockPtr, addrLen)
            }
        }
        if rc == 0 {
            throw TestDriverServerError.bindFailed("Test driver socket already active: \(socketPath.rawValue)")
        }
        let err = errno
        if err == ECONNREFUSED {
            if unlink(socketPath.rawValue) != 0 && errno != ENOENT {
                let unlinkErr = errno
                throw TestDriverServerError.bindFailed(
                    "Failed to remove stale test driver socket \(socketPath.rawValue): \(String(cString: strerror(unlinkErr)))"
                )
            }
            return
        }
        if err == EAGAIN || err == EINPROGRESS || err == EISCONN || err == EWOULDBLOCK {
            throw TestDriverServerError.bindFailed("Test driver socket already active: \(socketPath.rawValue)")
        }
        throw TestDriverServerError.bindFailed("Test driver socket busy: \(socketPath.rawValue)")
    }

    private static func bindAndListen(at socketPath: AbsoluteFilePath) throws -> (fd: Int32, inode: SocketInode) {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw TestDriverServerError.bindFailed("socket() failed: \(String(cString: strerror(errno)))")
        }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        var addr = try makeSockAddr(for: socketPath)
        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, addrLen)
            }
        }
        guard bindRC == 0 else {
            let err = errno
            Darwin.close(fd)
            throw TestDriverServerError.bindFailed("bind() failed: \(String(cString: strerror(err)))")
        }

        var boundStat = stat()
        guard lstat(socketPath.rawValue, &boundStat) == 0,
              (boundStat.st_mode & S_IFMT) == S_IFSOCK,
              boundStat.st_uid == getuid()
        else {
            Darwin.close(fd)
            throw TestDriverServerError.bindFailed("Failed to stat bound test driver socket")
        }
        let inode = SocketInode(dev: boundStat.st_dev, ino: boundStat.st_ino)

        guard chmod(socketPath.rawValue, 0o600) == 0 else {
            Darwin.close(fd)
            unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
            throw TestDriverServerError.bindFailed("chmod(0600) failed on test driver socket")
        }

        var verifiedStat = stat()
        guard lstat(socketPath.rawValue, &verifiedStat) == 0,
              (verifiedStat.st_mode & S_IFMT) == S_IFSOCK,
              (verifiedStat.st_mode & 0o777) == 0o600,
              verifiedStat.st_uid == getuid(),
              verifiedStat.st_dev == inode.dev,
              verifiedStat.st_ino == inode.ino
        else {
            Darwin.close(fd)
            unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
            throw TestDriverServerError.bindFailed("Test driver socket permissions verification failed")
        }

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            unlinkOwnedSocketIfPresent(at: socketPath, expectedInode: inode)
            throw TestDriverServerError.listenFailed("listen() failed: \(String(cString: strerror(err)))")
        }

        return (fd, inode)
    }

    private static func makeSockAddr(for socketPath: AbsoluteFilePath) throws -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(socketPath.rawValue.utf8)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard bytes.count < capacity else {
            throw TestDriverServerError.socketPathTooLong(bytes.count)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuffer in
            rawBuffer.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in bytes.enumerated() {
                rawBuffer[index] = byte
            }
        }
        return addr
    }

    private static func unlinkOwnedSocketIfPresent(at socketPath: AbsoluteFilePath, expectedInode: SocketInode) {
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
#endif
