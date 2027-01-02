import Foundation
import VaultCore
import VaultDomain

internal struct MCPToolCallResult: Equatable, Sendable {
    let payload: JSONValue
    let isError: Bool

    func toMCPResultJSON() -> JSONValue {
        let serializedText: String
        do {
            serializedText = try payload.encodedCompactString()
        } catch {
            serializedText = #"{"code":"internal_error","message":"Failed to serialize tool response"}"#
        }
        return .object([
            "content": .array([
                .object([
                    "type": .string("text"),
                    "text": .string(serializedText),
                ]),
            ]),
            "isError": .bool(isError),
        ])
    }
}

internal enum MCPToolInvocationError: Error, Equatable, Sendable {
    case invalidParams(String)
}

internal enum MCPTool: String, CaseIterable, Sendable {
    case listPools = "list_pools"
    case getPoolStatus = "get_pool_status"
    case getSecret = "get_secret"
    case reportQuotaExhausted = "report_quota_exhausted"

    var description: String {
        switch self {
        case .listPools:
            return "List all secret pools visible to MCP agents with readiness metadata and zero raw secret values."
        case .getPoolStatus:
            return "Inspect key availability, active key metadata, cooldown status, and sanitized env sync state for one pool without returning raw secrets."
        case .getSecret:
            return "Fetch the currently active secret value, key metadata, rotation epoch, and sanitized env sync status for a pool."
        case .reportQuotaExhausted:
            return "Report that a key hit quota, rate limit, billing, or auth failure; rotates idempotently to the next healthy key and returns the active secret."
        }
    }

    var inputSchema: JSONValue {
        switch self {
        case .listPools:
            return .object([
                "type": .string("object"),
                "properties": .object([:]),
                "additionalProperties": .bool(false),
            ])
        case .getPoolStatus, .getSecret:
            return .object([
                "type": .string("object"),
                "properties": .object([
                    "pool": .object([
                        "type": .string("string"),
                        "description": .string("Pool slug (lowercase letters, digits, hyphens, underscores)."),
                    ]),
                ]),
                "required": .array([.string("pool")]),
                "additionalProperties": .bool(false),
            ])
        case .reportQuotaExhausted:
            return .object([
                "type": .string("object"),
                "properties": .object([
                    "pool": .object([
                        "type": .string("string"),
                        "description": .string("Pool slug."),
                    ]),
                    "key_id": .object([
                        "type": .string("string"),
                        "description": .string("UUID of the key that failed."),
                    ]),
                    "observed_epoch": .object([
                        "type": .string("integer"),
                        "minimum": .int(0),
                        "description": .string("Optional pool rotation epoch observed when fetching the key."),
                    ]),
                    "retry_after_seconds": .object([
                        "type": .string("integer"),
                        "minimum": .int(1),
                        "description": .string("Optional cooldown hint in seconds from provider Retry-After header."),
                    ]),
                    "reset_at": .object([
                        "type": .string("string"),
                        "format": .string("date-time"),
                        "description": .string("Optional ISO-8601 UTC timestamp when provider quota resets."),
                    ]),
                    "reason": .object([
                        "type": .string("string"),
                        "enum": .array(ExhaustionReason.allCases.map { .string($0.rawValue) }),
                        "description": .string("Optional exhaustion reason."),
                    ]),
                ]),
                "required": .array([.string("pool"), .string("key_id")]),
                "additionalProperties": .bool(false),
            ])
        }
    }

    var descriptorJSON: JSONValue {
        .object([
            "name": .string(rawValue),
            "description": .string(description),
            "inputSchema": inputSchema,
        ])
    }

    static var allDescriptorsJSON: JSONValue {
        .array(Self.allCases.map(\.descriptorJSON))
    }

    func invoke(
        arguments: [String: JSONValue],
        vault: Vault,
        peer: AgentPeer
    ) async throws(MCPToolInvocationError) -> MCPToolCallResult {
        let caller = CallerIdentity.mcpAgent(peer)
        switch self {
        case .listPools:
            let summaries = await vault.listVisiblePools(caller: caller)
            return MCPToolCallResult(
                payload: .object([
                    "pools": .array(summaries.map(Self.encodePoolSummary)),
                ]),
                isError: false
            )

        case .getPoolStatus:
            let slug = try Self.parseRequiredPoolSlug(from: arguments)
            do {
                let status = try await vault.poolStatus(slug: slug, caller: caller)
                let targets = await vault.snapshot().pool(slug: slug)
                    .flatMap { $0.accessPolicy.isVisibleToMCP ? $0.envSyncTargets : nil } ?? []
                return MCPToolCallResult(
                    payload: Self.encodePoolDetailedStatus(status, envTargets: targets),
                    isError: false
                )
            } catch {
                return Self.mapVaultError(error)
            }

        case .getSecret:
            let slug = try Self.parseRequiredPoolSlug(from: arguments)
            do {
                let lease = try await vault.fetchActiveSecret(slug: slug, caller: caller)
                let envSync = await Self.buildSanitizedEnvSyncArray(lease: lease, vault: vault)
                return MCPToolCallResult(
                    payload: Self.encodeLeasePayload(lease, envSync: envSync, extraFields: [:]),
                    isError: false
                )
            } catch {
                return Self.mapVaultError(error)
            }

        case .reportQuotaExhausted:
            let slug = try Self.parseRequiredPoolSlug(from: arguments)
            let keyID = try Self.parseRequiredKeyID(from: arguments)
            let observedEpoch = try Self.parseOptionalEpoch(from: arguments)
            let retryAfter = try Self.parseOptionalRetryAfter(from: arguments)
            let resetAt = try Self.parseOptionalResetAt(from: arguments)
            let reason = try Self.parseOptionalReason(from: arguments)

            do {
                let outcome = try await vault.reportQuotaExhausted(
                    slug: slug,
                    keyID: keyID,
                    observedEpoch: observedEpoch,
                    retryAfter: retryAfter,
                    resetAt: resetAt,
                    reason: reason,
                    caller: caller
                )
                switch outcome {
                case .rotated(let previousKeyID, let lease):
                    let envSync = await Self.buildSanitizedEnvSyncArray(lease: lease, vault: vault)
                    return MCPToolCallResult(
                        payload: Self.encodeLeasePayload(
                            lease,
                            envSync: envSync,
                            extraFields: [
                                "outcome": .string("rotated"),
                                "previous_key_id": .string(previousKeyID.rawValue.uuidString),
                            ]
                        ),
                        isError: false
                    )

                case .alreadyRotated(let reportedKeyID, let lease):
                    let envSync = await Self.buildSanitizedEnvSyncArray(lease: lease, vault: vault)
                    return MCPToolCallResult(
                        payload: Self.encodeLeasePayload(
                            lease,
                            envSync: envSync,
                            extraFields: [
                                "outcome": .string("already_rotated"),
                                "reported_key_id": .string(reportedKeyID.rawValue.uuidString),
                            ]
                        ),
                        isError: false
                    )

                case .staleEpoch(let reportedKeyID, let lease):
                    let envSync = await Self.buildSanitizedEnvSyncArray(lease: lease, vault: vault)
                    return MCPToolCallResult(
                        payload: Self.encodeLeasePayload(
                            lease,
                            envSync: envSync,
                            extraFields: [
                                "outcome": .string("stale_epoch"),
                                "reported_key_id": .string(reportedKeyID.rawValue.uuidString),
                            ]
                        ),
                        isError: false
                    )

                case .poolExhausted(let reportedKeyID, let nextRecoveryAt, let coolingDownCount):
                    var payload: [String: JSONValue] = [
                        "code": .string("pool_exhausted"),
                        "message": .string("All keys in pool are exhausted or unavailable"),
                        "pool": .string(slug.rawValue),
                        "reported_key_id": .string(reportedKeyID.rawValue.uuidString),
                        "cooling_down_count": .int(Int64(coolingDownCount)),
                    ]
                    if let nextRecoveryAt {
                        payload["next_recovery_at"] = .string(Self.formatISO8601(nextRecoveryAt))
                    }
                    return MCPToolCallResult(payload: .object(payload), isError: true)
                }
            } catch {
                return Self.mapVaultError(error)
            }
        }
    }

    static func sanitizeEnvSyncFailure(_ reason: EnvSyncFailureReason) -> String {
        switch reason {
        case .parentDirectoryMissing:
            return "parent_directory_missing"
        case .symlinkTargetRejected:
            return "symlink_target_rejected"
        case .unsupportedMultilineSecret:
            return "unsupported_multiline_secret"
        case .permissionDenied:
            return "permission_denied"
        case .ioError:
            return "io_error"
        }
    }

    static func parseISO8601Date(_ raw: String) -> Date? {
        if let parsed = try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(raw) {
            return parsed
        }
        if let parsed = try? Date.ISO8601FormatStyle().parse(raw) {
            return parsed
        }
        return nil
    }

    static func formatISO8601(_ date: Date) -> String {
        date.ISO8601Format()
    }

    private static func parseRequiredPoolSlug(
        from arguments: [String: JSONValue]
    ) throws(MCPToolInvocationError) -> PoolSlug {
        guard let raw = arguments["pool"]?.stringValue else {
            throw .invalidParams("Missing or non-string required parameter 'pool'")
        }
        do {
            return try PoolSlug(raw)
        } catch {
            throw .invalidParams("Invalid pool slug")
        }
    }

    private static func parseRequiredKeyID(
        from arguments: [String: JSONValue]
    ) throws(MCPToolInvocationError) -> KeyID {
        guard let raw = arguments["key_id"]?.stringValue else {
            throw .invalidParams("Missing or non-string required parameter 'key_id'")
        }
        guard let uuid = UUID(uuidString: raw) else {
            throw .invalidParams("Parameter 'key_id' must be a valid UUID")
        }
        return KeyID(uuid)
    }

    private static func parseOptionalEpoch(
        from arguments: [String: JSONValue]
    ) throws(MCPToolInvocationError) -> RotationEpoch? {
        guard let raw = arguments["observed_epoch"], raw != .null else {
            return nil
        }
        guard let value = raw.uint64Value else {
            throw .invalidParams("Parameter 'observed_epoch' must be a non-negative integer")
        }
        return RotationEpoch(value)
    }

    private static func parseOptionalRetryAfter(
        from arguments: [String: JSONValue]
    ) throws(MCPToolInvocationError) -> CooldownDuration? {
        guard let raw = arguments["retry_after_seconds"], raw != .null else {
            return nil
        }
        guard let seconds = raw.intValue, seconds >= 1 else {
            throw .invalidParams("Parameter 'retry_after_seconds' must be a positive integer")
        }
        return CooldownDuration.clamped(seconds: seconds)
    }

    private static func parseOptionalResetAt(
        from arguments: [String: JSONValue]
    ) throws(MCPToolInvocationError) -> Date? {
        guard let raw = arguments["reset_at"], raw != .null else {
            return nil
        }
        guard let string = raw.stringValue, let date = parseISO8601Date(string) else {
            throw .invalidParams("Parameter 'reset_at' must be a valid ISO-8601 timestamp")
        }
        return date
    }

    private static func parseOptionalReason(
        from arguments: [String: JSONValue]
    ) throws(MCPToolInvocationError) -> ExhaustionReason {
        guard let raw = arguments["reason"], raw != .null else {
            return .quotaExceeded
        }
        guard let string = raw.stringValue, let parsed = ExhaustionReason(rawValue: string) else {
            throw .invalidParams("Parameter 'reason' must be a recognized exhaustion reason")
        }
        return parsed
    }

    private static func encodeLeasePayload(
        _ lease: ActiveSecretLease,
        envSync: [JSONValue],
        extraFields: [String: JSONValue]
    ) -> JSONValue {
        var dict = extraFields
        dict["pool"] = .string(lease.poolSlug.rawValue)
        dict["key_id"] = .string(lease.keyID.rawValue.uuidString)
        dict["label"] = .string(lease.label)
        dict["fingerprint"] = .string(lease.fingerprint.maskedDisplay)
        dict["epoch"] = .unsigned(lease.epoch.rawValue)
        dict["secret"] = .string(lease.secret.exposeUTF8())
        dict["env_sync"] = .array(envSync)
        return .object(dict)
    }

    private static func buildSanitizedEnvSyncArray(
        lease: ActiveSecretLease,
        vault: Vault
    ) async -> [JSONValue] {
        let targets = await vault.snapshot().pool(slug: lease.poolSlug)
            .flatMap { $0.accessPolicy.isVisibleToMCP ? $0.envSyncTargets : nil } ?? []
        if targets.isEmpty && lease.envSyncStatuses.isEmpty {
            return []
        }
        if targets.count == lease.envSyncStatuses.count {
            return zip(targets, lease.envSyncStatuses).map { target, status in
                encodeSanitizedEnvSyncEntry(
                    variable: target.variableName.rawValue,
                    status: status
                )
            }
        }
        return targets.map { target in
            encodeSanitizedEnvSyncEntry(
                variable: target.variableName.rawValue,
                status: target.lastSyncStatus
            )
        }
    }

    private static func encodeSanitizedEnvSyncEntry(
        variable: String,
        status: EnvSyncStatus
    ) -> JSONValue {
        var entry: [String: JSONValue] = [
            "variable": .string(variable),
        ]
        switch status {
        case .pending:
            entry["status"] = .string("not_configured")
        case .synced(_, let at):
            entry["status"] = .string("synced")
            entry["synced_at"] = .string(formatISO8601(at))
        case .unchanged(_, let at):
            entry["status"] = .string("unchanged")
            entry["synced_at"] = .string(formatISO8601(at))
        case .skippedAllExhausted:
            entry["status"] = .string("skipped_all_exhausted")
        case .failed(let at, let reason):
            entry["status"] = .string("failed")
            entry["failed_at"] = .string(formatISO8601(at))
            entry["reason"] = .string(sanitizeEnvSyncFailure(reason))
        }
        return .object(entry)
    }

    private static func encodePoolSummary(_ summary: PoolSummary) -> JSONValue {
        var dict: [String: JSONValue] = [
            "pool": .string(summary.slug.rawValue),
            "display_name": .string(summary.displayName),
            "note": .string(summary.note),
            "total_key_count": .int(Int64(summary.totalKeyCount)),
            "epoch": .unsigned(summary.epoch.rawValue),
            "access_policy": .string(encodeAccessPolicy(summary.accessPolicy)),
            "env_sync_target_count": .int(Int64(summary.envSyncTargetCount)),
            "has_env_sync_error": .bool(summary.hasEnvSyncError),
        ]
        applyReadinessFields(summary.readiness, to: &dict)
        return .object(dict)
    }

    private static func encodePoolDetailedStatus(
        _ status: PoolDetailedStatus,
        envTargets: [EnvSyncTarget]
    ) -> JSONValue {
        var dict: [String: JSONValue] = [
            "pool": .string(status.slug.rawValue),
            "display_name": .string(status.displayName),
            "note": .string(status.note),
            "epoch": .unsigned(status.epoch.rawValue),
            "access_policy": .string(encodeAccessPolicy(status.accessPolicy)),
            "cooldown_policy": .object([
                "base_seconds": .int(Int64(status.cooldownPolicy.baseSeconds)),
                "max_backoff_seconds": .int(Int64(status.cooldownPolicy.maxBackoffSeconds)),
                "strike_decay_seconds": .int(Int64(status.cooldownPolicy.strikeDecaySeconds)),
            ]),
            "env_sync_target_count": .int(Int64(status.envSyncTargetCount)),
            "has_env_sync_error": .bool(status.hasEnvSyncError),
            "env_sync": .array(envTargets.map { target in
                encodeSanitizedEnvSyncEntry(
                    variable: target.variableName.rawValue,
                    status: target.lastSyncStatus
                )
            }),
            "keys": .array(status.slots.map(encodeKeySlotStatus)),
        ]
        applyReadinessFields(status.readiness, to: &dict)
        return .object(dict)
    }

    private static func applyReadinessFields(
        _ readiness: PoolReadiness,
        to dict: inout [String: JSONValue]
    ) {
        switch readiness {
        case .empty:
            dict["readiness"] = .string("empty")
        case .ready(let active, let healthyCount, let coolingDownCount):
            dict["readiness"] = .string("ready")
            dict["active_key_id"] = .string(active.id.rawValue.uuidString)
            dict["active_key_label"] = .string(active.label)
            dict["active_key_fingerprint"] = .string(active.fingerprint.maskedDisplay)
            dict["healthy_count"] = .int(Int64(healthyCount))
            dict["cooling_down_count"] = .int(Int64(coolingDownCount))
        case .allExhausted(let nextRecoveryAt, let coolingDownCount):
            dict["readiness"] = .string("all_exhausted")
            dict["cooling_down_count"] = .int(Int64(coolingDownCount))
            dict["next_recovery_at"] = .string(formatISO8601(nextRecoveryAt))
        case .allUnavailable:
            dict["readiness"] = .string("all_unavailable")
        }
    }

    private static func encodeKeySlotStatus(_ slot: KeySlotStatus) -> JSONValue {
        var dict: [String: JSONValue] = [
            "key_id": .string(slot.keyID.rawValue.uuidString),
            "label": .string(slot.label),
            "fingerprint": .string(slot.fingerprint.maskedDisplay),
            "is_active": .bool(slot.isActive),
            "quota_hit_count": .int(Int64(slot.quotaHitCount)),
            "consecutive_strikes": .int(Int64(slot.consecutiveStrikes)),
            "read_count": .int(Int64(slot.readCount)),
        ]
        if let lastUsedAt = slot.lastUsedAt {
            dict["last_used_at"] = .string(formatISO8601(lastUsedAt))
        }
        switch slot.effectiveAvailability {
        case .healthy:
            dict["status"] = .string("healthy")
        case .coolingDown(_, let until, let reason, _):
            dict["status"] = .string("cooling_down")
            dict["cooldown_until"] = .string(formatISO8601(until))
            dict["exhaustion_reason"] = .string(reason.rawValue)
        case .exhausted(_, let reason):
            dict["status"] = .string("exhausted")
            dict["exhaustion_reason"] = .string(reason.rawValue)
        case .disabled:
            dict["status"] = .string("disabled")
        case .missingFromKeychain:
            dict["status"] = .string("missing_from_keychain")
        }
        return .object(dict)
    }

    private static func encodeAccessPolicy(_ policy: MCPAccessPolicy) -> String {
        switch policy {
        case .hidden:
            return "hidden"
        case .autoApprove:
            return "auto_approve"
        case .requireApprovalEachTime:
            return "require_approval_each_time"
        case .requireApprovalPerSession:
            return "require_approval_per_session"
        }
    }

    private static func hiddenOrMissingPoolError() -> MCPToolCallResult {
        MCPToolCallResult(
            payload: .object([
                "code": .string("pool_not_found"),
                "message": .string("Pool not found"),
            ]),
            isError: true
        )
    }

    private static func mapVaultError(_ error: VaultError) -> MCPToolCallResult {
        switch error {
        case .poolNotFound, .poolIDNotFound:
            return hiddenOrMissingPoolError()

        case .keyNotFound:
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("key_not_found"),
                    "message": .string("Key not found in pool"),
                ]),
                isError: true
            )

        case .poolEmpty(let slug):
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("pool_exhausted"),
                    "message": .string("Pool has no configured keys"),
                    "pool": .string(slug.rawValue),
                    "cooling_down_count": .int(0),
                ]),
                isError: true
            )

        case .poolAllExhausted(let slug, let nextRecoveryAt, let coolingDownCount):
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("pool_exhausted"),
                    "message": .string("All keys in pool are cooling down"),
                    "pool": .string(slug.rawValue),
                    "cooling_down_count": .int(Int64(coolingDownCount)),
                    "next_recovery_at": .string(formatISO8601(nextRecoveryAt)),
                ]),
                isError: true
            )

        case .poolAllUnavailable(let slug):
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("pool_exhausted"),
                    "message": .string("All keys in pool are unavailable"),
                    "pool": .string(slug.rawValue),
                    "cooling_down_count": .int(0),
                ]),
                isError: true
            )

        case .rotationCircuitBreakerOpen(let pool, let retryAfterSeconds, let windowLimit):
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("circuit_breaker_open"),
                    "pool": .string(pool.rawValue),
                    "retry_after_seconds": .int(Int64(retryAfterSeconds)),
                    "window_limit": .int(Int64(windowLimit)),
                    "message": .string("Rotation circuit breaker is open for pool"),
                ]),
                isError: true
            )

        case .approvalDenied(let reason):
            switch reason {
            case .userRejected:
                return MCPToolCallResult(
                    payload: .object([
                        "code": .string("approval_denied"),
                        "message": .string("Access denied by user"),
                    ]),
                    isError: true
                )
            case .timedOut:
                return MCPToolCallResult(
                    payload: .object([
                        "code": .string("approval_timed_out"),
                        "message": .string("Approval prompt timed out"),
                    ]),
                    isError: true
                )
            case .authenticationUnavailable:
                return MCPToolCallResult(
                    payload: .object([
                        "code": .string("approval_denied"),
                        "message": .string("Interactive authentication is unavailable"),
                    ]),
                    isError: true
                )
            }

        case .keychainMissingSecret:
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("keychain_missing_secret"),
                    "message": .string("Active secret is missing from Login Keychain"),
                ]),
                isError: true
            )

        case .keychainError:
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("keychain_error"),
                    "message": .string("Keychain operation failed"),
                ]),
                isError: true
            )

        case .validation:
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("invalid_argument"),
                    "message": .string("Invalid argument"),
                ]),
                isError: true
            )

        case .envPatch, .duplicatePoolID, .duplicatePoolSlug, .duplicateEnvSyncTarget,
             .duplicateKeyID, .keyNotEligible, .invalidKeyReorder,
             .staleSnapshotSchema, .storageError,
             .backupPassphraseTooShort, .backupInvalidFormat, .backupDecryptionFailed:
            return MCPToolCallResult(
                payload: .object([
                    "code": .string("internal_error"),
                    "message": .string("Vault operation failed"),
                ]),
                isError: true
            )
        }
    }
}
