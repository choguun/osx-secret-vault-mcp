import Foundation

public enum AuditAction: String, Equatable, Hashable, Sendable, Codable, CaseIterable {
    case poolCreated = "pool_created"
    case poolUpdated = "pool_updated"
    case poolDeleted = "pool_deleted"
    case keyAdded = "key_added"
    case keyUpdated = "key_updated"
    case keyDeleted = "key_deleted"
    case keyReordered = "key_reordered"
    case keyDisabledChanged = "key_disabled_changed"
    case cooldownReset = "cooldown_reset"
    case manualRotation = "manual_rotation"
    case secretReadByAgent = "secret_read_by_agent"
    case secretRevealedInApp = "secret_revealed_in_app"
    case quotaRotated = "quota_rotated"
    case quotaReportDeduplicated = "quota_report_deduplicated"
    case quotaReportStaleEpoch = "quota_report_stale_epoch"
    case quotaPoolExhausted = "quota_pool_exhausted"
    case quotaCircuitBreakerTripped = "quota_circuit_breaker_tripped"
    case approvalGranted = "approval_granted"
    case approvalDenied = "approval_denied"
    case approvalSessionsRevoked = "approval_sessions_revoked"
    case envSynced = "env_synced"
    case envSyncFailed = "env_sync_failed"
    case startupReconciled = "startup_reconciled"
    case backupExported = "backup_exported"
    case backupImported = "backup_imported"
}

public enum AuditOutcome: String, Equatable, Hashable, Sendable, Codable, CaseIterable {
    case succeeded
    case deduplicated
    case staleEpoch = "stale_epoch"
    case denied
    case exhausted
    case failed
}

public struct AuditEvent: Equatable, Hashable, Sendable, Codable, Identifiable {
    public let id: AuditEventID
    public let timestamp: Date
    public let caller: CallerIdentity
    public let poolID: PoolID?
    public let poolSlug: PoolSlug?
    public let keyID: KeyID?
    public let keyFingerprint: KeyFingerprint?
    public let epoch: RotationEpoch?
    public let action: AuditAction
    public let outcome: AuditOutcome
    public let detail: String?

    public init(
        id: AuditEventID = AuditEventID(),
        timestamp: Date,
        caller: CallerIdentity,
        poolID: PoolID? = nil,
        poolSlug: PoolSlug? = nil,
        keyID: KeyID? = nil,
        keyFingerprint: KeyFingerprint? = nil,
        epoch: RotationEpoch? = nil,
        action: AuditAction,
        outcome: AuditOutcome,
        detail: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.caller = caller
        self.poolID = poolID
        self.poolSlug = poolSlug
        self.keyID = keyID
        self.keyFingerprint = keyFingerprint
        self.epoch = epoch
        self.action = action
        self.outcome = outcome
        self.detail = detail
    }
}
