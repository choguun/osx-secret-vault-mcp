import Foundation

public enum ValidationError: Error, Equatable, Hashable, Sendable {
    case invalidPoolSlug(String)
    case invalidEnvVarName(String)
    case invalidAbsolutePath(String)
    case emptySecretMaterial
    case secretContainsNullByte
    case secretTooLarge(byteCount: Int, maxBytes: Int)
    case invalidUTF8Secret
    case emptyDisplayName
    case emptyLabel
    case cooldownOutOfRange(seconds: Int)
    case sessionDurationOutOfRange(seconds: Int)
    case invalidCooldownPolicy(String)
    case invalidCircuitBreakerPolicy(String)
}

public enum EnvPatchError: Error, Equatable, Hashable, Sendable {
    case unsupportedMultilineSecret
}

public enum EnvSyncFailureReason: Equatable, Hashable, Sendable, Codable {
    case parentDirectoryMissing(String)
    case symlinkTargetRejected(String)
    case unsupportedMultilineSecret
    case permissionDenied(String)
    case ioError(String)
}

public enum ApprovalDenialReason: Equatable, Hashable, Sendable, Codable {
    case userRejected
    case timedOut
    case authenticationUnavailable(String)
}

public enum VaultError: Error, Equatable, Sendable {
    case validation(ValidationError)
    case envPatch(EnvPatchError)
    case duplicatePoolID(PoolID)
    case duplicatePoolSlug(PoolSlug)
    case duplicateEnvSyncTarget(
        filePath: AbsoluteFilePath,
        variableName: EnvVarName,
        conflictingPool: PoolSlug
    )
    case poolNotFound(PoolSlug)
    case poolIDNotFound(PoolID)
    case keyNotFound(KeyID)
    case duplicateKeyID(KeyID)
    case keyNotEligible(KeyID)
    case invalidKeyReorder
    case poolEmpty(PoolSlug)
    case poolAllExhausted(PoolSlug, nextRecoveryAt: Date, coolingDownCount: Int)
    case poolAllUnavailable(PoolSlug)
    case rotationCircuitBreakerOpen(pool: PoolSlug, retryAfterSeconds: Int, windowLimit: Int)
    case approvalDenied(ApprovalDenialReason)
    case keychainMissingSecret(KeyID)
    case keychainError(status: Int32, operation: String)
    case staleSnapshotSchema(foundVersion: Int, supportedVersion: Int)
    case storageError(String)
    case backupPassphraseTooShort(minLength: Int)
    case backupInvalidFormat(String)
    case backupDecryptionFailed
}
