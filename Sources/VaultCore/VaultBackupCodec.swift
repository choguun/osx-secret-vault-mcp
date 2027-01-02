import CommonCrypto
import CryptoKit
import Foundation
import Security
import VaultDomain

internal struct BackupEnvelope: Codable, Equatable, Sendable {
    let formatVersion: Int
    let kdf: String
    let iterations: Int
    let salt: String
    let nonce: String
    let ciphertext: String
    let tag: String
}

internal struct BackupEnvTargetEntry: Codable, Equatable, Sendable {
    let filePath: AbsoluteFilePath
    let variableName: EnvVarName
    let format: EnvFileFormat
}

internal struct BackupKeyEntry: Codable, Equatable, Sendable {
    let label: String
    let secret: String?
    let availability: LogicalKeyAvailability
    let quotaHitCount: Int
    let consecutiveStrikes: Int
    let readCount: Int
    let createdAt: Date
    let lastActivatedAt: Date?
    let lastUsedAt: Date?
    let lastExhaustedAt: Date?
    let lastCooldownEndedAt: Date?
}

internal struct BackupPoolEntry: Codable, Equatable, Sendable {
    let slug: PoolSlug
    let displayName: String
    let note: String
    let accessPolicy: MCPAccessPolicy
    let cooldownPolicy: CooldownPolicy
    let circuitBreaker: RotationCircuitBreakerPolicy?
    let envSyncTargets: [BackupEnvTargetEntry]
    let keys: [BackupKeyEntry]
    let activeKeyIndex: Int?
    let createdAt: Date
    let updatedAt: Date
}

internal struct BackupPayload: Codable, Equatable, Sendable {
    let formatVersion: Int
    let exportedAt: Date
    let pools: [BackupPoolEntry]
}

internal enum VaultBackupCodec {
    internal static let formatVersion = 1
    internal static let kdfIdentifier = "pbkdf2-hmac-sha256"
    internal static let minPassphraseLength = 12
    internal static let defaultPBKDF2Iterations = 600_000
    internal static let minAcceptedPBKDF2Iterations = 100_000
    internal static let maxAcceptedPBKDF2Iterations = 5_000_000
    internal static let saltByteCount = 32
    internal static let nonceByteCount = 12
    internal static let tagByteCount = 16
    internal static let derivedKeyByteCount = 32
    internal static let maxBackupFileBytes = 16 * 1024 * 1024

    internal static func validateExportPassphrase(
        _ passphrase: SecretMaterial
    ) throws(VaultError) {
        guard passphrase.exposeUTF8().count >= minPassphraseLength else {
            throw .backupPassphraseTooShort(minLength: minPassphraseLength)
        }
    }

    internal static func encrypt(
        payload: BackupPayload,
        passphrase: SecretMaterial,
        iterations: Int = defaultPBKDF2Iterations
    ) throws(VaultError) -> Data {
        try validateExportPassphrase(passphrase)
        guard (1...maxAcceptedPBKDF2Iterations).contains(iterations) else {
            throw .backupInvalidFormat("Invalid KDF iteration count")
        }

        var plaintext: Data
        do {
            plaintext = try VaultJSONCoding.makeCompactEncoder().encode(payload)
        } catch {
            throw .storageError("Failed to encode backup payload: \(error.localizedDescription)")
        }
        defer {
            if !plaintext.isEmpty {
                plaintext.resetBytes(in: 0..<plaintext.count)
            }
        }

        let salt = try randomBytes(count: saltByteCount)
        let nonceBytes = try randomBytes(count: nonceByteCount)
        let saltBase64 = salt.base64EncodedString()
        let nonceBase64 = nonceBytes.base64EncodedString()

        let nonce: AES.GCM.Nonce
        do {
            nonce = try AES.GCM.Nonce(data: nonceBytes)
        } catch {
            throw .storageError("Failed to construct AES-GCM nonce")
        }

        let key = try deriveKey(passphrase: passphrase, salt: salt, iterations: iterations)
        let aad = makeAAD(
            formatVersion: formatVersion,
            kdf: kdfIdentifier,
            iterations: iterations,
            saltBase64: saltBase64
        )

        let sealed: AES.GCM.SealedBox
        do {
            sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        } catch {
            throw .storageError("Failed to encrypt backup payload")
        }

        let envelope = BackupEnvelope(
            formatVersion: formatVersion,
            kdf: kdfIdentifier,
            iterations: iterations,
            salt: saltBase64,
            nonce: nonceBase64,
            ciphertext: sealed.ciphertext.base64EncodedString(),
            tag: sealed.tag.base64EncodedString()
        )

        do {
            return try VaultJSONCoding.makePrettyEncoder().encode(envelope)
        } catch {
            throw .storageError("Failed to encode backup envelope: \(error.localizedDescription)")
        }
    }

    internal static func decrypt(
        data: Data,
        passphrase: SecretMaterial,
        minAcceptedIterations: Int = minAcceptedPBKDF2Iterations
    ) throws(VaultError) -> BackupPayload {
        guard data.count <= maxBackupFileBytes else {
            throw .backupInvalidFormat("Backup archive exceeds 16 MiB limit")
        }

        let decoder = VaultJSONCoding.makeDecoder()
        let envelope: BackupEnvelope
        do {
            envelope = try decoder.decode(BackupEnvelope.self, from: data)
        } catch {
            throw .backupInvalidFormat("Malformed backup envelope JSON")
        }

        guard envelope.formatVersion == formatVersion else {
            throw .backupInvalidFormat("Unsupported backup format version \(envelope.formatVersion)")
        }
        guard envelope.kdf == kdfIdentifier else {
            throw .backupInvalidFormat("Unsupported backup KDF '\(envelope.kdf)'")
        }
        guard (minAcceptedIterations...maxAcceptedPBKDF2Iterations).contains(envelope.iterations) else {
            throw .backupInvalidFormat("Unsupported PBKDF2 iteration count \(envelope.iterations)")
        }

        guard let salt = Data(base64Encoded: envelope.salt), salt.count == saltByteCount else {
            throw .backupInvalidFormat("Invalid backup salt")
        }
        guard let nonceBytes = Data(base64Encoded: envelope.nonce), nonceBytes.count == nonceByteCount else {
            throw .backupInvalidFormat("Invalid backup nonce")
        }
        guard let ciphertext = Data(base64Encoded: envelope.ciphertext) else {
            throw .backupInvalidFormat("Invalid backup ciphertext encoding")
        }
        guard let tag = Data(base64Encoded: envelope.tag), tag.count == tagByteCount else {
            throw .backupInvalidFormat("Invalid backup authentication tag")
        }

        let sealedBox: AES.GCM.SealedBox
        do {
            let nonce = try AES.GCM.Nonce(data: nonceBytes)
            sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        } catch {
            throw .backupInvalidFormat("Invalid AES-GCM envelope parameters")
        }

        let key = try deriveKey(passphrase: passphrase, salt: salt, iterations: envelope.iterations)
        let aad = makeAAD(
            formatVersion: envelope.formatVersion,
            kdf: envelope.kdf,
            iterations: envelope.iterations,
            saltBase64: envelope.salt
        )

        var plaintext: Data
        do {
            plaintext = try AES.GCM.open(sealedBox, using: key, authenticating: aad)
        } catch {
            throw .backupDecryptionFailed
        }
        defer {
            if !plaintext.isEmpty {
                plaintext.resetBytes(in: 0..<plaintext.count)
            }
        }

        let payload: BackupPayload
        do {
            payload = try decoder.decode(BackupPayload.self, from: plaintext)
        } catch {
            throw .backupInvalidFormat("Corrupt decrypted backup payload")
        }

        guard payload.formatVersion == formatVersion else {
            throw .backupInvalidFormat("Unsupported backup payload version \(payload.formatVersion)")
        }
        return payload
    }

    internal static func makeAAD(
        formatVersion: Int,
        kdf: String,
        iterations: Int,
        saltBase64: String
    ) -> Data {
        Data("osx-secret-vault-backup:v\(formatVersion):\(kdf):\(iterations):\(saltBase64)".utf8)
    }

    private static func deriveKey(
        passphrase: SecretMaterial,
        salt: Data,
        iterations: Int
    ) throws(VaultError) -> SymmetricKey {
        guard iterations > 0, iterations <= Int(UInt32.max) else {
            throw .backupInvalidFormat("Invalid PBKDF2 iteration count")
        }

        var derived = Data(count: derivedKeyByteCount)
        defer {
            derived.resetBytes(in: 0..<derived.count)
        }

        let status: Int32 = passphrase.withRawBytes { passData in
            passData.withUnsafeBytes { passBuffer in
                salt.withUnsafeBytes { saltBuffer in
                    derived.withUnsafeMutableBytes { outBuffer in
                        CCKeyDerivationPBKDF(
                            CCPBKDFAlgorithm(kCCPBKDF2),
                            passBuffer.baseAddress?.assumingMemoryBound(to: Int8.self),
                            passBuffer.count,
                            saltBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            saltBuffer.count,
                            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                            UInt32(iterations),
                            outBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            derivedKeyByteCount
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess else {
            throw .storageError("PBKDF2 key derivation failed (status \(status))")
        }
        return SymmetricKey(data: derived)
    }

    private static func randomBytes(count: Int) throws(VaultError) -> Data {
        var bytes = Data(count: count)
        let status: OSStatus = bytes.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else {
                return errSecParam
            }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else {
            throw .storageError("SecRandomCopyBytes failed (status \(status))")
        }
        return bytes
    }
}
