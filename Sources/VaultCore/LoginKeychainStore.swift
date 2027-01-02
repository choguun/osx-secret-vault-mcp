import Foundation
import Security
import VaultDomain

internal enum KeychainStoreError: Error, Equatable, Sendable {
    case itemNotFound
    case osStatus(OSStatus, operation: String)
    case invalidEncoding

    func asVaultError(keyID: KeyID? = nil) -> VaultError {
        switch self {
        case .itemNotFound:
            if let keyID {
                return .keychainMissingSecret(keyID)
            }
            return .keychainError(status: errSecItemNotFound, operation: "SecItemCopyMatching")
        case .osStatus(let status, let operation):
            return .keychainError(status: status, operation: operation)
        case .invalidEncoding:
            return .storageError("Keychain item does not contain valid UTF-8 secret material")
        }
    }
}

internal protocol KeychainStore: Sendable {
    func save(secret: SecretMaterial, for keyID: KeyID, label: String) throws(KeychainStoreError)
    func read(for keyID: KeyID) throws(KeychainStoreError) -> SecretMaterial
    func delete(for keyID: KeyID) throws(KeychainStoreError)
    func allStoredKeyIDs() throws(KeychainStoreError) -> Set<KeyID>
}

internal final class LoginKeychainStore: KeychainStore {
    internal static let defaultServiceName = "com.choguun.osx-secret-vault-mcp.key.v1"

    private let serviceName: String

    internal init(serviceName: String = LoginKeychainStore.defaultServiceName) {
        self.serviceName = serviceName
    }

    func save(secret: SecretMaterial, for keyID: KeyID, label: String) throws(KeychainStoreError) {
        let secretData = secret.withRawBytes { $0 }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: keyID.rawValue.uuidString,
        ]
        let attributesToUpdate: [String: Any] = [
            kSecAttrLabel as String: label,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: secretData,
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributesToUpdate as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw .osStatus(updateStatus, operation: "SecItemUpdate")
        }

        var addQuery = query
        addQuery[kSecAttrLabel as String] = label
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        addQuery[kSecValueData as String] = secretData

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return
        }
        if addStatus == errSecDuplicateItem {
            let retryStatus = SecItemUpdate(query as CFDictionary, attributesToUpdate as CFDictionary)
            guard retryStatus == errSecSuccess else {
                throw .osStatus(retryStatus, operation: "SecItemUpdate")
            }
            return
        }
        throw .osStatus(addStatus, operation: "SecItemAdd")
    }

    func read(for keyID: KeyID) throws(KeychainStoreError) -> SecretMaterial {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: keyID.rawValue.uuidString,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            throw .itemNotFound
        }
        guard status == errSecSuccess else {
            throw .osStatus(status, operation: "SecItemCopyMatching")
        }
        guard let data = result as? Data else {
            throw .invalidEncoding
        }

        do {
            return try SecretMaterial(utf8Bytes: data)
        } catch {
            throw .invalidEncoding
        }
    }

    func delete(for keyID: KeyID) throws(KeychainStoreError) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: keyID.rawValue.uuidString,
        ]

        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw .osStatus(status, operation: "SecItemDelete")
        }
    }

    func allStoredKeyIDs() throws(KeychainStoreError) -> Set<KeyID> {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess else {
            throw .osStatus(status, operation: "SecItemCopyMatching(attributes)")
        }

        let items: [[String: Any]]
        if let array = result as? [[String: Any]] {
            items = array
        } else if let single = result as? [String: Any] {
            items = [single]
        } else {
            return []
        }

        var ids: Set<KeyID> = []
        ids.reserveCapacity(items.count)
        for item in items {
            if let account = item[kSecAttrAccount as String] as? String,
               let uuid = UUID(uuidString: account) {
                ids.insert(KeyID(uuid))
            }
        }
        return ids
    }

    internal static func describeStatus(_ status: Int32) -> String {
        switch status {
        case errSecInteractionNotAllowed:
            return "Login Keychain is locked or non-interactive. Unlock your Login Keychain in Keychain Access and retry."
        case errSecUserCanceled:
            return "Keychain access was canceled by the user."
        case errSecAuthFailed:
            return "Keychain authentication failed. Verify your Login Keychain password and retry."
        default:
            if let message = SecCopyErrorMessageString(status, nil) as String?, !message.isEmpty {
                return "\(message) (OSStatus \(status))"
            }
            return "OSStatus \(status)"
        }
    }

    internal func deleteAllForService() throws(KeychainStoreError) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
        ]

        for _ in 0..<10_000 {
            let status = SecItemDelete(query as CFDictionary)
            if status == errSecItemNotFound {
                return
            }
            guard status == errSecSuccess else {
                throw .osStatus(status, operation: "SecItemDelete(service)")
            }
        }
    }
}
