import Foundation
import XCTest
@testable import VaultCore
import VaultDomain

final class KeychainIntegrationTests: XCTestCase {
    func testLoginKeychainAddReadUpdateListAndDeleteLifecycle() throws {
        let serviceName = "com.choguun.osx-secret-vault-mcp.test.\(UUID().uuidString.lowercased())"
        let store = LoginKeychainStore(serviceName: serviceName)
        defer {
            try? store.deleteAllForService()
        }

        let key1 = KeyID()
        let key2 = KeyID()
        let secret1 = try SecretMaterial("sk-kc-test-one-1111222233334444")
        let secret1Updated = try SecretMaterial("sk-kc-test-one-updated-55556666")
        let secret2 = try SecretMaterial("sk-kc-test-two-7777888899990000")

        XCTAssertTrue(try store.allStoredKeyIDs().isEmpty)

        XCTAssertThrowsError(try store.read(for: key1)) { error in
            XCTAssertEqual(error as? KeychainStoreError, .itemNotFound)
        }

        try store.save(secret: secret1, for: key1, label: "Key One")
        try store.save(secret: secret2, for: key2, label: "Key Two")

        let read1 = try store.read(for: key1)
        let read2 = try store.read(for: key2)
        XCTAssertTrue(read1.isContentEqual(to: secret1))
        XCTAssertTrue(read2.isContentEqual(to: secret2))

        let listed = try store.allStoredKeyIDs()
        XCTAssertEqual(listed, Set([key1, key2]))

        try store.save(secret: secret1Updated, for: key1, label: "Key One Rotated")
        let readUpdated = try store.read(for: key1)
        XCTAssertTrue(readUpdated.isContentEqual(to: secret1Updated))
        XCTAssertEqual(try store.allStoredKeyIDs(), Set([key1, key2]))

        try store.delete(for: key1)
        try store.delete(for: key1)
        XCTAssertThrowsError(try store.read(for: key1)) { error in
            XCTAssertEqual(error as? KeychainStoreError, .itemNotFound)
        }
        XCTAssertEqual(try store.allStoredKeyIDs(), Set([key2]))

        try store.deleteAllForService()
        XCTAssertTrue(try store.allStoredKeyIDs().isEmpty)
    }
}
