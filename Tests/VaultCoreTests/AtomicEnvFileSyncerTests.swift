import Darwin
import Foundation
import XCTest
@testable import VaultCore
import VaultDomain

final class AtomicEnvFileSyncerTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("env-syncer-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    func testSymlinkTargetIsRejectedWithoutModifyingDecoyFile() async throws {
        let decoyURL = tempDir.appendingPathComponent("decoy.env")
        let linkURL = tempDir.appendingPathComponent("linked.env")
        let decoyContent = "DECOY_KEY='stay-safe'\n"
        try decoyContent.write(to: decoyURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(symlink(decoyURL.path, linkURL.path), 0)

        let syncer = AtomicEnvFileSyncer()
        let target = EnvSyncTarget(
            filePath: try AbsoluteFilePath(linkURL.path),
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .dotenv
        )
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let status = await syncer.sync(
            target: target,
            keyID: KeyID(),
            secret: try SecretMaterial("sk-new-secret-1234567890"),
            at: now
        )

        guard case .failed(let failedAt, .symlinkTargetRejected) = status else {
            XCTFail("Expected .symlinkTargetRejected, got \(status)")
            return
        }
        XCTAssertEqual(failedAt, now)
        XCTAssertEqual(try String(contentsOf: decoyURL, encoding: .utf8), decoyContent)
    }

    func testMissingParentDirectoryReturnsTypedFailure() async throws {
        let missingPath = tempDir
            .appendingPathComponent("does-not-exist", isDirectory: true)
            .appendingPathComponent(".env")
        let syncer = AtomicEnvFileSyncer()
        let target = EnvSyncTarget(
            filePath: try AbsoluteFilePath(missingPath.path),
            variableName: try EnvVarName("API_KEY"),
            format: .dotenv
        )

        let status = await syncer.sync(
            target: target,
            keyID: KeyID(),
            secret: try SecretMaterial("sk-missing-parent-12345678"),
            at: Date()
        )
        guard case .failed(_, .parentDirectoryMissing) = status else {
            XCTFail("Expected .parentDirectoryMissing, got \(status)")
            return
        }
    }

    func testPreservesExistingModeAndNoOpsWhenBytesUnchanged() async throws {
        let envURL = tempDir.appendingPathComponent(".env")
        let original = "# keep comment\nOTHER=1\nOPENAI_API_KEY='sk-old'\n"
        try original.write(to: envURL, atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(envURL.path, 0o640), 0)

        let syncer = AtomicEnvFileSyncer()
        let target = EnvSyncTarget(
            filePath: try AbsoluteFilePath(envURL.path),
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .dotenv
        )
        let keyID = KeyID()
        let secret = try SecretMaterial("sk-updated-0640-value-12345678")
        let t1 = Date(timeIntervalSince1970: 1_700_000_000)

        let first = await syncer.sync(target: target, keyID: keyID, secret: secret, at: t1)
        XCTAssertEqual(first, .synced(keyID: keyID, at: t1))

        let content = try String(contentsOf: envURL, encoding: .utf8)
        XCTAssertEqual(content, "# keep comment\nOTHER=1\nOPENAI_API_KEY='sk-updated-0640-value-12345678'\n")

        var st1 = stat()
        XCTAssertEqual(lstat(envURL.path, &st1), 0)
        XCTAssertEqual(st1.st_mode & 0o777, 0o640)

        try await Task.sleep(for: .milliseconds(25))
        let t2 = Date(timeIntervalSince1970: 1_700_000_010)
        let second = await syncer.sync(target: target, keyID: keyID, secret: secret, at: t2)
        XCTAssertEqual(second, .unchanged(keyID: keyID, at: t2))

        var st2 = stat()
        XCTAssertEqual(lstat(envURL.path, &st2), 0)
        XCTAssertEqual(st1.st_ino, st2.st_ino)
        XCTAssertEqual(st1.st_mtimespec.tv_sec, st2.st_mtimespec.tv_sec)
        XCTAssertEqual(st1.st_mtimespec.tv_nsec, st2.st_mtimespec.tv_nsec)
    }

    func testNewFileGetsMode0600AndSupportsShellExport() async throws {
        let envURL = tempDir.appendingPathComponent("exports.sh")
        let syncer = AtomicEnvFileSyncer()
        let target = EnvSyncTarget(
            filePath: try AbsoluteFilePath(envURL.path),
            variableName: try EnvVarName("ANTHROPIC_API_KEY"),
            format: .shellExport
        )
        let keyID = KeyID()
        let t1 = Date(timeIntervalSince1970: 1_700_000_100)

        let status = await syncer.sync(
            target: target,
            keyID: keyID,
            secret: try SecretMaterial("sk-ant-$special`123"),
            at: t1
        )
        XCTAssertEqual(status, .synced(keyID: keyID, at: t1))

        var st = stat()
        XCTAssertEqual(lstat(envURL.path, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)

        let content = try String(contentsOf: envURL, encoding: .utf8)
        XCTAssertEqual(content, "export ANTHROPIC_API_KEY=\"sk-ant-\\$special\\`123\"\n")
    }

    func testMultilineSecretRejectedWithoutCreatingOrMutatingFile() async throws {
        let envURL = tempDir.appendingPathComponent("multiline.env")
        let original = "OPENAI_API_KEY='sk-safe'\n"
        try original.write(to: envURL, atomically: true, encoding: .utf8)

        let syncer = AtomicEnvFileSyncer()
        let target = EnvSyncTarget(
            filePath: try AbsoluteFilePath(envURL.path),
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .dotenv
        )

        let status = await syncer.sync(
            target: target,
            keyID: KeyID(),
            secret: try SecretMaterial("sk-line-1\nINJECTED=1"),
            at: Date()
        )
        guard case .failed(_, .unsupportedMultilineSecret) = status else {
            XCTFail("Expected .unsupportedMultilineSecret, got \(status)")
            return
        }
        XCTAssertEqual(try String(contentsOf: envURL, encoding: .utf8), original)
    }

    func testConcurrentUpdatesToDifferentVariablesInOneEnvFileNeverClobber() async throws {
        let envURL = tempDir.appendingPathComponent("shared.env")
        try "# Shared project env\nSTATIC_FLAG=true\n".write(to: envURL, atomically: true, encoding: .utf8)

        let syncer = AtomicEnvFileSyncer()
        let filePath = try AbsoluteFilePath(envURL.path)
        let pairs: [(String, String)] = [
            ("OPENAI_API_KEY", "sk-openai-111122223333"),
            ("ANTHROPIC_API_KEY", "sk-anthropic-444455556666"),
            ("GEMINI_API_KEY", "sk-gemini-777788889999"),
            ("DEEPSEEK_API_KEY", "sk-deepseek-000011112222"),
        ]

        await withTaskGroup(of: EnvSyncStatus.self) { group in
            for (varName, secretValue) in pairs {
                group.addTask {
                    let target = EnvSyncTarget(
                        filePath: filePath,
                        variableName: try! EnvVarName(varName),
                        format: .dotenv
                    )
                    return await syncer.sync(
                        target: target,
                        keyID: KeyID(),
                        secret: try! SecretMaterial(secretValue),
                        at: Date()
                    )
                }
            }
            for await status in group {
                if case .synced = status {
                    continue
                }
                XCTFail("Expected .synced status, got \(status)")
            }
        }

        let finalContent = try String(contentsOf: envURL, encoding: .utf8)
        XCTAssertTrue(finalContent.contains("# Shared project env"))
        XCTAssertTrue(finalContent.contains("STATIC_FLAG=true"))
        for (varName, secretValue) in pairs {
            XCTAssertTrue(
                finalContent.contains("\(varName)='\(secretValue)'"),
                "Missing variable \(varName) in:\n\(finalContent)"
            )
        }
    }
}
