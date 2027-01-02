import Foundation
import XCTest
@testable import VaultDomain

final class DomainValidationTests: XCTestCase {
    func testPoolSlugBoundaryValidationAndCodableEnforcement() throws {
        XCTAssertEqual(try PoolSlug("a").rawValue, "a")
        XCTAssertEqual(try PoolSlug("openai-coding_01").rawValue, "openai-coding_01")
        XCTAssertEqual(try PoolSlug(String(repeating: "a", count: 64)).rawValue.count, 64)

        let invalidSlugs = [
            "",
            "OpenAI",
            "-leading-dash",
            "_leading_underscore",
            "has space",
            " openai",
            "openai ",
            "bad.dot",
            String(repeating: "a", count: 65),
        ]
        for raw in invalidSlugs {
            XCTAssertThrowsError(try PoolSlug(raw), "expected rejection for slug '\(raw)'") { error in
                XCTAssertEqual(error as? ValidationError, .invalidPoolSlug(raw))
            }
        }

        let badJSON = Data("\"BAD SLUG\"".utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(PoolSlug.self, from: badJSON))
    }

    func testEnvVarNameValidationAndCodableEnforcement() throws {
        XCTAssertEqual(try EnvVarName("A").rawValue, "A")
        XCTAssertEqual(try EnvVarName("_PRIVATE_1").rawValue, "_PRIVATE_1")
        XCTAssertEqual(try EnvVarName("mixedCase_2").rawValue, "mixedCase_2")

        for raw in ["", "1LEADING_DIGIT", "BAD-HYPHEN", "HAS SPACE", "FOO=BAR", "FOO\0BAR"] {
            XCTAssertThrowsError(try EnvVarName(raw), "expected rejection for var '\(raw)'") { error in
                XCTAssertEqual(error as? ValidationError, .invalidEnvVarName(raw))
            }
        }

        let badJSON = Data("\"1INVALID\"".utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(EnvVarName.self, from: badJSON))
    }

    func testAbsoluteFilePathStandardizationAndRejection() throws {
        let normalized = try AbsoluteFilePath("/tmp/project/../work//.env")
        XCTAssertEqual(normalized.rawValue, "/tmp/work/.env")

        for raw in ["", ".env", "~/secret/.env", "relative/path", "/tmp/bad\0path", "/tmp/bad\npath"] {
            XCTAssertThrowsError(try AbsoluteFilePath(raw), "expected rejection for path '\(raw)'") { error in
                XCTAssertEqual(error as? ValidationError, .invalidAbsolutePath(raw))
            }
        }
    }

    func testCooldownAndSessionDurationBounds() throws {
        XCTAssertEqual(try CooldownDuration(seconds: 5).seconds, 5)
        XCTAssertEqual(try CooldownDuration(seconds: 7 * 24 * 3600).seconds, 7 * 24 * 3600)

        for outOfRange in [-10, 0, 4, 7 * 24 * 3600 + 1] {
            XCTAssertThrowsError(try CooldownDuration(seconds: outOfRange)) { error in
                XCTAssertEqual(error as? ValidationError, .cooldownOutOfRange(seconds: outOfRange))
            }
        }

        XCTAssertEqual(try SessionDuration(seconds: 60).seconds, 60)
        XCTAssertEqual(try SessionDuration(seconds: 24 * 3600).seconds, 24 * 3600)

        for outOfRange in [-1, 0, 59, 24 * 3600 + 1] {
            XCTAssertThrowsError(try SessionDuration(seconds: outOfRange)) { error in
                XCTAssertEqual(error as? ValidationError, .sessionDurationOutOfRange(seconds: outOfRange))
            }
        }

        XCTAssertThrowsError(try JSONDecoder().decode(CooldownDuration.self, from: Data("2".utf8)))
        XCTAssertThrowsError(try JSONDecoder().decode(SessionDuration.self, from: Data("15".utf8)))
    }

    func testSecretMaterialRedactionValidationAndContentEquality() throws {
        let secretA = try SecretMaterial("sk-live-secret-9876543210")
        let secretB = try SecretMaterial("sk-live-secret-9876543210")
        let secretC = try SecretMaterial("sk-live-secret-0000000000")

        XCTAssertEqual(String(describing: secretA), "<redacted>")
        XCTAssertEqual(String(reflecting: secretA), "<redacted>")
        XCTAssertEqual("\(secretA)", "<redacted>")
        XCTAssertTrue(Mirror(reflecting: secretA).children.isEmpty)

        XCTAssertEqual(secretA.exposeUTF8(), "sk-live-secret-9876543210")
        XCTAssertEqual(secretA.withRawBytes { $0.count }, 25)
        XCTAssertTrue(secretA.isContentEqual(to: secretB))
        XCTAssertFalse(secretA.isContentEqual(to: secretC))

        XCTAssertThrowsError(try SecretMaterial("")) { error in
            XCTAssertEqual(error as? ValidationError, .emptySecretMaterial)
        }
        XCTAssertThrowsError(try SecretMaterial("   \t\n ")) { error in
            XCTAssertEqual(error as? ValidationError, .emptySecretMaterial)
        }
        XCTAssertThrowsError(try SecretMaterial("abc\0def")) { error in
            XCTAssertEqual(error as? ValidationError, .secretContainsNullByte)
        }

        let maxPayload = String(repeating: "x", count: SecretMaterial.maxByteCount)
        XCTAssertEqual(try SecretMaterial(maxPayload).byteCount, SecretMaterial.maxByteCount)

        let oversizedPayload = String(repeating: "x", count: SecretMaterial.maxByteCount + 1)
        XCTAssertThrowsError(try SecretMaterial(oversizedPayload)) { error in
            XCTAssertEqual(
                error as? ValidationError,
                .secretTooLarge(
                    byteCount: SecretMaterial.maxByteCount + 1,
                    maxBytes: SecretMaterial.maxByteCount
                )
            )
        }

        XCTAssertThrowsError(try SecretMaterial(utf8Bytes: Data([0xFF, 0xFE]))) { error in
            XCTAssertEqual(error as? ValidationError, .invalidUTF8Secret)
        }
    }

    func testKeyFingerprintMasksShortAndLongSecretsSafely() throws {
        let longKey = try SecretMaterial("sk-proj-1234567890abcd")
        XCTAssertEqual(KeyFingerprint.derive(from: longKey).maskedDisplay, "sk-p...abcd")

        let sixteenChars = try SecretMaterial("sk-1234567890abc")
        XCTAssertEqual(KeyFingerprint.derive(from: sixteenChars).maskedDisplay, "sk-1...0abc")

        let fifteenChars = try SecretMaterial("123456789012345")
        XCTAssertEqual(KeyFingerprint.derive(from: fifteenChars).maskedDisplay, "••••2345")

        let twelveChars = try SecretMaterial("123456789012")
        XCTAssertEqual(KeyFingerprint.derive(from: twelveChars).maskedDisplay, "••••9012")

        let elevenChars = try SecretMaterial("12345678901")
        XCTAssertEqual(KeyFingerprint.derive(from: elevenChars).maskedDisplay, "••••01")

        let eightChars = try SecretMaterial("12345678")
        XCTAssertEqual(KeyFingerprint.derive(from: eightChars).maskedDisplay, "••••78")

        let sevenChars = try SecretMaterial("1234567")
        XCTAssertEqual(KeyFingerprint.derive(from: sevenChars).maskedDisplay, "••••")

        let shortKey = try SecretMaterial("abcd")
        XCTAssertEqual(KeyFingerprint.derive(from: shortKey).maskedDisplay, "••••")
    }

    func testCrossPoolEnvSyncOwnershipConflictAndDuplicateSlugRejection() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let targetA = EnvSyncTarget(
            filePath: try AbsoluteFilePath("/tmp/workspace/.env"),
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .dotenv
        )
        let (poolsAfterFirst, poolA) = try PoolStateMachine.createPool(
            in: [],
            input: CreatePoolInput(
                slug: try PoolSlug("pool-a"),
                displayName: "Pool A",
                accessPolicy: .autoApprove,
                envSyncTargets: [targetA]
            ),
            at: now
        )

        XCTAssertThrowsError(
            try PoolStateMachine.createPool(
                in: poolsAfterFirst,
                input: CreatePoolInput(
                    slug: try PoolSlug("pool-a"),
                    displayName: "Duplicate Slug",
                    accessPolicy: .hidden
                ),
                at: now
            )
        ) { error in
            XCTAssertEqual(error as? VaultError, .duplicatePoolSlug(try! PoolSlug("pool-a")))
        }

        let conflictingTarget = EnvSyncTarget(
            filePath: try AbsoluteFilePath("/tmp/sub/../workspace/.env"),
            variableName: try EnvVarName("OPENAI_API_KEY"),
            format: .shellExport
        )
        XCTAssertThrowsError(
            try PoolStateMachine.createPool(
                in: poolsAfterFirst,
                input: CreatePoolInput(
                    slug: try PoolSlug("pool-b"),
                    displayName: "Pool B",
                    accessPolicy: .autoApprove,
                    envSyncTargets: [conflictingTarget]
                ),
                at: now
            )
        ) { error in
            XCTAssertEqual(
                error as? VaultError,
                .duplicateEnvSyncTarget(
                    filePath: conflictingTarget.filePath,
                    variableName: conflictingTarget.variableName,
                    conflictingPool: poolA.slug
                )
            )
        }

        let differentVarSameFile = EnvSyncTarget(
            filePath: try AbsoluteFilePath("/tmp/workspace/.env"),
            variableName: try EnvVarName("ANTHROPIC_API_KEY"),
            format: .dotenv
        )
        let (poolsAfterSecond, _) = try PoolStateMachine.createPool(
            in: poolsAfterFirst,
            input: CreatePoolInput(
                slug: try PoolSlug("pool-b"),
                displayName: "Pool B",
                accessPolicy: .requireApprovalPerSession(duration: .fifteenMinutes),
                envSyncTargets: [differentVarSameFile]
            ),
            at: now
        )
        XCTAssertEqual(poolsAfterSecond.count, 2)
        XCTAssertNoThrow(try PoolStateMachine.validateAllPoolInvariants(poolsAfterSecond))
    }

    func testVaultSnapshotAndAuditEventCodableRoundTripAndPeerGrantKey() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let peer = AgentPeer(
            pid: 4242,
            executablePath: "/usr/local/bin/claude",
            displayName: "claude",
            viaSelfRelay: true,
            uid: 501,
            reportedClientName: "Claude Code",
            reportedClientVersion: "1.2.3"
        )
        XCTAssertEqual(peer.grantKey, PeerGrantKey(pid: 4242, executablePath: "/usr/local/bin/claude"))

        let (_, initialPool) = try PoolStateMachine.createPool(
            in: [],
            input: CreatePoolInput(
                slug: try PoolSlug("anthropic"),
                displayName: "Anthropic",
                accessPolicy: .requireApprovalPerSession(duration: .oneHour)
            ),
            at: now
        )
        let missingSlot = KeySlot(
            label: "Missing Disabled Key",
            fingerprint: .derive(from: try SecretMaterial("sk-ant-1234567890abcd")),
            availability: .missingFromKeychain(
                detectedAt: now.addingTimeInterval(10),
                prior: .disabled(since: now)
            ),
            createdAt: now
        )
        let pool = try PoolStateMachine.addKey(to: initialPool, slot: missingSlot, at: now).updatedPool
        let snapshot = VaultSnapshot(pools: [pool], evaluatedAt: now)
        XCTAssertEqual(snapshot.schemaVersion, 1)

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        let decodedSnapshot = try decoder.decode(VaultSnapshot.self, from: encoder.encode(snapshot))
        XCTAssertEqual(decodedSnapshot, snapshot)

        let event = AuditEvent(
            timestamp: now,
            caller: .mcpAgent(peer),
            poolID: pool.id,
            poolSlug: pool.slug,
            keyID: KeyID(),
            keyFingerprint: .derive(from: try SecretMaterial("sk-ant-1234567890abcd")),
            epoch: RotationEpoch(2),
            action: .quotaRotated,
            outcome: .succeeded,
            detail: "rate_limit_429"
        )
        let decodedEvent = try decoder.decode(AuditEvent.self, from: encoder.encode(event))
        XCTAssertEqual(decodedEvent, event)
    }

    func testRotationCircuitBreakerPolicyBoundsAndLegacySecretPoolDecoding() throws {
        XCTAssertEqual(RotationCircuitBreakerPolicy.default.maxRotations, 10)
        XCTAssertEqual(RotationCircuitBreakerPolicy.default.windowSeconds, 60)

        let minPolicy = try RotationCircuitBreakerPolicy(maxRotations: 1, windowSeconds: 10)
        XCTAssertEqual(minPolicy.maxRotations, 1)
        XCTAssertEqual(minPolicy.windowSeconds, 10)

        let maxPolicy = try RotationCircuitBreakerPolicy(maxRotations: 1_000, windowSeconds: 86_400)
        XCTAssertEqual(maxPolicy.maxRotations, 1_000)
        XCTAssertEqual(maxPolicy.windowSeconds, 86_400)

        for invalid in [(0, 60), (-1, 60), (1_001, 60), (10, 9), (10, 0), (10, 86_401)] {
            XCTAssertThrowsError(
                try RotationCircuitBreakerPolicy(maxRotations: invalid.0, windowSeconds: invalid.1)
            ) { error in
                if case .invalidCircuitBreakerPolicy = error as? ValidationError {
                } else {
                    XCTFail("Expected invalidCircuitBreakerPolicy for \(invalid), got \(error)")
                }
            }
        }

        let badJSON = Data(#"{"maxRotations":0,"windowSeconds":60}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(RotationCircuitBreakerPolicy.self, from: badJSON))

        let badWindowJSON = Data(#"{"maxRotations":5,"windowSeconds":5}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(RotationCircuitBreakerPolicy.self, from: badWindowJSON))

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let (_, pool) = try PoolStateMachine.createPool(
            in: [],
            input: CreatePoolInput(
                slug: try PoolSlug("legacy-v1"),
                displayName: "Legacy V1",
                accessPolicy: .autoApprove
            ),
            at: now
        )
        let encoded = try JSONEncoder().encode(pool)
        var rawObject = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        )
        rawObject.removeValue(forKey: "circuitBreaker")
        rawObject.removeValue(forKey: "recentRotationTimestamps")
        let legacyJSON = try JSONSerialization.data(withJSONObject: rawObject)

        let decodedLegacy = try JSONDecoder().decode(SecretPool.self, from: legacyJSON)
        XCTAssertNil(decodedLegacy.circuitBreaker)
        XCTAssertEqual(decodedLegacy.recentRotationTimestamps, [])
        XCTAssertEqual(decodedLegacy.slug, pool.slug)
    }
}
