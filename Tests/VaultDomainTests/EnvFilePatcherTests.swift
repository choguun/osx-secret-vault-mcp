import Foundation
import XCTest
@testable import VaultDomain

final class EnvFilePatcherTests: XCTestCase {
    func testDotenvInPlaceReplacementPreservesCommentsBlankLinesAndUnrelatedKeys() throws {
        let existing = """
        # Project environment
        APP_ENV=development

        # OPENAI_API_KEY=commented-out
        OPENAI_API_KEY_BACKUP=keep-this
        OPENAI_API_KEY=sk-old-value
        DATABASE_URL=postgres://localhost/app
        """ + "\n"

        let variable = try EnvVarName("OPENAI_API_KEY")
        let secret = try SecretMaterial("sk-new-secret-12345")
        let patched = try EnvFilePatcher.patch(
            existingContent: existing,
            variable: variable,
            secret: secret,
            format: .dotenv
        )

        let expected = """
        # Project environment
        APP_ENV=development

        # OPENAI_API_KEY=commented-out
        OPENAI_API_KEY_BACKUP=keep-this
        OPENAI_API_KEY='sk-new-secret-12345'
        DATABASE_URL=postgres://localhost/app
        """ + "\n"

        XCTAssertEqual(patched, expected)

        let patchedAgain = try EnvFilePatcher.patch(
            existingContent: patched,
            variable: variable,
            secret: secret,
            format: .dotenv
        )
        XCTAssertEqual(patchedAgain, patched)
    }

    func testShellExportUpdateAndCRLFLineEndingPreservation() throws {
        let existing = "# Shell profile\r\nexport OTHER_KEY=\"keep\"\r\nexport ANTHROPIC_API_KEY=old\r\n"
        let variable = try EnvVarName("ANTHROPIC_API_KEY")
        let secret = try SecretMaterial("sk-ant-9999")

        let patched = try EnvFilePatcher.patch(
            existingContent: existing,
            variable: variable,
            secret: secret,
            format: .shellExport
        )

        let expected = "# Shell profile\r\nexport OTHER_KEY=\"keep\"\r\nexport ANTHROPIC_API_KEY=\"sk-ant-9999\"\r\n"
        XCTAssertEqual(patched, expected)
    }

    func testAppendToEmptyAndUnterminatedFiles() throws {
        let variable = try EnvVarName("OPENAI_API_KEY")
        let secret = try SecretMaterial("sk-first-key")

        let fromEmpty = try EnvFilePatcher.patch(
            existingContent: "",
            variable: variable,
            secret: secret,
            format: .dotenv
        )
        XCTAssertEqual(fromEmpty, "OPENAI_API_KEY='sk-first-key'\n")

        let fromUnterminated = try EnvFilePatcher.patch(
            existingContent: "EXISTING=1",
            variable: variable,
            secret: secret,
            format: .shellExport
        )
        XCTAssertEqual(fromUnterminated, "EXISTING=1\nexport OPENAI_API_KEY=\"sk-first-key\"\n")
    }

    func testEscapesQuotesBackslashesDollarSignsAndBackticks() throws {
        let variable = try EnvVarName("API_KEY")
        let noSingleQuote = try SecretMaterial(#"a\b"c$HOME`id`"#)

        let dotenvSingleQuoted = try EnvFilePatcher.patch(
            existingContent: "",
            variable: variable,
            secret: noSingleQuote,
            format: .dotenv
        )
        XCTAssertEqual(dotenvSingleQuoted, #"API_KEY='a\b"c$HOME`id`'"# + "\n")

        let withSingleQuote = try SecretMaterial(#"it's\a"b$HOME`id`"#)
        let dotenvDoubleQuoted = try EnvFilePatcher.patch(
            existingContent: "",
            variable: variable,
            secret: withSingleQuote,
            format: .dotenv
        )
        XCTAssertEqual(dotenvDoubleQuoted, #"API_KEY="it's\\a\"b\$HOME\`id\`""# + "\n")

        let withCombiningAfterSingleQuote = try SecretMaterial("a'\u{0301}b$HOME")
        let dotenvCombining = try EnvFilePatcher.patch(
            existingContent: "",
            variable: variable,
            secret: withCombiningAfterSingleQuote,
            format: .dotenv
        )
        XCTAssertEqual(dotenvCombining, "API_KEY=\"a'\u{0301}b\\$HOME\"\n")

        let shellExport = try EnvFilePatcher.patch(
            existingContent: "",
            variable: variable,
            secret: noSingleQuote,
            format: .shellExport
        )
        XCTAssertEqual(shellExport, #"export API_KEY="a\\b\"c\$HOME\`id\`""# + "\n")

        let shellExportWithSingleQuote = try EnvFilePatcher.patch(
            existingContent: "",
            variable: variable,
            secret: withSingleQuote,
            format: .shellExport
        )
        XCTAssertEqual(shellExportWithSingleQuote, #"export API_KEY="it's\\a\"b\$HOME\`id\`""# + "\n")
    }

    func testSwitchesBetweenDotenvAndShellExportFormatInPlace() throws {
        let variable = try EnvVarName("API_KEY")
        let secret = try SecretMaterial("sk-switched")

        let toShell = try EnvFilePatcher.patch(
            existingContent: "API_KEY=old\n",
            variable: variable,
            secret: secret,
            format: .shellExport
        )
        XCTAssertEqual(toShell, "export API_KEY=\"sk-switched\"\n")

        let backToDotenv = try EnvFilePatcher.patch(
            existingContent: toShell,
            variable: variable,
            secret: secret,
            format: .dotenv
        )
        XCTAssertEqual(backToDotenv, "API_KEY='sk-switched'\n")
    }

    func testRejectsMultilineSecretsWithLFCRAndCRLF() throws {
        let variable = try EnvVarName("API_KEY")
        for raw in ["line1\nline2", "line1\rline2", "line1\r\nline2"] {
            let secret = try SecretMaterial(raw)
            XCTAssertThrowsError(
                try EnvFilePatcher.patch(
                    existingContent: "API_KEY=old\n",
                    variable: variable,
                    secret: secret,
                    format: .dotenv
                )
            ) { error in
                XCTAssertEqual(error as? EnvPatchError, .unsupportedMultilineSecret)
            }
        }
    }

    func testMatchesIndentedAssignmentsWithLeadingSpacesAndTabs() throws {
        let variable = try EnvVarName("OPENAI_API_KEY")
        let secret = try SecretMaterial("sk-indented-new")

        let indentedDotenv = "  OPENAI_API_KEY=old\nOTHER=1\n"
        let patchedDotenv = try EnvFilePatcher.patch(
            existingContent: indentedDotenv,
            variable: variable,
            secret: secret,
            format: .dotenv
        )
        XCTAssertEqual(patchedDotenv, "OPENAI_API_KEY='sk-indented-new'\nOTHER=1\n")

        let indentedExport = "\t  export   OPENAI_API_KEY=old\nOTHER=1\n"
        let patchedExport = try EnvFilePatcher.patch(
            existingContent: indentedExport,
            variable: variable,
            secret: secret,
            format: .shellExport
        )
        XCTAssertEqual(patchedExport, "export OPENAI_API_KEY=\"sk-indented-new\"\nOTHER=1\n")
    }
}
