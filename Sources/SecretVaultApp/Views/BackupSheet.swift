import AppKit
import SwiftUI
import UniformTypeIdentifiers
import VaultCore
import VaultDomain

public enum BackupSheetMode: String, Identifiable, Equatable, Sendable {
    case export
    case restore

    public var id: String { rawValue }
}

public struct BackupSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable public var model: VaultAppModel
    public let mode: BackupSheetMode

    @State private var passphraseText = ""
    @State private var confirmPassphraseText = ""
    @State private var filePathText = ""
    @State private var restoreMode: BackupRestoreMode = .merge
    @State private var localError: String?
    @State private var localSuccess: String?

    public init(model: VaultAppModel, mode: BackupSheetMode) {
        self.model = model
        self.mode = mode
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text(mode == .export ? "Export Encrypted Backup" : "Import Encrypted Backup")
                    .font(.title3.bold())
                Text(
                    mode == .export
                        ? "Encrypts all pools and Login Keychain secrets with AES-256-GCM and PBKDF2-HMAC-SHA256 (600,000 iterations)."
                        : "Decrypts an .svbackup archive and restores pools and secrets into your macOS Login Keychain."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            Form {
                if mode == .restore {
                    HStack(spacing: 8) {
                        TextField("Backup file (.svbackup)", text: $filePathText)
                            .font(.system(.callout, design: .monospaced))
                        Button("Choose...") {
                            chooseImportFile()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    SecureField("Passphrase", text: $passphraseText, prompt: Text("Enter backup passphrase"))

                    Picker("Restore Mode", selection: $restoreMode) {
                        Text("Merge").tag(BackupRestoreMode.merge)
                        Text("Replace All").tag(BackupRestoreMode.replaceAll)
                    }
                    .pickerStyle(.segmented)

                    Text(
                        restoreMode == .merge
                            ? "Adds imported pools without touching existing pools. Colliding slugs or .env targets are skipped."
                            : "Replaces all existing pools and Keychain keys, and revokes all active MCP approval sessions."
                    )
                    .font(.caption)
                    .foregroundStyle(restoreMode == .replaceAll ? .orange : .secondary)
                } else {
                    SecureField(
                        "Passphrase",
                        text: $passphraseText,
                        prompt: Text("At least 12 characters")
                    )

                    SecureField(
                        "Confirm Passphrase",
                        text: $confirmPassphraseText,
                        prompt: Text("Re-enter passphrase")
                    )

                    HStack(spacing: 8) {
                        TextField("Destination file (.svbackup)", text: $filePathText)
                            .font(.system(.callout, design: .monospaced))
                        Button("Save As...") {
                            chooseExportFile()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .formStyle(.grouped)

            if let errorText = localError {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(errorText)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }

            if let successText = localSuccess {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text(successText)
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }

            HStack {
                Spacer()
                Button(localSuccess == nil ? "Cancel" : "Done") {
                    clearPassphraseFields()
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                if localSuccess == nil {
                    Button(mode == .export ? "Export Backup" : "Import Backup") {
                        submit()
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.isBusy)
                }
            }
        }
        .padding(20)
        .frame(width: 500)
        .onDisappear {
            clearPassphraseFields()
        }
    }

    private func chooseExportFile() {
        let panel = NSSavePanel()
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = "secret-vault-backup.svbackup"
        if let backupType = UTType(filenameExtension: "svbackup") {
            panel.allowedContentTypes = [backupType]
        }
        panel.prompt = "Select Destination"
        if panel.runModal() == .OK, let url = panel.url {
            filePathText = url.path
        }
    }

    private func chooseImportFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if let backupType = UTType(filenameExtension: "svbackup") {
            panel.allowedContentTypes = [backupType, .data]
        }
        panel.prompt = "Choose Backup"
        if panel.runModal() == .OK, let url = panel.url {
            filePathText = url.path
        }
    }

    private func submit() {
        localError = nil
        localSuccess = nil

        let trimmedPath = filePathText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPath.isEmpty else {
            localError = mode == .export
                ? "Choose a destination .svbackup file first."
                : "Choose a .svbackup file to import first."
            return
        }

        let filePath: AbsoluteFilePath
        do {
            filePath = try AbsoluteFilePath(trimmedPath)
        } catch {
            localError = VaultAppModel.formatValidationError(error)
            return
        }

        guard !passphraseText.isEmpty else {
            localError = "Passphrase cannot be empty."
            return
        }

        let passphraseMaterial: SecretMaterial
        do {
            passphraseMaterial = try SecretMaterial(passphraseText)
        } catch {
            localError = VaultAppModel.formatValidationError(error)
            return
        }

        switch mode {
        case .export:
            guard passphraseText.count >= 12 else {
                localError = "Backup passphrase must be at least 12 characters."
                return
            }
            guard passphraseText == confirmPassphraseText else {
                localError = "Passphrases do not match."
                return
            }

            Task {
                let error = await model.runReturningError { vault in
                    try await vault.exportEncryptedBackupToFile(
                        at: filePath,
                        passphrase: passphraseMaterial
                    )
                }
                if let error {
                    localError = error
                } else {
                    clearPassphraseFields()
                    let message = "Encrypted backup exported to \(filePath.fileURL.lastPathComponent)."
                    localSuccess = message
                    model.showStatusMessage(message)
                }
            }

        case .restore:
            let selectedMode = restoreMode
            Task {
                var report: BackupImportReport?
                let error = await model.runReturningError { vault in
                    report = try await vault.importEncryptedBackupFromFile(
                        at: filePath,
                        passphrase: passphraseMaterial,
                        mode: selectedMode
                    )
                }
                if let error {
                    localError = error
                } else if let report {
                    clearPassphraseFields()
                    var parts = [
                        "Imported \(report.importedPoolCount) pool\(report.importedPoolCount == 1 ? "" : "s")",
                        "\(report.importedKeyCount) key\(report.importedKeyCount == 1 ? "" : "s")",
                    ]
                    if !report.skippedPoolSlugs.isEmpty {
                        parts.append("skipped \(report.skippedPoolSlugs.count) existing")
                    }
                    if report.skippedMissingSecretsCount > 0 {
                        parts.append("\(report.skippedMissingSecretsCount) missing secret\(report.skippedMissingSecretsCount == 1 ? "" : "s") omitted")
                    }
                    let summary = parts.joined(separator: ", ") + "."
                    localSuccess = summary
                    model.showStatusMessage(summary)
                }
            }
        }
    }

    private func clearPassphraseFields() {
        passphraseText = ""
        confirmPassphraseText = ""
    }
}
