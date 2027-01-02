import AppKit
import SwiftUI
import VaultCore
import VaultDomain

public struct EnvTargetsSectionView: View {
    @Bindable public var model: VaultAppModel
    public let pool: SecretPool

    @State private var showingAddForm = false
    @State private var filePathText = ""
    @State private var variableNameText = ""
    @State private var selectedFormat: EnvFileFormat = .dotenv
    @State private var formError: String?

    public init(model: VaultAppModel, pool: SecretPool) {
        self.model = model
        self.pool = pool
    }

    public var body: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(".env & Shell Export Sync (\(pool.envSyncTargets.count))")
                            .font(.headline)
                        Text("Keeps local .env or export files updated atomically whenever the active key changes.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    HStack(spacing: 8) {
                        if !pool.envSyncTargets.isEmpty {
                            Button {
                                Task {
                                    await model.run { vault in
                                        _ = try await vault.retryEnvSync(poolID: pool.id)
                                    }
                                }
                            } label: {
                                Label("Sync Now", systemImage: "arrow.clockwise")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(model.isBusy)
                        }

                        Button {
                            showingAddForm.toggle()
                            formError = nil
                        } label: {
                            Label(showingAddForm ? "Close" : "Add Target", systemImage: showingAddForm ? "xmark" : "plus")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                if showingAddForm {
                    addTargetForm
                }

                if pool.envSyncTargets.isEmpty {
                    Text("No file sync targets configured. Add a .env or shell export target if your local tooling reads keys from a file.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 6)
                } else {
                    VStack(spacing: 8) {
                        ForEach(pool.envSyncTargets) { target in
                            targetRow(target)
                        }
                    }
                }
            }
        }
        .onChange(of: pool.id) { _, _ in
            showingAddForm = false
            filePathText = ""
            variableNameText = ""
            selectedFormat = .dotenv
            formError = nil
        }
    }

    private var addTargetForm: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                TextField("Absolute file path (e.g. /Users/me/project/.env)", text: $filePathText)
                    .font(.system(.callout, design: .monospaced))
                    .textFieldStyle(.roundedBorder)

                Button("Browse...") {
                    chooseFile()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            HStack(spacing: 10) {
                TextField("Variable name (e.g. OPENAI_API_KEY)", text: $variableNameText)
                    .font(.system(.callout, design: .monospaced))
                    .textFieldStyle(.roundedBorder)

                Picker("Format", selection: $selectedFormat) {
                    Text(".env").tag(EnvFileFormat.dotenv)
                    Text("export").tag(EnvFileFormat.shellExport)
                }
                .pickerStyle(.segmented)
                .frame(width: 150)

                Button("Save Target") {
                    addTarget()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(model.isBusy)
            }

            if let formError {
                Text(formError)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
        .padding(12)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private func targetRow(_ target: EnvSyncTarget) -> some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(target.variableName.rawValue)
                        .font(.callout.monospaced().weight(.semibold))
                    StatusPill(
                        text: target.format == .dotenv ? ".env" : "export",
                        tint: .secondary
                    )
                    syncStatusPill(target.lastSyncStatus)
                }

                Text(target.filePath.rawValue)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(target.filePath.rawValue)
            }

            Spacer(minLength: 8)

            Button(role: .destructive) {
                removeTarget(target)
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.isBusy)
            .help("Remove Sync Target")
            .accessibilityLabel("Remove sync target \(target.variableName.rawValue)")
        }
        .padding(10)
        .background(Color.primary.opacity(0.025), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.07), lineWidth: 1)
        )
    }

    private func syncStatusPill(_ status: EnvSyncStatus) -> some View {
        switch status {
        case .pending:
            return StatusPill(text: "Pending", tint: .secondary)
        case .synced:
            return StatusPill(text: "Synced", tint: .green, systemImage: "checkmark.circle.fill")
        case .unchanged:
            return StatusPill(text: "Unchanged", tint: .green, systemImage: "checkmark")
        case .skippedAllExhausted:
            return StatusPill(text: "Skipped · Exhausted", tint: .orange, systemImage: "hourglass")
        case .failed(_, let reason):
            return StatusPill(
                text: "Failed · \(VaultAppModel.formatFailureReason(reason))",
                tint: .red,
                systemImage: "exclamationmark.triangle.fill"
            )
        }
    }

    private func chooseFile() {
        let panel = NSSavePanel()
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = ".env"
        panel.prompt = "Select Target"
        if panel.runModal() == .OK, let url = panel.url {
            filePathText = url.path
        }
    }

    private func addTarget() {
        formError = nil
        let path: AbsoluteFilePath
        let varName: EnvVarName
        do {
            path = try AbsoluteFilePath(filePathText.trimmingCharacters(in: .whitespacesAndNewlines))
            varName = try EnvVarName(variableNameText.trimmingCharacters(in: .whitespacesAndNewlines))
        } catch {
            formError = VaultAppModel.formatValidationError(error)
            return
        }

        let newTarget = EnvSyncTarget(
            filePath: path,
            variableName: varName,
            format: selectedFormat
        )
        let poolID = pool.id

        Task {
            let error = await model.runReturningError { vault in
                guard let latest = await vault.snapshot().pool(id: poolID) else {
                    throw VaultError.poolIDNotFound(poolID)
                }
                let updatedTargets = latest.envSyncTargets + [newTarget]
                _ = try await vault.updatePool(
                    id: latest.id,
                    UpdatePoolInput(
                        slug: latest.slug,
                        displayName: latest.displayName,
                        note: latest.note,
                        accessPolicy: latest.accessPolicy,
                        cooldownPolicy: latest.cooldownPolicy,
                        circuitBreaker: latest.circuitBreaker,
                        envSyncTargets: updatedTargets
                    )
                )
            }
            if let error {
                formError = error
            } else {
                filePathText = ""
                variableNameText = ""
                formError = nil
                showingAddForm = false
            }
        }
    }

    private func removeTarget(_ target: EnvSyncTarget) {
        let poolID = pool.id
        Task {
            await model.run { vault in
                guard let latest = await vault.snapshot().pool(id: poolID) else {
                    throw VaultError.poolIDNotFound(poolID)
                }
                let remaining = latest.envSyncTargets.filter { $0.id != target.id }
                _ = try await vault.updatePool(
                    id: latest.id,
                    UpdatePoolInput(
                        slug: latest.slug,
                        displayName: latest.displayName,
                        note: latest.note,
                        accessPolicy: latest.accessPolicy,
                        cooldownPolicy: latest.cooldownPolicy,
                        circuitBreaker: latest.circuitBreaker,
                        envSyncTargets: remaining
                    )
                )
            }
        }
    }
}
