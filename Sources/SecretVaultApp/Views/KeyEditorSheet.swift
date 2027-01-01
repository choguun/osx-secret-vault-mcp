import SwiftUI
import VaultCore
import VaultDomain

public struct KeyEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable public var model: VaultAppModel
    public let pool: SecretPool
    public let editingSlot: KeySlot?

    @State private var label: String
    @State private var secretText = ""
    @State private var resetAvailabilityOnReplace = true
    @State private var localError: String?

    public init(model: VaultAppModel, pool: SecretPool, editingSlot: KeySlot?) {
        self.model = model
        self.pool = pool
        self.editingSlot = editingSlot
        _label = State(initialValue: editingSlot?.label ?? "")
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text(editingSlot == nil ? "Add API Key to \(pool.displayName)" : "Edit API Key")
                    .font(.title3.bold())
                Text("Secret bytes are saved directly to your macOS Login Keychain and never written to vault metadata or audit logs.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Form {
                TextField("Key Label", text: $label, prompt: Text("Primary Key"))

                if let slot = editingSlot {
                    LabeledContent("Current Hint") {
                        Text(slot.fingerprint.maskedDisplay)
                            .font(.body.monospaced())
                            .foregroundStyle(.secondary)
                    }

                    SecureField(
                        "Replace Secret (optional)",
                        text: $secretText,
                        prompt: Text("Leave blank to keep existing Keychain secret")
                    )

                    if !secretText.isEmpty {
                        Toggle("Reset cooldown & mark healthy", isOn: $resetAvailabilityOnReplace)
                    }
                } else {
                    SecureField(
                        "Secret Value",
                        text: $secretText,
                        prompt: Text("sk-...")
                    )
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

            HStack {
                Spacer()
                Button("Cancel") {
                    localError = nil
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Button(editingSlot == nil ? "Add Key" : "Save Key") {
                    save()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(model.isBusy)
            }
        }
        .padding(20)
        .frame(width: 460)
    }

    private func save() {
        localError = nil
        let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLabel.isEmpty else {
            localError = "Key label cannot be empty."
            return
        }

        if let slot = editingSlot {
            let trimmedSecret = secretText
            var replacement: SecretMaterial?
            if !trimmedSecret.isEmpty {
                do {
                    replacement = try SecretMaterial(trimmedSecret)
                } catch {
                    localError = VaultAppModel.formatValidationError(error)
                    return
                }
            }

            model.hideRevealedSecret()
            Task {
                let error = await model.runReturningError { vault in
                    if trimmedLabel != slot.label {
                        _ = try await vault.updateKeyLabel(
                            poolID: pool.id,
                            keyID: slot.id,
                            label: trimmedLabel
                        )
                    }
                    if let replacement {
                        _ = try await vault.replaceKeySecret(
                            poolID: pool.id,
                            keyID: slot.id,
                            secret: replacement,
                            resetAvailability: resetAvailabilityOnReplace
                        )
                    }
                }
                if let error {
                    localError = error
                } else {
                    dismiss()
                }
            }
            return
        }

        let material: SecretMaterial
        do {
            material = try SecretMaterial(secretText)
        } catch {
            localError = VaultAppModel.formatValidationError(error)
            return
        }

        Task {
            let error = await model.runReturningError { vault in
                _ = try await vault.addKey(
                    poolID: pool.id,
                    label: trimmedLabel,
                    secret: material
                )
            }
            if let error {
                localError = error
            } else {
                dismiss()
            }
        }
    }
}
