import SwiftUI
import VaultCore
import VaultDomain

public struct PoolEditorSheet: View {
    private enum PolicySelection: String, CaseIterable, Identifiable {
        case autoApprove = "Auto-Approve"
        case perSession = "Approve Per Session"
        case eachTime = "Approve Each Time"
        case hidden = "Hidden from MCP"

        var id: String { rawValue }
    }

    private enum CooldownPreset: Int, CaseIterable, Identifiable {
        case oneMinute = 60
        case fiveMinutes = 300
        case fifteenMinutes = 900
        case oneHour = 3600
        case sixHours = 21_600
        case oneDay = 86_400

        var id: Int { rawValue }

        var label: String {
            switch self {
            case .oneMinute: return "1 minute"
            case .fiveMinutes: return "5 minutes"
            case .fifteenMinutes: return "15 minutes"
            case .oneHour: return "60 minutes"
            case .sixHours: return "6 hours"
            case .oneDay: return "24 hours"
            }
        }
    }

    private enum SessionPreset: Int, CaseIterable, Identifiable {
        case fifteenMinutes = 900
        case oneHour = 3600
        case eightHours = 28_800

        var id: Int { rawValue }

        var label: String {
            switch self {
            case .fifteenMinutes: return "15 minutes"
            case .oneHour: return "1 hour"
            case .eightHours: return "8 hours"
            }
        }

        var sessionDuration: SessionDuration {
            switch self {
            case .fifteenMinutes: return .fifteenMinutes
            case .oneHour: return .oneHour
            case .eightHours: return .eightHours
            }
        }
    }

    @Environment(\.dismiss) private var dismiss
    @Bindable public var model: VaultAppModel
    public let editingPool: SecretPool?

    @State private var displayName: String
    @State private var slugText: String
    @State private var didManuallyEditSlug: Bool
    @State private var note: String
    @State private var policySelection: PolicySelection
    @State private var sessionPreset: SessionPreset
    @State private var cooldownPreset: CooldownPreset
    @State private var validationMessage: String?

    public init(model: VaultAppModel, editingPool: SecretPool?) {
        self.model = model
        self.editingPool = editingPool
        _displayName = State(initialValue: editingPool?.displayName ?? "")
        _slugText = State(initialValue: editingPool?.slug.rawValue ?? "")
        _didManuallyEditSlug = State(initialValue: editingPool != nil)
        _note = State(initialValue: editingPool?.note ?? "")

        let initialPolicy: PolicySelection
        let initialSession: SessionPreset
        if let policy = editingPool?.accessPolicy {
            switch policy {
            case .autoApprove:
                initialPolicy = .autoApprove
                initialSession = .fifteenMinutes
            case .requireApprovalPerSession(let duration):
                initialPolicy = .perSession
                initialSession = SessionPreset(rawValue: duration.seconds) ?? .fifteenMinutes
            case .requireApprovalEachTime:
                initialPolicy = .eachTime
                initialSession = .fifteenMinutes
            case .hidden:
                initialPolicy = .hidden
                initialSession = .fifteenMinutes
            }
        } else {
            initialPolicy = .autoApprove
            initialSession = .fifteenMinutes
        }
        _policySelection = State(initialValue: initialPolicy)
        _sessionPreset = State(initialValue: initialSession)

        let baseSec = editingPool?.cooldownPolicy.baseSeconds ?? CooldownPreset.oneHour.rawValue
        _cooldownPreset = State(initialValue: CooldownPreset(rawValue: baseSec) ?? .oneHour)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text(editingPool == nil ? "New Secret Pool" : "Edit Secret Pool")
                    .font(.title3.bold())
                Text("Configure how coding agents identify this pool and how exhausted keys recover.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Form {
                TextField("Display Name", text: $displayName, prompt: Text("OpenAI Coding"))
                    .onChange(of: displayName) { _, newValue in
                        if !didManuallyEditSlug {
                            slugText = Self.slugify(newValue)
                        }
                    }

                VStack(alignment: .leading, spacing: 4) {
                    TextField("Pool Slug", text: $slugText, prompt: Text("openai-coding"))
                        .font(.system(.body, design: .monospaced))
                        .onChange(of: slugText) { _, newValue in
                            if editingPool == nil && newValue != Self.slugify(displayName) {
                                didManuallyEditSlug = true
                            }
                        }
                    Text("Used by MCP tools (lowercase letters, digits, hyphens, underscores).")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                TextField("Note (optional)", text: $note, prompt: Text("Primary keys for local agents"))

                Picker("MCP Access Policy", selection: $policySelection) {
                    ForEach(PolicySelection.allCases) { option in
                        Text(option.rawValue).tag(option)
                    }
                }

                if policySelection == .perSession {
                    Picker("Session Duration", selection: $sessionPreset) {
                        ForEach(SessionPreset.allCases) { option in
                            Text(option.label).tag(option)
                        }
                    }
                }

                Picker("Base Cooldown", selection: $cooldownPreset) {
                    ForEach(CooldownPreset.allCases) { option in
                        Text(option.label).tag(option)
                    }
                }
            }
            .formStyle(.grouped)

            if let errorText = validationMessage ?? model.bannerError {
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
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Button(editingPool == nil ? "Create Pool" : "Save Changes") {
                    save()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(model.isBusy)
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    private func save() {
        validationMessage = nil
        let trimmedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            validationMessage = "Pool display name cannot be empty."
            return
        }

        let slug: PoolSlug
        do {
            slug = try PoolSlug(slugText.trimmingCharacters(in: .whitespacesAndNewlines))
        } catch {
            validationMessage = VaultAppModel.formatValidationError(error)
            return
        }

        let policy: MCPAccessPolicy
        switch policySelection {
        case .autoApprove:
            policy = .autoApprove
        case .perSession:
            policy = .requireApprovalPerSession(duration: sessionPreset.sessionDuration)
        case .eachTime:
            policy = .requireApprovalEachTime
        case .hidden:
            policy = .hidden
        }

        let cooldownDuration: CooldownDuration
        do {
            cooldownDuration = try CooldownDuration(seconds: cooldownPreset.rawValue)
        } catch {
            validationMessage = VaultAppModel.formatValidationError(error)
            return
        }
        let cooldownPolicy = CooldownPolicy(baseCooldown: cooldownDuration)

        Task {
            if let existing = editingPool {
                let ok = await model.run { vault in
                    _ = try await vault.updatePool(
                        id: existing.id,
                        UpdatePoolInput(
                            slug: slug,
                            displayName: trimmedName,
                            note: note.trimmingCharacters(in: .whitespacesAndNewlines),
                            accessPolicy: policy,
                            cooldownPolicy: cooldownPolicy,
                            envSyncTargets: existing.envSyncTargets
                        )
                    )
                }
                if ok { dismiss() }
            } else {
                var createdPool: SecretPool?
                let ok = await model.run { vault in
                    createdPool = try await vault.createPool(
                        CreatePoolInput(
                            slug: slug,
                            displayName: trimmedName,
                            note: note.trimmingCharacters(in: .whitespacesAndNewlines),
                            accessPolicy: policy,
                            cooldownPolicy: cooldownPolicy
                        )
                    )
                }
                if ok {
                    if let createdPool {
                        model.selectedSection = .pool(createdPool.id)
                    }
                    dismiss()
                }
            }
        }
    }

    private static func slugify(_ raw: String) -> String {
        var result = ""
        var lastWasDash = false
        for scalar in raw.lowercased().unicodeScalars {
            if (0x61...0x7A).contains(scalar.value) || (0x30...0x39).contains(scalar.value) {
                result.unicodeScalars.append(scalar)
                lastWasDash = false
            } else if scalar.value == 0x5F {
                if !result.isEmpty {
                    result.append("_")
                    lastWasDash = false
                }
            } else if !result.isEmpty && !lastWasDash {
                result.append("-")
                lastWasDash = true
            }
        }
        while result.hasSuffix("-") {
            result.removeLast()
        }
        return String(result.prefix(PoolSlug.maxLength))
    }
}
