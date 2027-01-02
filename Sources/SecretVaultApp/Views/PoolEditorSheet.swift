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

    private enum CooldownOption: Hashable, Identifiable {
        case preset(CooldownPreset)
        case custom(Int)

        var id: Int { seconds }

        var seconds: Int {
            switch self {
            case .preset(let preset): return preset.rawValue
            case .custom(let seconds): return seconds
            }
        }

        var label: String {
            switch self {
            case .preset(let preset):
                return preset.label
            case .custom(let seconds):
                return "Custom (\(VaultAppModel.formatDuration(seconds)))"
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

    private enum SessionOption: Hashable, Identifiable {
        case preset(SessionPreset)
        case custom(SessionDuration)

        var id: Int { sessionDuration.seconds }

        var sessionDuration: SessionDuration {
            switch self {
            case .preset(let preset): return preset.sessionDuration
            case .custom(let duration): return duration
            }
        }

        var label: String {
            switch self {
            case .preset(let preset):
                return preset.label
            case .custom(let duration):
                return "Custom (\(VaultAppModel.formatDuration(duration.seconds)))"
            }
        }
    }

    private enum CircuitBreakerPreset: CaseIterable, Hashable {
        case fivePerMinute
        case tenPerMinute
        case thirtyPerMinute

        var maxRotations: Int {
            switch self {
            case .fivePerMinute: return 5
            case .tenPerMinute: return 10
            case .thirtyPerMinute: return 30
            }
        }

        var windowSeconds: Int { 60 }

        var policy: RotationCircuitBreakerPolicy {
            do {
                return try RotationCircuitBreakerPolicy(
                    maxRotations: maxRotations,
                    windowSeconds: windowSeconds
                )
            } catch {
                return .default
            }
        }

        var label: String {
            "\(maxRotations) / 1m"
        }

        init?(policy: RotationCircuitBreakerPolicy) {
            guard policy.windowSeconds == 60 else { return nil }
            switch policy.maxRotations {
            case 5: self = .fivePerMinute
            case 10: self = .tenPerMinute
            case 30: self = .thirtyPerMinute
            default: return nil
            }
        }
    }

    private enum CircuitBreakerOption: Hashable, Identifiable {
        case off
        case preset(CircuitBreakerPreset)
        case custom(RotationCircuitBreakerPolicy)

        var id: String {
            switch self {
            case .off:
                return "off"
            case .preset(let preset):
                return "preset:\(preset.maxRotations):\(preset.windowSeconds)"
            case .custom(let policy):
                return "custom:\(policy.maxRotations):\(policy.windowSeconds)"
            }
        }

        var policy: RotationCircuitBreakerPolicy? {
            switch self {
            case .off:
                return nil
            case .preset(let preset):
                return preset.policy
            case .custom(let policy):
                return policy
            }
        }

        var label: String {
            switch self {
            case .off:
                return "Off"
            case .preset(let preset):
                return preset.label
            case .custom(let policy):
                return "Custom (\(policy.maxRotations) / \(VaultAppModel.formatDuration(policy.windowSeconds)))"
            }
        }
    }

    @Environment(\.dismiss) private var dismiss
    @Bindable public var model: VaultAppModel
    public let editingPool: SecretPool?

    private let customSessionDuration: SessionDuration?
    private let customCooldownSeconds: Int?
    private let customCircuitBreaker: RotationCircuitBreakerPolicy?

    @State private var displayName: String
    @State private var slugText: String
    @State private var didManuallyEditSlug: Bool
    @State private var note: String
    @State private var policySelection: PolicySelection
    @State private var sessionSelection: SessionOption
    @State private var cooldownSelection: CooldownOption
    @State private var circuitBreakerSelection: CircuitBreakerOption
    @State private var localError: String?

    public init(model: VaultAppModel, editingPool: SecretPool?) {
        self.model = model
        self.editingPool = editingPool
        _displayName = State(initialValue: editingPool?.displayName ?? "")
        _slugText = State(initialValue: editingPool?.slug.rawValue ?? "")
        _didManuallyEditSlug = State(initialValue: editingPool != nil)
        _note = State(initialValue: editingPool?.note ?? "")

        let initialPolicy: PolicySelection
        let initialSession: SessionOption
        let detectedCustomSession: SessionDuration?
        if let policy = editingPool?.accessPolicy {
            switch policy {
            case .autoApprove:
                initialPolicy = .autoApprove
                initialSession = .preset(.fifteenMinutes)
                detectedCustomSession = nil
            case .requireApprovalPerSession(let duration):
                initialPolicy = .perSession
                if let preset = SessionPreset(rawValue: duration.seconds) {
                    initialSession = .preset(preset)
                    detectedCustomSession = nil
                } else {
                    initialSession = .custom(duration)
                    detectedCustomSession = duration
                }
            case .requireApprovalEachTime:
                initialPolicy = .eachTime
                initialSession = .preset(.fifteenMinutes)
                detectedCustomSession = nil
            case .hidden:
                initialPolicy = .hidden
                initialSession = .preset(.fifteenMinutes)
                detectedCustomSession = nil
            }
        } else {
            initialPolicy = .autoApprove
            initialSession = .preset(.fifteenMinutes)
            detectedCustomSession = nil
        }
        self.customSessionDuration = detectedCustomSession
        _policySelection = State(initialValue: initialPolicy)
        _sessionSelection = State(initialValue: initialSession)

        if let existingBase = editingPool?.cooldownPolicy.baseSeconds {
            if let preset = CooldownPreset(rawValue: existingBase) {
                self.customCooldownSeconds = nil
                _cooldownSelection = State(initialValue: .preset(preset))
            } else {
                self.customCooldownSeconds = existingBase
                _cooldownSelection = State(initialValue: .custom(existingBase))
            }
        } else {
            self.customCooldownSeconds = nil
            _cooldownSelection = State(initialValue: .preset(.oneHour))
        }

        if let editingPool {
            if let existingBreaker = editingPool.circuitBreaker {
                if let preset = CircuitBreakerPreset(policy: existingBreaker) {
                    self.customCircuitBreaker = nil
                    _circuitBreakerSelection = State(initialValue: .preset(preset))
                } else {
                    self.customCircuitBreaker = existingBreaker
                    _circuitBreakerSelection = State(initialValue: .custom(existingBreaker))
                }
            } else {
                self.customCircuitBreaker = nil
                _circuitBreakerSelection = State(initialValue: .off)
            }
        } else {
            self.customCircuitBreaker = nil
            _circuitBreakerSelection = State(initialValue: .preset(.tenPerMinute))
        }
    }

    private var sessionOptions: [SessionOption] {
        var options = SessionPreset.allCases.map(SessionOption.preset)
        if let customSessionDuration {
            options.insert(.custom(customSessionDuration), at: 0)
        }
        return options
    }

    private var cooldownOptions: [CooldownOption] {
        var options = CooldownPreset.allCases.map(CooldownOption.preset)
        if let customCooldownSeconds {
            options.insert(.custom(customCooldownSeconds), at: 0)
        }
        return options
    }

    private var circuitBreakerOptions: [CircuitBreakerOption] {
        var options: [CircuitBreakerOption] = [.off] + CircuitBreakerPreset.allCases.map(CircuitBreakerOption.preset)
        if let customCircuitBreaker {
            options.insert(.custom(customCircuitBreaker), at: 1)
        }
        return options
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
                    Picker("Session Duration", selection: $sessionSelection) {
                        ForEach(sessionOptions) { option in
                            Text(option.label).tag(option)
                        }
                    }
                }

                Picker("Base Cooldown", selection: $cooldownSelection) {
                    ForEach(cooldownOptions) { option in
                        Text(option.label).tag(option)
                    }
                }

                Picker("Rotation Circuit Breaker", selection: $circuitBreakerSelection) {
                    ForEach(circuitBreakerOptions) { option in
                        Text(option.label).tag(option)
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

            HStack {
                Spacer()
                Button("Cancel") {
                    localError = nil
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
        localError = nil
        let trimmedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            localError = "Pool display name cannot be empty."
            return
        }

        let slug: PoolSlug
        do {
            slug = try PoolSlug(slugText.trimmingCharacters(in: .whitespacesAndNewlines))
        } catch {
            localError = VaultAppModel.formatValidationError(error)
            return
        }

        let policy: MCPAccessPolicy
        switch policySelection {
        case .autoApprove:
            policy = .autoApprove
        case .perSession:
            policy = .requireApprovalPerSession(duration: sessionSelection.sessionDuration)
        case .eachTime:
            policy = .requireApprovalEachTime
        case .hidden:
            policy = .hidden
        }

        let trimmedNote = note.trimmingCharacters(in: .whitespacesAndNewlines)
        let selectedBaseSeconds = cooldownSelection.seconds
        let selectedCircuitBreaker = circuitBreakerSelection.policy

        Task {
            if let existing = editingPool {
                let error = await model.runReturningError { vault in
                    guard let latest = await vault.snapshot().pool(id: existing.id) else {
                        throw VaultError.poolIDNotFound(existing.id)
                    }
                    let resolvedCooldown = try Self.resolvedCooldownPolicy(
                        selectedBaseSeconds: selectedBaseSeconds,
                        existingPolicy: latest.cooldownPolicy
                    )
                    _ = try await vault.updatePool(
                        id: latest.id,
                        UpdatePoolInput(
                            slug: slug,
                            displayName: trimmedName,
                            note: trimmedNote,
                            accessPolicy: policy,
                            cooldownPolicy: resolvedCooldown,
                            circuitBreaker: selectedCircuitBreaker,
                            envSyncTargets: latest.envSyncTargets
                        )
                    )
                }
                if let error {
                    localError = error
                } else {
                    dismiss()
                }
            } else {
                let cooldownPolicy: CooldownPolicy
                do {
                    cooldownPolicy = try Self.resolvedCooldownPolicy(
                        selectedBaseSeconds: selectedBaseSeconds,
                        existingPolicy: nil
                    )
                } catch let error as ValidationError {
                    localError = VaultAppModel.formatValidationError(error)
                    return
                } catch {
                    localError = error.localizedDescription
                    return
                }

                var createdPool: SecretPool?
                let error = await model.runReturningError { vault in
                    createdPool = try await vault.createPool(
                        CreatePoolInput(
                            slug: slug,
                            displayName: trimmedName,
                            note: trimmedNote,
                            accessPolicy: policy,
                            cooldownPolicy: cooldownPolicy,
                            circuitBreaker: selectedCircuitBreaker
                        )
                    )
                }
                if let error {
                    localError = error
                } else {
                    if let createdPool {
                        model.selectedSection = .pool(createdPool.id)
                    }
                    dismiss()
                }
            }
        }
    }

    internal static func resolvedCooldownPolicy(
        selectedBaseSeconds: Int,
        existingPolicy: CooldownPolicy?
    ) throws(ValidationError) -> CooldownPolicy {
        if let existing = existingPolicy {
            if selectedBaseSeconds == existing.baseSeconds {
                return existing
            }
            let adjustedMaxBackoff = max(existing.maxBackoffSeconds, selectedBaseSeconds)
            if let preserved = try? CooldownPolicy(
                baseSeconds: selectedBaseSeconds,
                maxBackoffSeconds: adjustedMaxBackoff,
                minClampSeconds: existing.minClampSeconds,
                maxClampSeconds: existing.maxClampSeconds,
                strikeDecaySeconds: existing.strikeDecaySeconds
            ) {
                return preserved
            }
        }
        let duration = try CooldownDuration(seconds: selectedBaseSeconds)
        return CooldownPolicy(baseCooldown: duration)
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
