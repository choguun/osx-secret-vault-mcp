import SwiftUI
import VaultCore
import VaultDomain

public struct PoolDetailView: View {
    @Bindable public var model: VaultAppModel
    public let pool: SecretPool

    @State private var showingEditPool = false
    @State private var showingAddKey = false
    @State private var editingSlot: KeySlot?
    @State private var keyPendingDeletion: KeySlot?
    @State private var confirmingDeletePool = false

    public init(model: VaultAppModel, pool: SecretPool) {
        self.model = model
        self.pool = pool
    }

    private var readiness: PoolReadiness {
        model.readiness(for: pool)
    }

    private var circuitBreakerStatus: CircuitBreakerStatus {
        model.circuitBreakerStatus(for: pool)
    }

    private var activeKeyID: KeyID? {
        model.activeSlotID(for: pool)
    }

    private var eligibleKeyCount: Int {
        pool.slots.filter { PoolStateMachine.isEligible($0, at: model.displayNow) }.count
    }

    private func modalID(_ suffix: String, for poolID: PoolID? = nil) -> String {
        let resolvedID = poolID ?? pool.id
        return "poolDetail.\(resolvedID.rawValue.uuidString).\(suffix)"
    }

    private func clearChildModals(for poolID: PoolID) {
        model.setChildModalActive(modalID("editPool", for: poolID), isActive: false)
        model.setChildModalActive(modalID("addKey", for: poolID), isActive: false)
        model.setChildModalActive(modalID("editSlot", for: poolID), isActive: false)
        model.setChildModalActive(modalID("deletePool", for: poolID), isActive: false)
        model.setChildModalActive(modalID("deleteKey", for: poolID), isActive: false)
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerCard
                keysCard
                EnvTargetsSectionView(model: model, pool: pool)
                    .id(pool.id)
            }
            .padding(22)
        }
        .sheet(isPresented: $showingEditPool) {
            PoolEditorSheet(model: model, editingPool: pool)
        }
        .sheet(isPresented: $showingAddKey) {
            KeyEditorSheet(model: model, pool: pool, editingSlot: nil)
        }
        .sheet(item: $editingSlot) { slot in
            KeyEditorSheet(model: model, pool: pool, editingSlot: slot)
        }
        .alert("Delete Pool '\(pool.displayName)'?", isPresented: $confirmingDeletePool) {
            Button("Cancel", role: .cancel) {}
            Button("Delete Pool", role: .destructive) {
                Task {
                    await model.run { vault in
                        try await vault.deletePool(id: pool.id)
                    }
                }
            }
        } message: {
            Text("This removes the pool metadata and deletes all \(pool.slots.count) stored API keys from the macOS Login Keychain.")
        }
        .alert(
            "Delete API Key?",
            isPresented: Binding(
                get: { keyPendingDeletion != nil },
                set: { isPresented in
                    if !isPresented { keyPendingDeletion = nil }
                }
            ),
            presenting: keyPendingDeletion
        ) { slot in
            Button("Cancel", role: .cancel) {
                keyPendingDeletion = nil
            }
            Button("Delete", role: .destructive) {
                keyPendingDeletion = nil
                if model.revealedSecret?.keyID == slot.id {
                    model.hideRevealedSecret()
                }
                Task {
                    await model.run { vault in
                        try await vault.deleteKey(poolID: pool.id, keyID: slot.id)
                    }
                }
            }
        } message: { slot in
            Text("Delete '\(slot.label)' (\(slot.fingerprint.maskedDisplay)) from '\(pool.displayName)'? Its secret will be permanently removed from the macOS Login Keychain.")
        }
        .onChange(of: showingEditPool) { _, isActive in
            model.setChildModalActive(modalID("editPool"), isActive: isActive)
        }
        .onChange(of: showingAddKey) { _, isActive in
            model.setChildModalActive(modalID("addKey"), isActive: isActive)
        }
        .onChange(of: editingSlot != nil) { _, isActive in
            model.setChildModalActive(modalID("editSlot"), isActive: isActive)
        }
        .onChange(of: confirmingDeletePool) { _, isActive in
            model.setChildModalActive(modalID("deletePool"), isActive: isActive)
        }
        .onChange(of: keyPendingDeletion != nil) { _, isActive in
            model.setChildModalActive(modalID("deleteKey"), isActive: isActive)
        }
        .onChange(of: pool.id) { oldID, _ in
            clearChildModals(for: oldID)
            showingEditPool = false
            showingAddKey = false
            editingSlot = nil
            confirmingDeletePool = false
            keyPendingDeletion = nil
        }
        .onDisappear {
            clearChildModals(for: pool.id)
        }
    }

    private var headerCard: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 10) {
                            Text(pool.displayName)
                                .font(.title2.bold())
                            Text(pool.slug.rawValue)
                                .font(.caption.monospaced().weight(.medium))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.primary.opacity(0.06), in: Capsule())
                        }

                        if !pool.note.isEmpty {
                            Text(pool.note)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Spacer(minLength: 8)

                    HStack(spacing: 8) {
                        Button {
                            showingAddKey = true
                        } label: {
                            Label("Add Key", systemImage: "plus")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.isBusy)

                        Button {
                            Task {
                                await model.run { vault in
                                    _ = try await vault.manualRotate(poolID: pool.id, targetKeyID: nil)
                                }
                            }
                        } label: {
                            Label("Rotate", systemImage: "arrow.triangle.2.circlepath")
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.isBusy || eligibleKeyCount < 2)
                        .accessibilityLabel("Rotate active key for \(pool.displayName)")

                        Button {
                            showingEditPool = true
                        } label: {
                            Text("Edit")
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.isBusy)

                        Button(role: .destructive) {
                            confirmingDeletePool = true
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.isBusy)
                        .help("Delete Pool")
                        .accessibilityLabel("Delete Pool \(pool.displayName)")
                    }
                }

                HStack(spacing: 10) {
                    readinessPill
                    StatusPill(
                        text: VaultAppModel.formatPolicyLabel(pool.accessPolicy),
                        tint: policyTint,
                        systemImage: "shield"
                    )
                    StatusPill(
                        text: "Cooldown \(VaultAppModel.formatDuration(pool.cooldownPolicy.baseSeconds))",
                        tint: .secondary,
                        systemImage: "timer"
                    )
                    StatusPill(
                        text: "Epoch #\(pool.epoch.rawValue)",
                        tint: .secondary
                    )
                    if case .closed(let recentCount, let limit, let windowSeconds) = circuitBreakerStatus {
                        StatusPill(
                            text: "Breaker \(recentCount)/\(limit) · \(VaultAppModel.formatDuration(windowSeconds))",
                            tint: .secondary,
                            systemImage: "bolt.shield"
                        )
                    }
                }

                if case .open(let retryAfterSeconds, let limit, let windowSeconds) = circuitBreakerStatus {
                    HStack(spacing: 10) {
                        StatusPill(
                            text: "Breaker Open · \(VaultAppModel.formatDuration(retryAfterSeconds))",
                            tint: .orange,
                            systemImage: "exclamationmark.shield.fill"
                        )
                        Text("Agent auto-rotation paused after \(limit) rotations in \(VaultAppModel.formatDuration(windowSeconds)).")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                        Spacer(minLength: 8)
                        Button {
                            Task {
                                await model.run { vault in
                                    _ = try await vault.resetCircuitBreaker(poolID: pool.id)
                                }
                            }
                        } label: {
                            Label("Reset Breaker", systemImage: "arrow.counterclockwise")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(model.isBusy)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Color.orange.opacity(0.32), lineWidth: 1)
                    )
                }
            }
        }
    }

    private var readinessPill: some View {
        switch readiness {
        case .empty:
            return StatusPill(text: "Empty", tint: .secondary, systemImage: "tray")
        case .ready(_, let healthyCount, let coolingDownCount):
            let suffix = coolingDownCount > 0 ? " · \(coolingDownCount) cooling" : ""
            return StatusPill(
                text: "Ready · \(healthyCount)/\(pool.slots.count) healthy\(suffix)",
                tint: coolingDownCount > 0 ? .orange : .green,
                systemImage: "checkmark.circle.fill"
            )
        case .allExhausted(let nextRecoveryAt, _):
            let remaining = max(1, Int(nextRecoveryAt.timeIntervalSince(model.displayNow).rounded(.up)))
            return StatusPill(
                text: "All Exhausted · recovers in \(VaultAppModel.formatDuration(remaining))",
                tint: .orange,
                systemImage: "hourglass"
            )
        case .allUnavailable:
            return StatusPill(
                text: "All Unavailable",
                tint: .red,
                systemImage: "exclamationmark.octagon.fill"
            )
        }
    }

    private var policyTint: Color {
        switch pool.accessPolicy {
        case .autoApprove:
            return .green
        case .requireApprovalPerSession:
            return .indigo
        case .requireApprovalEachTime:
            return .orange
        case .hidden:
            return .secondary
        }
    }

    private var keysCard: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("API Keys (\(pool.slots.count))")
                            .font(.headline)
                        Text("Ordered by failover priority. Agents automatically advance to the next healthy key on quota exhaustion.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }

                if pool.slots.isEmpty {
                    VStack(spacing: 10) {
                        Text("No API keys stored in this pool.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Button {
                            showingAddKey = true
                        } label: {
                            Label("Add First API Key", systemImage: "key.fill")
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
                } else {
                    VStack(spacing: 10) {
                        ForEach(Array(pool.slots.enumerated()), id: \.element.id) { index, slot in
                            keySlotRow(slot: slot, index: index)
                        }
                    }
                }
            }
        }
    }

    private func keySlotRow(slot: KeySlot, index: Int) -> some View {
        let availability = model.effectiveAvailability(of: slot)
        let isActive = (activeKeyID == slot.id)
        let isEligible = (availability == .healthy)
        let isDisabled: Bool = {
            if case .disabled = availability { return true }
            return false
        }()
        let canResetCooldown: Bool = {
            switch availability {
            case .coolingDown, .exhausted:
                return true
            default:
                return false
            }
        }()
        let revealed: RevealedSecretState? = {
            if let current = model.revealedSecret,
               current.poolID == pool.id,
               current.keyID == slot.id {
                return current
            }
            return nil
        }()

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 12) {
                VStack(spacing: 2) {
                    Text("#\(index + 1)")
                        .font(.caption.monospacedDigit().weight(.bold))
                        .foregroundStyle(isActive ? .indigo : .secondary)
                    HStack(spacing: 2) {
                        Button {
                            moveSlot(from: index, to: index - 1)
                        } label: {
                            Image(systemName: "chevron.up")
                                .font(.caption2.weight(.semibold))
                                .frame(width: 18, height: 18)
                        }
                        .buttonStyle(.borderless)
                        .disabled(index == 0 || model.isBusy)
                        .help("Move Up")
                        .accessibilityLabel("Move \(slot.label) up")

                        Button {
                            moveSlot(from: index, to: index + 1)
                        } label: {
                            Image(systemName: "chevron.down")
                                .font(.caption2.weight(.semibold))
                                .frame(width: 18, height: 18)
                        }
                        .buttonStyle(.borderless)
                        .disabled(index + 1 >= pool.slots.count || model.isBusy)
                        .help("Move Down")
                        .accessibilityLabel("Move \(slot.label) down")
                    }
                }
                .frame(width: 44)

                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(slot.label)
                            .font(.headline)
                            .lineLimit(1)

                        if isActive {
                            StatusPill(text: "ACTIVE", tint: .indigo, systemImage: "bolt.fill")
                        }

                        availabilityPill(for: availability)

                        Spacer(minLength: 4)
                    }

                    HStack(spacing: 14) {
                        Text(slot.fingerprint.maskedDisplay)
                            .font(.subheadline.monospaced())
                            .foregroundStyle(.secondary)

                        Text("Reads: \(slot.readCount)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)

                        if slot.quotaHitCount > 0 {
                            Text("Quota hits: \(slot.quotaHitCount)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.orange)
                        }

                        if slot.consecutiveStrikes > 0 {
                            Text("Strikes: \(slot.consecutiveStrikes)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            if let revealed {
                revealedSecretBox(revealed)
            }

            HStack(spacing: 8) {
                if !isActive && isEligible {
                    Button {
                        Task {
                            await model.run { vault in
                                _ = try await vault.manualRotate(poolID: pool.id, targetKeyID: slot.id)
                            }
                        }
                    } label: {
                        Label("Set Active", systemImage: "checkmark.circle")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.isBusy)
                }

                Button {
                    if revealed != nil {
                        model.hideRevealedSecret()
                    } else {
                        Task {
                            await model.revealSecretTemporarily(poolID: pool.id, keyID: slot.id)
                        }
                    }
                } label: {
                    Label(revealed == nil ? "Reveal" : "Hide", systemImage: revealed == nil ? "eye" : "eye.slash")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isBusy)
                .accessibilityLabel(revealed == nil ? "Reveal \(slot.label) secret" : "Hide \(slot.label) secret")
                .help(
                    revealed == nil
                        ? "Authenticate with Touch ID or macOS password to reveal this secret"
                        : "Hide revealed secret"
                )

                Button {
                    Task {
                        await model.copySecret(poolID: pool.id, keyID: slot.id)
                    }
                } label: {
                    Label("Copy", systemImage: "doc.on.doc")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isBusy)
                .accessibilityLabel("Copy \(slot.label) secret")
                .help("Authenticate with Touch ID or macOS password to copy this secret")

                if canResetCooldown {
                    Button {
                        Task {
                            await model.run { vault in
                                _ = try await vault.resetCooldown(poolID: pool.id, keyID: slot.id)
                            }
                        }
                    } label: {
                        Label("Reset Cooldown", systemImage: "arrow.counterclockwise")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.isBusy)
                }

                Spacer(minLength: 4)

                Button {
                    Task {
                        await model.run { vault in
                            _ = try await vault.setKeyDisabled(
                                poolID: pool.id,
                                keyID: slot.id,
                                disabled: !isDisabled
                            )
                        }
                    }
                } label: {
                    Text(isDisabled ? "Enable" : "Disable")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isBusy)

                Button {
                    editingSlot = slot
                } label: {
                    Text("Edit")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isBusy)

                Button(role: .destructive) {
                    keyPendingDeletion = slot
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.isBusy)
                .help("Delete Key")
                .accessibilityLabel("Delete key \(slot.label)")
            }
            .padding(.leading, 56)
        }
        .padding(14)
        .background(
            isActive ? Color.indigo.opacity(0.06) : Color.primary.opacity(0.025),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(
                    isActive ? Color.indigo.opacity(0.32) : Color.primary.opacity(0.07),
                    lineWidth: 1
                )
        )
    }

    private func availabilityPill(for availability: KeyAvailability) -> some View {
        switch availability {
        case .healthy:
            return StatusPill(text: "Healthy", tint: .green)
        case .coolingDown(_, let until, let reason, _):
            let remaining = max(1, Int(until.timeIntervalSince(model.displayNow).rounded(.up)))
            let reasonLabel = reason.rawValue.replacingOccurrences(of: "_", with: " ")
            return StatusPill(
                text: "Cooling \(VaultAppModel.formatDuration(remaining)) · \(reasonLabel)",
                tint: .orange,
                systemImage: "hourglass"
            )
        case .exhausted(_, let reason):
            let reasonLabel = reason.rawValue.replacingOccurrences(of: "_", with: " ")
            return StatusPill(
                text: "Exhausted · \(reasonLabel)",
                tint: .red,
                systemImage: "xmark.octagon.fill"
            )
        case .disabled:
            return StatusPill(text: "Disabled", tint: .secondary, systemImage: "pause.circle")
        case .missingFromKeychain:
            return StatusPill(
                text: "Missing from Keychain",
                tint: .red,
                systemImage: "exclamationmark.triangle.fill"
            )
        }
    }

    private func revealedSecretBox(_ revealed: RevealedSecretState) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = max(0, Int(revealed.expiresAt.timeIntervalSince(context.date).rounded(.up)))
            HStack(spacing: 10) {
                Image(systemName: "eye.fill")
                    .foregroundStyle(.orange)
                Text(revealed.exposedValue)
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(2)
                Spacer()
                Text("Hides in \(remaining)s")
                    .font(.caption.monospacedDigit().weight(.medium))
                    .foregroundStyle(.orange)
                Button("Hide") {
                    model.hideRevealedSecret()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(Color.orange.opacity(0.11), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.orange.opacity(0.35), lineWidth: 1)
            )
            .padding(.leading, 56)
        }
    }

    private func moveSlot(from sourceIndex: Int, to destinationIndex: Int) {
        guard pool.slots.indices.contains(sourceIndex),
              pool.slots.indices.contains(destinationIndex),
              sourceIndex != destinationIndex
        else {
            return
        }
        var ids = pool.slots.map(\.id)
        ids.swapAt(sourceIndex, destinationIndex)
        Task {
            await model.run { vault in
                _ = try await vault.reorderKeys(poolID: pool.id, orderedIDs: ids)
            }
        }
    }
}
