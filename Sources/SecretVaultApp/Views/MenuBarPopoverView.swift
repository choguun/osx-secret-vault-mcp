import AppKit
import SwiftUI
import VaultCore
import VaultDomain

public struct MenuBarPopoverView: View {
    @Bindable public var model: VaultAppModel
    public let onOpenMainWindow: () -> Void

    public init(
        model: VaultAppModel,
        onOpenMainWindow: @escaping () -> Void
    ) {
        self.model = model
        self.onOpenMainWindow = onOpenMainWindow
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            Divider()

            if let activePrompt = model.approvalCoordinator.activePrompt {
                pendingApprovalCard(activePrompt)
            }

            poolsList

            if !model.activeSessions.isEmpty {
                activeSessionsSummaryBar
            }

            if let error = model.bannerError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .lineLimit(2)
            } else if let notice = model.statusMessage, !notice.isEmpty {
                Text(notice)
                    .font(.caption)
                    .foregroundStyle(.green)
                    .lineLimit(2)
            }

            Divider()
            footer
        }
        .padding(14)
        .frame(width: 360)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var header: some View {
        HStack(spacing: 8) {
            Image(systemName: "key.shield.fill")
                .font(.headline)
                .foregroundStyle(.indigo)
            Text("Secret Vault")
                .font(.headline)
            Spacer()
            MCPStatusPill(status: model.mcpStatus)
                .fixedSize()
        }
    }

    private var poolsList: some View {
        Group {
            if model.snapshot.pools.isEmpty {
                VStack(spacing: 6) {
                    Text("No secret pools configured.")
                        .font(.subheadline.weight(.medium))
                    Text("Open Secret Vault to create a pool and store API keys in the Login Keychain.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 18)
            } else {
                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(model.snapshot.pools) { pool in
                            poolRow(pool)
                        }
                    }
                }
                .frame(maxHeight: 300)
            }
        }
    }

    private func poolRow(_ pool: SecretPool) -> some View {
        let readiness = model.readiness(for: pool)
        let activeSlot: KeySlot? = {
            if case .ready(let active, _, _) = readiness { return active }
            return nil
        }()
        let eligibleCount = pool.slots.filter { PoolStateMachine.isEligible($0, at: model.displayNow) }.count

        let coolingCount: Int = {
            switch readiness {
            case .ready(_, _, let count): return count
            case .allExhausted(_, let count): return count
            case .empty, .allUnavailable: return 0
            }
        }()

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Circle()
                    .fill(readinessColor(for: readiness))
                    .frame(width: 9, height: 9)
                    .accessibilityLabel(readinessAccessibilityLabel(for: readiness))

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(pool.displayName)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        if coolingCount > 0 {
                            StatusPill(text: "\(coolingCount) cooling", tint: .orange)
                        }
                    }
                    Text(poolSubtitle(pool: pool, readiness: readiness))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 6)

                HStack(spacing: 6) {
                    Button {
                        Task {
                            await model.run { vault in
                                _ = try await vault.manualRotate(poolID: pool.id, targetKeyID: nil)
                            }
                        }
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.isBusy || eligibleCount < 2)
                    .help("Rotate Active Key")
                    .accessibilityLabel("Rotate active key for \(pool.displayName)")

                    Button {
                        guard let activeSlot else { return }
                        Task {
                            await model.copySecret(poolID: pool.id, keyID: activeSlot.id)
                        }
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.isBusy || activeSlot == nil)
                    .help("Copy Active Key (Concealed)")
                    .accessibilityLabel("Copy active key for \(pool.displayName)")
                }
            }
        }
        .padding(10)
        .background(
            Color(nsColor: .controlBackgroundColor),
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    private func poolSubtitle(pool: SecretPool, readiness: PoolReadiness) -> String {
        switch readiness {
        case .ready(let active, _, _):
            return "\(active.label) · \(active.fingerprint.maskedDisplay)"
        case .allExhausted(let nextRecoveryAt, _):
            let remaining = max(1, Int(nextRecoveryAt.timeIntervalSince(model.displayNow).rounded(.up)))
            return "All exhausted · \(VaultAppModel.formatDuration(remaining))"
        case .allUnavailable:
            return "All keys unavailable"
        case .empty:
            return "\(pool.slug.rawValue) · no keys"
        }
    }

    private func pendingApprovalCard(_ prompt: PendingApprovalItem) -> some View {
        let pendingCount = model.approvalCoordinator.totalPendingCount
        return HStack(spacing: 10) {
            Image(systemName: "lock.shield.fill")
                .font(.title3)
                .foregroundStyle(.orange)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("Approval Needed")
                        .font(.subheadline.weight(.semibold))
                    if pendingCount > 1 {
                        StatusPill(text: "1 of \(pendingCount)", tint: .orange)
                    }
                }
                Text("\(prompt.request.peer.displayName) (PID \(String(prompt.request.peer.pid))) · \(prompt.request.poolSlug.rawValue)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 4)

            Button("Review") {
                onOpenMainWindow()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
        }
        .padding(10)
        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.32), lineWidth: 1)
        )
    }

    private var activeSessionsSummaryBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "checkmark.shield.fill")
                .foregroundStyle(.indigo)
            Text("\(model.activeSessions.count) active approval \(model.activeSessions.count == 1 ? "session" : "sessions")")
                .font(.caption.weight(.medium))
            Spacer()
            Button("Revoke Sessions") {
                Task {
                    await model.revokeApprovalSessions(poolID: nil)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.isBusy)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color.indigo.opacity(0.08), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.indigo.opacity(0.22), lineWidth: 1)
        )
    }

    private var footer: some View {
        HStack {
            Button {
                onOpenMainWindow()
            } label: {
                Label("Open Vault Window", systemImage: "macwindow")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)

            Spacer()

            Button("Quit") {
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
    }
}
