import SwiftUI
import VaultCore
import VaultDomain

public struct ActiveSessionsSectionView: View {
    @Bindable public var model: VaultAppModel

    public init(model: VaultAppModel) {
        self.model = model
    }

    public var body: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Active Approval Sessions (\(model.activeSessions.count))")
                            .font(.headline)
                        Text("In-memory session grants bound to pool, PID, and executable path. Cleared on expiry, screen lock, display sleep, or quit.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Button(role: .destructive) {
                        Task {
                            await model.revokeApprovalSessions(poolID: nil)
                        }
                    } label: {
                        Label("Revoke All Sessions", systemImage: "xmark.shield")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.activeSessions.isEmpty || model.isBusy)
                }

                if model.activeSessions.isEmpty {
                    Text("No active approval sessions. Approve a per-session pool prompt to view and manage live grants here.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 6)
                } else {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        VStack(spacing: 8) {
                            ForEach(model.activeSessions) { session in
                                sessionRow(session, now: context.date)
                            }
                        }
                    }
                }
            }
        }
    }

    private func sessionRow(_ session: ActiveApprovalSession, now: Date) -> some View {
        let remainingSeconds = max(0, Int(session.expiresAt.timeIntervalSince(now).rounded(.up)))
        let poolDisplayName = model.snapshot.pool(id: session.poolID)?.displayName

        return HStack(alignment: .center, spacing: 10) {
            Image(systemName: "checkmark.shield.fill")
                .foregroundStyle(remainingSeconds <= 60 ? .orange : .green)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    if let poolDisplayName {
                        Text(poolDisplayName)
                            .font(.callout.weight(.semibold))
                            .lineLimit(1)
                    }
                    Text(session.poolSlug.rawValue)
                        .font(.caption.monospaced().weight(.medium))
                        .foregroundStyle(.indigo)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.indigo.opacity(0.12), in: Capsule())

                    Text(session.agentDisplayName)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    StatusPill(
                        text: "PID \(String(session.grantKey.pid))",
                        tint: .secondary
                    )

                    StatusPill(
                        text: remainingSeconds > 0
                            ? "Expires in \(VaultAppModel.formatDuration(remainingSeconds))"
                            : "Expiring",
                        tint: remainingSeconds <= 60 ? .orange : .green,
                        systemImage: "clock"
                    )
                }

                Text(session.grantKey.executablePath)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 8)

            Button {
                Task {
                    await model.revokeApprovalSession(id: session.id)
                }
            } label: {
                Text("Revoke")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.isBusy)
            .help("Revoke session grant for \(session.agentDisplayName) (PID \(session.grantKey.pid)) on \(session.poolSlug.rawValue)")
        }
        .padding(10)
        .background(Color.primary.opacity(0.025), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.07), lineWidth: 1)
        )
    }
}
