import AppKit
import SwiftUI
import VaultCore
import VaultDomain

public struct ApprovalPromptSheet: View {
    public let item: PendingApprovalItem
    public let totalPendingCount: Int
    public let onDecision: (ApprovalConfirmationDecision) -> Void

    public init(
        item: PendingApprovalItem,
        totalPendingCount: Int,
        onDecision: @escaping (ApprovalConfirmationDecision) -> Void
    ) {
        self.item = item
        self.totalPendingCount = max(1, totalPendingCount)
        self.onDecision = onDecision
    }

    private var request: ApprovalConfirmationRequest {
        item.request
    }

    private var isRotationRequest: Bool {
        request.operationDescription == "report_quota_exhausted"
            || request.reportedKeyHint != nil
            || request.exhaustionReason != nil
    }

    private var headerTitle: String {
        isRotationRequest ? "Approve Quota Failover" : "Approve Secret Access"
    }

    public var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remainingSeconds = max(
                0,
                Int(item.expiresAt.timeIntervalSince(context.date).rounded(.up))
            )

            VStack(alignment: .leading, spacing: 18) {
                headerSection(remainingSeconds: remainingSeconds)
                Divider()
                callerSection
                accessSection
                Divider()
                actionSection
            }
            .padding(22)
            .frame(width: 560)
            .background(
                Color(nsColor: .windowBackgroundColor),
                in: RoundedRectangle(cornerRadius: 14, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.14), lineWidth: 1)
            )
            .shadow(color: Color.black.opacity(0.32), radius: 24, x: 0, y: 12)
        }
    }

    private func headerSection(remainingSeconds: Int) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: isRotationRequest ? "arrow.triangle.2.circlepath.circle.fill" : "lock.shield.fill")
                .font(.system(size: 30))
                .foregroundStyle(isRotationRequest ? .orange : .indigo)
                .frame(width: 40, height: 40)
                .background(
                    (isRotationRequest ? Color.orange : Color.indigo).opacity(0.14),
                    in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                )

            VStack(alignment: .leading, spacing: 4) {
                Text(headerTitle)
                    .font(.title3.bold())
                Text("An external process is requesting access to a protected Keychain secret pool.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 8)

            VStack(alignment: .trailing, spacing: 6) {
                StatusPill(
                    text: "1 of \(totalPendingCount)",
                    tint: totalPendingCount > 1 ? .orange : .indigo,
                    systemImage: "tray.full"
                )
                StatusPill(
                    text: "\(VaultAppModel.formatDuration(remainingSeconds)) left",
                    tint: remainingSeconds <= 10 ? .red : .secondary,
                    systemImage: "clock"
                )
            }
        }
    }

    private var callerSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Verified Caller Process")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "terminal.fill")
                        .foregroundStyle(.indigo)
                    Text(request.peer.displayName)
                        .font(.headline)
                        .lineLimit(1)

                    StatusPill(
                        text: "PID \(String(request.peer.pid))",
                        tint: .secondary
                    )

                    if request.peer.viaSelfRelay {
                        StatusPill(
                            text: "via bridge",
                            tint: .indigo
                        )
                    }

                    if let clientName = request.peer.reportedClientName, !clientName.isEmpty {
                        let suffix = request.peer.reportedClientVersion.map { " \($0)" } ?? ""
                        StatusPill(
                            text: "\(clientName)\(suffix)",
                            tint: .blue
                        )
                    }

                    Spacer(minLength: 0)
                }

                Text(request.peer.executablePath)
                    .font(.caption.monospaced())
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(
                        Color.primary.opacity(0.05),
                        in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                    )
            }
            .padding(12)
            .background(
                Color(nsColor: .controlBackgroundColor),
                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
            )
        }
    }

    private var accessSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Requested Operation")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 10) {
                detailRow(label: "Pool") {
                    HStack(spacing: 8) {
                        HStack(spacing: 8) {
                            Text(request.poolDisplayName)
                                .font(.callout.weight(.semibold))
                                .lineLimit(1)
                                .truncationMode(.tail)
                                .layoutPriority(0)
                            Text(request.poolSlug.rawValue)
                                .font(.caption.monospaced().weight(.medium))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.primary.opacity(0.06), in: Capsule())
                                .layoutPriority(0)
                        }
                        .layoutPriority(0)
                        Spacer(minLength: 4)
                        StatusPill(
                            text: VaultAppModel.formatPolicyLabel(request.policy),
                            tint: item.allowsSessionApproval ? .indigo : .orange,
                            systemImage: "shield"
                        )
                        .fixedSize(horizontal: true, vertical: false)
                        .layoutPriority(1)
                    }
                }

                detailRow(label: "Operation") {
                    HStack(spacing: 8) {
                        Text(request.operationDescription)
                            .font(.callout.monospaced().weight(.semibold))
                            .foregroundStyle(isRotationRequest ? .orange : .primary)
                        Spacer(minLength: 0)
                    }
                }

                if let reportedHint = request.reportedKeyHint {
                    detailRow(label: "Reported Key") {
                        HStack(spacing: 8) {
                            Text(reportedHint.maskedDisplay)
                                .font(.callout.monospaced())
                                .foregroundStyle(.primary)
                            Spacer(minLength: 0)
                        }
                    }
                }

                if let reason = request.exhaustionReason {
                    detailRow(label: "Reason") {
                        HStack(spacing: 8) {
                            StatusPill(
                                text: VaultAppModel.formatExhaustionReason(reason),
                                tint: reason.isPermanentByDefault ? .red : .orange,
                                systemImage: reason.isPermanentByDefault ? "xmark.octagon.fill" : "exclamationmark.triangle.fill"
                            )
                            Spacer(minLength: 0)
                        }
                    }
                }
            }
            .padding(12)
            .background(
                Color(nsColor: .controlBackgroundColor),
                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
            )
        }
    }

    private func detailRow<Content: View>(
        label: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: 88, alignment: .leading)
            content()
        }
    }

    private var actionSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Button("Deny") {
                    onDecision(.deny(.userRejected))
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)

                Spacer()

                if case .requireApprovalPerSession(let duration) = request.policy {
                    Button("Approve Once") {
                        onDecision(.approveOnce)
                    }
                    .buttonStyle(.bordered)

                    Button("Approve for \(VaultAppModel.formatSessionDurationShort(duration))") {
                        onDecision(.approveForSession)
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                } else {
                    Button("Approve Once") {
                        onDecision(.approveOnce)
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                }
            }

            HStack(spacing: 8) {
                if item.isTouchIDSimulated {
                    StatusPill(
                        text: "Touch ID Simulated",
                        tint: .orange,
                        systemImage: "wrench.and.screwdriver.fill"
                    )
                    Text("Test driver mode active. Production builds always require Touch ID or login password.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Image(systemName: "touchid")
                        .font(.subheadline)
                        .foregroundStyle(.indigo)
                    Text("Confirmation triggers macOS Touch ID or login password.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
        }
    }
}
