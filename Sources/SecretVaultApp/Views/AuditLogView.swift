import SwiftUI
import VaultCore
import VaultDomain

public struct AuditLogView: View {
    @Bindable public var model: VaultAppModel

    public init(model: VaultAppModel) {
        self.model = model
    }

    private var events: [AuditEvent] {
        model.filteredAuditEvents
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            headerBar
            Divider()

            if events.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "doc.text.magnifyingglass")
                        .font(.system(size: 36))
                        .foregroundStyle(.secondary)
                    Text("No Matching Audit Events")
                        .font(.headline)
                    Text("Pool mutations, secret reads, and MCP quota failovers are appended here with raw secret values redacted.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 380)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(events) { event in
                            auditRow(event)
                        }
                    }
                    .padding(20)
                }
            }
        }
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Audit Log")
                        .font(.title2.bold())
                    Text("Showing \(events.count) of \(model.auditEvents.count) recent events (newest first, zero raw secrets).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Button {
                    Task {
                        await model.refreshAuditEvents()
                    }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            HStack(spacing: 12) {
                Picker("Pool", selection: $model.auditPoolFilter) {
                    Text("All Pools").tag(PoolID?.none)
                    ForEach(model.snapshot.pools) { pool in
                        Text("\(pool.displayName) (\(pool.slug.rawValue))").tag(PoolID?.some(pool.id))
                    }
                }
                .frame(maxWidth: 260)

                Picker("Action", selection: $model.auditActionFilter) {
                    Text("All Actions").tag(AuditAction?.none)
                    ForEach(AuditAction.allCases, id: \.self) { action in
                        Text(Self.formatAction(action)).tag(AuditAction?.some(action))
                    }
                }
                .frame(maxWidth: 240)

                if model.auditPoolFilter != nil || model.auditActionFilter != nil {
                    Button("Reset Filters") {
                        model.auditPoolFilter = nil
                        model.auditActionFilter = nil
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                }

                Spacer()
            }
        }
        .padding(.horizontal, 22)
        .padding(.vertical, 16)
        .background(Color(nsColor: .controlBackgroundColor))
    }

    private func auditRow(_ event: AuditEvent) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Circle()
                .fill(outcomeColor(for: event.outcome))
                .frame(width: 8, height: 8)
                .accessibilityLabel("Outcome \(event.outcome.rawValue)")

            Text(Self.timestampFormatter.string(from: event.timestamp))
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(width: 132, alignment: .leading)

            StatusPill(
                text: Self.formatAction(event.action),
                tint: actionTint(for: event.action, outcome: event.outcome)
            )

            actorBadge(event.caller)

            if let slug = event.poolSlug {
                Text(slug.rawValue)
                    .font(.caption.monospaced().weight(.medium))
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.primary.opacity(0.06), in: Capsule())
            }

            if let hint = event.keyFingerprint {
                Text(hint.maskedDisplay)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 8)

            if let detail = event.detail, !detail.isEmpty {
                Text(detail)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth: 210, alignment: .trailing)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(
            Color(nsColor: .controlBackgroundColor),
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.07), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func actorBadge(_ caller: CallerIdentity) -> some View {
        switch caller {
        case .humanApp:
            Label("Human", systemImage: "person.fill")
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        case .mcpAgent(let peer):
            let name = peer.reportedClientName ?? peer.displayName
            Label("\(name) (PID \(String(peer.pid)))", systemImage: "terminal.fill")
                .font(.caption.weight(.medium))
                .foregroundStyle(.indigo)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        }
    }

    private func outcomeColor(for outcome: AuditOutcome) -> Color {
        switch outcome {
        case .succeeded:
            return .green
        case .deduplicated:
            return .blue
        case .staleEpoch:
            return .orange
        case .denied:
            return .orange
        case .exhausted, .failed:
            return .red
        }
    }

    private func actionTint(for action: AuditAction, outcome: AuditOutcome) -> Color {
        if outcome == .failed || outcome == .exhausted {
            return .red
        }
        if outcome == .denied || outcome == .staleEpoch {
            return .orange
        }
        switch action {
        case .quotaRotated, .manualRotation:
            return .indigo
        case .secretReadByAgent, .secretRevealedInApp:
            return .blue
        case .envSynced, .poolCreated, .keyAdded:
            return .green
        default:
            return .secondary
        }
    }

    public static func formatAction(_ action: AuditAction) -> String {
        action.rawValue
            .split(separator: "_")
            .map { part in
                let lower = String(part)
                if lower == "env" { return ".env" }
                return lower.prefix(1).uppercased() + lower.dropFirst()
            }
            .joined(separator: " ")
    }

    private static let timestampFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter
    }()
}
