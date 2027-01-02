import SwiftUI
import VaultCore
import VaultDomain
import VaultMCP

public struct MainVaultWindowView: View {
    @Bindable public var model: VaultAppModel

    public init(model: VaultAppModel) {
        self.model = model
    }

    public var body: some View {
        ZStack {
            NavigationSplitView {
                sidebar
                    .navigationSplitViewColumnWidth(min: 235, ideal: 260, max: 310)
            } detail: {
                detailContainer
            }

            if let activePrompt = model.approvalCoordinator.activePrompt {
                Color.black.opacity(0.42)
                    .ignoresSafeArea()
                    .allowsHitTesting(true)

                ApprovalPromptSheet(
                    item: activePrompt,
                    totalPendingCount: model.approvalCoordinator.totalPendingCount
                ) { decision in
                    model.approvalCoordinator.resolvePrompt(id: activePrompt.id, with: decision)
                }
                .id(activePrompt.id)
                .padding(24)
            }
        }
        .frame(minWidth: 920, idealWidth: 1060, minHeight: 620, idealHeight: 700)
        .sheet(isPresented: $model.isPresentingCreatePool) {
            PoolEditorSheet(model: model, editingPool: nil)
        }
        .sheet(item: $model.activeBackupSheet) { mode in
            BackupSheet(model: model, mode: mode)
        }
        .sheet(item: $model.pendingKeyReplacement) { target in
            if let pool = model.snapshot.pool(id: target.poolID),
               let slot = pool.slots.first(where: { $0.id == target.keyID }) {
                KeyEditorSheet(model: model, pool: pool, editingSlot: slot)
            }
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            sidebarHeader
            Divider()
            List(selection: $model.selectedSection) {
                Section("Secret Pools") {
                    if model.snapshot.pools.isEmpty {
                        Text("No pools yet")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 4)
                    } else {
                        ForEach(model.snapshot.pools) { pool in
                            poolSidebarRow(pool)
                                .tag(SidebarSection.pool(pool.id))
                        }
                    }
                }

                Section("Operations") {
                    HStack(spacing: 8) {
                        Image(systemName: "list.bullet.rectangle")
                            .foregroundStyle(.secondary)
                            .frame(width: 16)
                        Text("Audit Log")
                        Spacer()
                        if !model.auditEvents.isEmpty {
                            Text("\(model.auditEvents.count)")
                                .font(.caption2.monospacedDigit().weight(.medium))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.primary.opacity(0.07), in: Capsule())
                        }
                    }
                    .tag(SidebarSection.auditLog)

                    HStack(spacing: 8) {
                        Image(systemName: "network")
                            .foregroundStyle(.secondary)
                            .frame(width: 16)
                        Text("MCP Setup")
                        Spacer()
                        if model.activeSessions.count > 0 {
                            Text("\(model.activeSessions.count)")
                                .font(.caption2.monospacedDigit().weight(.semibold))
                                .foregroundStyle(.indigo)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.indigo.opacity(0.15), in: Capsule())
                        }
                        if model.mcpStatus.activeConnectionCount > 0 {
                            Text("\(model.mcpStatus.activeConnectionCount)")
                                .font(.caption2.monospacedDigit().weight(.semibold))
                                .foregroundStyle(.green)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.15), in: Capsule())
                        }
                    }
                    .tag(SidebarSection.mcpSetup)
                }
            }
            .listStyle(.sidebar)

            Divider()

            HStack {
                Button {
                    model.isPresentingCreatePool = true
                } label: {
                    Label("New Pool", systemImage: "plus")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.regular)
            }
            .padding(12)
        }
    }

    private var sidebarHeader: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "key.shield.fill")
                    .font(.title3)
                    .foregroundStyle(.indigo)
                Text("Secret Vault")
                    .font(.headline.weight(.semibold))
                Spacer()
            }

            MCPStatusPill(status: model.mcpStatus)

            if model.approvalCoordinator.totalPendingCount > 0 {
                StatusPill(
                    text: model.approvalCoordinator.totalPendingCount == 1
                        ? "1 Pending Approval"
                        : "\(model.approvalCoordinator.totalPendingCount) Pending Approvals",
                    tint: .orange,
                    systemImage: "lock.shield.fill"
                )
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    private func poolSidebarRow(_ pool: SecretPool) -> some View {
        let readiness = model.readiness(for: pool)
        return HStack(spacing: 10) {
            Circle()
                .fill(readinessColor(for: readiness))
                .frame(width: 9, height: 9)
                .accessibilityLabel(readinessAccessibilityLabel(for: readiness))

            VStack(alignment: .leading, spacing: 2) {
                Text(pool.displayName)
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                Text(pool.slug.rawValue)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 4)

            VStack(alignment: .trailing, spacing: 3) {
                Image(systemName: policyIconName(for: pool.accessPolicy))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(VaultAppModel.formatPolicyLabel(pool.accessPolicy))
                Text("\(pool.slots.count)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 3)
    }

    private var detailContainer: some View {
        VStack(spacing: 0) {
            ReconciliationBannerView(model: model)

            if let error = model.bannerError {
                bannerBar(
                    text: error,
                    icon: "exclamationmark.triangle.fill",
                    tint: .red
                ) {
                    model.clearBannerError()
                }
            } else if let notice = model.statusMessage {
                bannerBar(
                    text: notice,
                    icon: "checkmark.circle.fill",
                    tint: .green
                ) {
                    model.clearStatusMessage()
                }
            }

            Group {
                switch model.selectedSection {
                case .pool(let poolID):
                    if let pool = model.snapshot.pool(id: poolID) {
                        PoolDetailView(model: model, pool: pool)
                            .id(pool.id)
                    } else {
                        emptyStateView
                    }
                case .auditLog:
                    AuditLogView(model: model)
                case .mcpSetup:
                    MCPSetupView(model: model)
                case nil:
                    emptyStateView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func bannerBar(
        text: String,
        icon: String,
        tint: Color,
        onDismiss: @escaping () -> Void
    ) -> some View {
        Group {
            if !text.isEmpty {
                HStack(spacing: 10) {
                    Image(systemName: icon)
                        .foregroundStyle(tint)
                    Text(text)
                        .font(.subheadline)
                        .foregroundStyle(.primary)
                        .lineLimit(3)
                    Spacer()
                    Button(action: onDismiss) {
                        Image(systemName: "xmark")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("Dismiss banner")
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(tint.opacity(0.12))
                .overlay(alignment: .bottom) {
                    Divider()
                }
            }
        }
    }

    private var emptyStateView: some View {
        VStack(spacing: 18) {
            Image(systemName: "key.shield.fill")
                .font(.system(size: 46))
                .foregroundStyle(.indigo)
                .padding(16)
                .background(Color.indigo.opacity(0.10), in: RoundedRectangle(cornerRadius: 18, style: .continuous))

            VStack(spacing: 6) {
                Text("No Secret Pools Yet")
                    .font(.title2.bold())
                Text("Create an API key pool backed by the macOS Login Keychain so your coding agents can fetch active keys and fail over automatically on quota limits.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 440)
            }

            HStack(spacing: 12) {
                Button {
                    model.isPresentingCreatePool = true
                } label: {
                    Label("Create Pool", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

                Button {
                    model.selectedSection = .mcpSetup
                } label: {
                    Label("MCP Setup", systemImage: "network")
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
            }
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func policyIconName(for policy: MCPAccessPolicy) -> String {
        switch policy {
        case .autoApprove:
            return "bolt.fill"
        case .requireApprovalPerSession:
            return "clock.badge.checkmark"
        case .requireApprovalEachTime:
            return "hand.raised.fill"
        case .hidden:
            return "eye.slash"
        }
    }
}

func readinessColor(for readiness: PoolReadiness) -> Color {
    switch readiness {
    case .ready(_, _, let coolingDownCount):
        return coolingDownCount > 0 ? .orange : .green
    case .allExhausted:
        return .orange
    case .allUnavailable:
        return .red
    case .empty:
        return .secondary
    }
}

func readinessAccessibilityLabel(for readiness: PoolReadiness) -> String {
    switch readiness {
    case .ready(_, let healthyCount, let coolingDownCount):
        if coolingDownCount > 0 {
            return "Ready, \(healthyCount) healthy, \(coolingDownCount) cooling down"
        }
        return "Ready, \(healthyCount) healthy"
    case .allExhausted(_, let coolingDownCount):
        return "All exhausted, \(coolingDownCount) cooling down"
    case .allUnavailable:
        return "All keys unavailable"
    case .empty:
        return "Empty pool"
    }
}

struct StatusPill: View {
    let text: String
    let tint: Color
    var systemImage: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.caption2.weight(.semibold))
            }
            Text(text)
                .font(.caption.weight(.semibold))
                .lineLimit(1)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(tint.opacity(0.14), in: Capsule())
    }
}

struct MCPStatusPill: View {
    let status: MCPServerStatus

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(dotColor)
                .frame(width: 8, height: 8)
                .accessibilityLabel(label)
            Text(label)
                .font(.caption.weight(.medium))
                .foregroundStyle(.primary)
                .lineLimit(1)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(dotColor.opacity(0.11), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var dotColor: Color {
        switch status.state {
        case .running:
            return .green
        case .starting:
            return .orange
        case .failed:
            return .red
        case .stopped:
            return .secondary
        }
    }

    private var label: String {
        switch status.state {
        case .running:
            if status.activeConnectionCount == 1 {
                return "MCP Listening · 1 client"
            } else if status.activeConnectionCount > 1 {
                return "MCP Listening · \(status.activeConnectionCount) clients"
            }
            return "MCP Listening"
        case .starting:
            return "MCP Starting..."
        case .failed:
            return "MCP Error"
        case .stopped:
            return "MCP Stopped"
        }
    }
}

struct SurfaceCard<Content: View>: View {
    private let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        content
            .padding(18)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                Color(nsColor: .controlBackgroundColor),
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
            )
    }
}
