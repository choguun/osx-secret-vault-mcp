import SwiftUI
import VaultCore
import VaultDomain
import VaultMCP

public struct MCPSetupView: View {
    @Bindable public var model: VaultAppModel

    public init(model: VaultAppModel) {
        self.model = model
    }

    private var activeSnippet: ClientConfigSnippet {
        model.clientConfigSnippet(for: model.selectedSnippetClient)
    }

    private var installWarning: String? {
        VaultAppModel.installLocationWarning()
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if let warning = installWarning {
                    installLocationWarningBanner(warning)
                }
                serverStatusCard
                connectedPeersCard
                ActiveSessionsSectionView(model: model)
                launchAtLoginCard
                backupCard
                clientSnippetCard
            }
            .padding(18)
        }
    }

    private func installLocationWarningBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.title3)
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 3) {
                Text("Install Secret Vault in /Applications")
                    .font(.subheadline.weight(.semibold))
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 4)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.35), lineWidth: 1)
        )
    }

    private var serverStatusCard: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Local MCP Server")
                            .font(.title2.bold())
                        Text("Coding agents connect through the bundled zero-dependency stdio bridge over a 0600 local Unix domain socket.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    listeningBadge
                }

                VStack(alignment: .leading, spacing: 10) {
                    endpointRow(
                        title: "Unix Socket",
                        value: socketDisplayPath,
                        copyNotice: "Copied MCP socket path",
                        isCopyEnabled: listeningSocketPath != nil
                    )
                    endpointRow(
                        title: "Stdio Bridge",
                        value: model.bridgePath.rawValue,
                        copyNotice: "Copied stdio bridge path",
                        isCopyEnabled: true
                    )
                }

                HStack(spacing: 10) {
                    Button {
                        Task {
                            await model.testMCPBridge()
                        }
                    } label: {
                        Label("Test MCP Bridge", systemImage: "stethoscope")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(listeningSocketPath == nil || model.bridgeHealthCheck == .running)

                    bridgeHealthBadge

                    Spacer(minLength: 4)
                }
            }
        }
    }

    @ViewBuilder
    private var bridgeHealthBadge: some View {
        switch model.bridgeHealthCheck {
        case .idle:
            EmptyView()
        case .running:
            HStack(spacing: 6) {
                ProgressView()
                    .controlSize(.small)
                Text("Testing bridge...")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        case .succeeded(let toolCount, let elapsedMs):
            StatusPill(
                text: "Bridge OK · \(toolCount) \(toolCount == 1 ? "tool" : "tools") · \(elapsedMs)ms",
                tint: .green,
                systemImage: "checkmark.circle.fill"
            )
        case .failed(let message):
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .lineLimit(2)
            }
        }
    }

    private var listeningBadge: some View {
        switch model.mcpStatus.state {
        case .running:
            return StatusPill(
                text: "Listening · \(model.mcpStatus.activeConnectionCount)/\(model.mcpStatus.maxConcurrentConnections)",
                tint: .green,
                systemImage: "dot.radiowaves.left.and.right"
            )
        case .starting:
            return StatusPill(text: "Starting", tint: .orange, systemImage: "hourglass")
        case .stopped:
            return StatusPill(text: "Stopped", tint: .secondary, systemImage: "stop.circle")
        case .failed(let message):
            return StatusPill(text: "Failed · \(message)", tint: .red, systemImage: "exclamationmark.triangle.fill")
        }
    }

    private var listeningSocketPath: String? {
        if case .running(let path) = model.mcpStatus.state {
            return path.rawValue
        }
        return nil
    }

    private var socketDisplayPath: String {
        listeningSocketPath ?? "Not listening"
    }

    private func endpointRow(
        title: String,
        value: String,
        copyNotice: String,
        isCopyEnabled: Bool
    ) -> some View {
        HStack(spacing: 10) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: 90, alignment: .leading)

            Text(value)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .lineLimit(1)
                .truncationMode(.middle)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6, style: .continuous))

            Button {
                model.copyPlainText(value, notice: copyNotice)
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(!isCopyEnabled)
            .help("Copy \(title)")
            .accessibilityLabel("Copy \(title)")
        }
    }

    private var connectedPeersCard: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("Connected Coding Agents (\(model.mcpStatus.connectedPeers.count))")
                        .font(.headline)
                    Spacer()
                }

                if model.mcpStatus.connectedPeers.isEmpty {
                    Text("No active MCP agent connections. Configure one of the clients below and start a session to see verified peer processes here.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 6)
                } else {
                    VStack(spacing: 8) {
                        ForEach(Array(model.mcpStatus.connectedPeers.enumerated()), id: \.offset) { _, peer in
                            peerRow(peer)
                        }
                    }
                }
            }
        }
    }

    private func peerRow(_ peer: AgentPeer) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "terminal.fill")
                .foregroundStyle(.indigo)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(peer.displayName)
                        .font(.callout.weight(.semibold))
                    if let clientName = peer.reportedClientName, !clientName.isEmpty {
                        let versionSuffix = peer.reportedClientVersion.map { " \($0)" } ?? ""
                        StatusPill(text: "\(clientName)\(versionSuffix)", tint: .blue)
                    }
                    StatusPill(text: "PID \(String(peer.pid))", tint: .secondary)
                    StatusPill(
                        text: peer.viaSelfRelay ? "via bridge" : "direct",
                        tint: peer.viaSelfRelay ? .indigo : .secondary
                    )
                }

                Text(peer.executablePath)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer()
        }
        .padding(10)
        .background(Color.primary.opacity(0.025), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.07), lineWidth: 1)
        )
    }

    private var launchAtLoginBinding: Binding<Bool> {
        Binding(
            get: {
                model.loginItemStatus == .enabled || model.loginItemStatus == .requiresApproval
            },
            set: { newValue in
                model.setLaunchAtLogin(newValue)
            }
        )
    }

    private var launchAtLoginCard: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text("Launch at Login")
                                .font(.headline)
                            launchAtLoginStatusPill
                        }
                        Text(launchAtLoginDescription)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer(minLength: 8)

                    Toggle("Launch at Login", isOn: launchAtLoginBinding)
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .disabled(model.loginItemStatus == .unavailable)
                }

                if model.loginItemStatus == .requiresApproval {
                    HStack {
                        Button {
                            model.openLoginItemsSettings()
                        } label: {
                            Label("Open System Settings", systemImage: "gearshape")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        Spacer()
                    }
                }
            }
        }
    }

    private var launchAtLoginStatusPill: some View {
        switch model.loginItemStatus {
        case .enabled:
            return StatusPill(text: "Enabled", tint: .green, systemImage: "checkmark.circle.fill")
        case .notRegistered, .notFound:
            return StatusPill(text: "Off", tint: .secondary, systemImage: "power")
        case .requiresApproval:
            return StatusPill(text: "Approval Required", tint: .orange, systemImage: "exclamationmark.triangle.fill")
        case .unavailable:
            return StatusPill(text: "App Bundle Required", tint: .secondary, systemImage: "app.dashed")
        }
    }

    private var launchAtLoginDescription: String {
        switch model.loginItemStatus {
        case .enabled, .notRegistered, .notFound:
            return "Start Secret Vault automatically when you log in to macOS so coding agents connect without delay."
        case .requiresApproval:
            return "Secret Vault is registered as a login item and waits for approval in System Settings > General > Login Items & Extensions."
        case .unavailable:
            return "Install SecretVault.app (for example with scripts/install-app.sh) and launch the installed app bundle to enable Launch at Login."
        }
    }

    private var backupCard: some View {
        SurfaceCard {
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Encrypted Backup")
                        .font(.headline)
                    Text("Export or restore your pools and macOS Login Keychain secrets using AES-256-GCM encrypted .svbackup archives.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer(minLength: 8)

                HStack(spacing: 8) {
                    Button {
                        model.activeBackupSheet = .export
                    } label: {
                        Label("Export Backup...", systemImage: "lock.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.isBusy)

                    Button {
                        model.activeBackupSheet = .restore
                    } label: {
                        Label("Import Backup...", systemImage: "arrow.down.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.isBusy)
                }
            }
        }
    }

    private var clientSnippetCard: some View {
        SurfaceCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Client Configuration")
                            .font(.headline)
                        Text("Select your coding agent and paste the configuration into its MCP config file.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        model.copyConfigSnippet(for: model.selectedSnippetClient)
                    } label: {
                        Label("Copy Config", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                Picker("Client", selection: $model.selectedSnippetClient) {
                    ForEach(MCPClientKind.allCases) { client in
                        Text(client.displayName).tag(client)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                HStack(spacing: 8) {
                    Text("Config path:")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Text(activeSnippet.configFileHint)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    Spacer()
                    StatusPill(text: activeSnippet.format.uppercased(), tint: .indigo)
                }

                ScrollView(.horizontal, showsIndicators: true) {
                    Text(activeSnippet.content)
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                }
                .background(
                    Color(nsColor: .textBackgroundColor),
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.10), lineWidth: 1)
                )
            }
        }
    }
}
