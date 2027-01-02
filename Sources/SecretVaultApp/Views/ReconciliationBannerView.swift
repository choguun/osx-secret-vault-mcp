import SwiftUI
import VaultCore
import VaultDomain

public struct ReconciliationBannerView: View {
    private static let orphanCleanupModalID = "reconciliationBanner.confirmOrphanCleanup"

    @Bindable public var model: VaultAppModel
    @State private var showOrphanIDs = false
    @State private var confirmingOrphanCleanup = false

    public init(model: VaultAppModel) {
        self.model = model
    }

    private var missingKeys: [MissingReconciliationKey] {
        model.missingReconciliationKeys
    }

    private var orphanIDs: [KeyID] {
        model.reconciliationReport.orphanedKeyIDs
    }

    public var body: some View {
        if !missingKeys.isEmpty || !orphanIDs.isEmpty {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.title3)
                        .foregroundStyle(.orange)

                    VStack(alignment: .leading, spacing: 2) {
                        Text("Keychain Reconciliation Findings")
                            .font(.subheadline.weight(.semibold))
                        Text(summaryText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    if !orphanIDs.isEmpty {
                        Button(role: .destructive) {
                            confirmingOrphanCleanup = true
                        } label: {
                            Label("Clean Up Orphans", systemImage: "trash")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(model.isBusy)
                    }
                }

                if !missingKeys.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(missingKeys) { entry in
                            HStack(spacing: 10) {
                                Image(systemName: "key.slash.fill")
                                    .font(.caption)
                                    .foregroundStyle(.red)

                                Text(entry.pool.displayName)
                                    .font(.caption.weight(.semibold))

                                Text(entry.slot.label)
                                    .font(.caption)
                                    .foregroundStyle(.primary)

                                Text(entry.slot.fingerprint.maskedDisplay)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)

                                Spacer(minLength: 8)

                                Button("Replace Secret") {
                                    model.requestReplaceMissingKey(
                                        poolID: entry.pool.id,
                                        keyID: entry.slot.id
                                    )
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .disabled(model.isBusy)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(
                                Color(nsColor: .controlBackgroundColor).opacity(0.85),
                                in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                            )
                        }
                    }
                }

                if !orphanIDs.isEmpty {
                    DisclosureGroup(isExpanded: $showOrphanIDs) {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(orphanIDs, id: \.rawValue) { keyID in
                                Text(keyID.rawValue.uuidString)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(.top, 4)
                    } label: {
                        Text("\(orphanIDs.count) orphaned Keychain \(orphanIDs.count == 1 ? "account" : "accounts") not referenced by vault metadata")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.primary)
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.orange.opacity(0.11))
            .overlay(alignment: .bottom) {
                Divider()
            }
            .alert(
                "Clean Up Orphaned Keychain Items?",
                isPresented: $confirmingOrphanCleanup
            ) {
                Button("Cancel", role: .cancel) {}
                Button("Delete \(orphanIDs.count) \(orphanIDs.count == 1 ? "Item" : "Items")", role: .destructive) {
                    let idsToDelete = orphanIDs
                    Task {
                        _ = await model.deleteOrphanedKeychainItems(idsToDelete)
                    }
                }
            } message: {
                Text("Permanently remove \(orphanIDs.count) unreferenced \(orphanIDs.count == 1 ? "entry" : "entries") from the macOS Login Keychain. Referenced pool keys are not affected.")
            }
            .onAppear {
                model.setChildModalActive(Self.orphanCleanupModalID, isActive: confirmingOrphanCleanup)
            }
            .onChange(of: confirmingOrphanCleanup) { _, isActive in
                model.setChildModalActive(Self.orphanCleanupModalID, isActive: isActive)
            }
            .onDisappear {
                confirmingOrphanCleanup = false
                model.setChildModalActive(Self.orphanCleanupModalID, isActive: false)
            }
        }
    }

    private var summaryText: String {
        var parts: [String] = []
        if !missingKeys.isEmpty {
            parts.append("\(missingKeys.count) missing Keychain \(missingKeys.count == 1 ? "secret" : "secrets")")
        }
        if !orphanIDs.isEmpty {
            parts.append("\(orphanIDs.count) orphaned Keychain \(orphanIDs.count == 1 ? "account" : "accounts")")
        }
        return "Startup detected \(parts.joined(separator: " and ")). No Keychain items were deleted automatically."
    }
}
