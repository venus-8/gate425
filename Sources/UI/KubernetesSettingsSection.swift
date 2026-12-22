import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Settings → Kubernetes: list of imported clusters, add/replace/remove.
struct KubernetesSettingsSection: View {
    let appDelegate: Gate425AppDelegate

    @State private var clusters: [KubernetesClusterRecord] = []
    @State private var statusMessage: String?
    @State private var statusIsError = false
    @State private var showAddSheet = false
    @State private var replaceTarget: KubernetesClusterRecord?
    @State private var renameTarget: KubernetesClusterRecord?
    @State private var removeTarget: KubernetesClusterRecord?

    var body: some View {
        KubernetesSettingsContent(
            clusters: clusters,
            statusMessage: statusMessage,
            statusIsError: statusIsError,
            onAdd: { showAddSheet = true },
            onReplace: { replaceTarget = $0 },
            onRename: { renameTarget = $0 },
            onRemove: { removeTarget = $0 }
        )
        .task { reload() }
        .sheet(isPresented: $showAddSheet) {
            ImportKubernetesClusterSheet(appDelegate: appDelegate, replacing: nil) { record in
                statusMessage = KubernetesSettingsFormatting.importSuccessLine(record)
                statusIsError = false
                reload()
            }
        }
        .sheet(item: $replaceTarget) { target in
            ImportKubernetesClusterSheet(appDelegate: appDelegate, replacing: target) { record in
                statusMessage = KubernetesSettingsFormatting.importSuccessLine(record)
                statusIsError = false
                reload()
            }
        }
        .sheet(item: $renameTarget) { target in
            RenameAliasSheet(
                title: String(localized: "Rename Kubernetes cluster"),
                fieldTitle: String(localized: "Alias"),
                placeholder: target.alias,
                touchIDNote: String(localized: "Touch ID will confirm the new name. The kubeconfig credential stays as it is and live grants keep running."),
                initialAlias: target.alias,
                allowsEmpty: false,
                errorSentence: KubernetesSettingsFormatting.errorSentence
            ) { alias in
                let record = try await appDelegate.renameKubernetesCluster(target.id, alias: alias)
                statusMessage = String(localized: "Renamed to \(record.displayName).")
                statusIsError = false
                reload()
            }
        }
        .confirmationDialog(
            "Remove \(removeTarget?.displayName ?? String(localized: "this cluster"))?",
            isPresented: Binding(
                get: { removeTarget != nil },
                set: { if !$0 { removeTarget = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let removeTarget {
                    Task { await remove(removeTarget) }
                }
            }
            Button("Cancel", role: .cancel) { removeTarget = nil }
        } message: {
            Text("Its kubeconfig credential is deleted from this Mac. Live grants end.")
        }
    }

    private func reload() {
        clusters = appDelegate.kubernetesClusters()
    }

    private func remove(_ cluster: KubernetesClusterRecord) async {
        removeTarget = nil
        do {
            try await appDelegate.removeKubernetesCluster(cluster.id)
            statusMessage = String(localized: "Removed \(cluster.displayName).")
            statusIsError = false
            reload()
        } catch {
            statusMessage = KubernetesSettingsFormatting.errorSentence(error)
            statusIsError = true
        }
    }
}

// MARK: - Content (renderable)

/// Presentational Kubernetes pane; fixture-friendly for ImageRenderer tests.
struct KubernetesSettingsContent: View {
    let clusters: [KubernetesClusterRecord]
    let statusMessage: String?
    let statusIsError: Bool
    /// `false` for ImageRenderer snapshots (ScrollView lays out empty there).
    var scrolls: Bool = true
    let onAdd: () -> Void
    let onReplace: (KubernetesClusterRecord) -> Void
    let onRename: (KubernetesClusterRecord) -> Void
    let onRemove: (KubernetesClusterRecord) -> Void

    var body: some View {
        Group {
            if scrolls {
                ScrollView { column }
            } else {
                column
            }
        }
        .background(Theme.Colors.surface)
    }

    private var column: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            clustersSection
            if let statusMessage {
                Text(statusMessage)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(statusIsError ? Theme.Colors.error : Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
            }
        }
        .padding(Theme.Spacing.gutterXL)
    }

    private var clustersSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack {
                SettingsChrome.sectionHeader(String(localized: "Kubernetes Clusters"))
                Spacer(minLength: Theme.Spacing.gutterSM)
                SettingsOutlineButton(
                    title: String(localized: "Add cluster…"),
                    systemImage: "plus",
                    action: onAdd
                )
                .help("Add a Kubernetes cluster from a kubeconfig")
            }

            if clusters.isEmpty {
                SettingsGroupedCard {
                    Text("No Kubernetes clusters yet. Add one to import a kubeconfig.")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .padding(Theme.Spacing.gutterLG)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                SettingsGroupedCard {
                    ForEach(Array(clusters.enumerated()), id: \.element.id) { index, cluster in
                        if index > 0 { SettingsCardDivider() }
                        KubernetesClusterRow(
                            cluster: cluster,
                            onReplace: { onReplace(cluster) },
                            onRename: { onRename(cluster) },
                            onRemove: { onRemove(cluster) }
                        )
                    }
                }
            }

            Text("The imported kubeconfig leaves this Mac only in an encrypted backup you make. Agents receive a short-lived ServiceAccount token under a Touch ID grant.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterXS)
        }
    }
}

// MARK: - Row

private struct KubernetesClusterRow: View {
    let cluster: KubernetesClusterRecord
    let onReplace: () -> Void
    let onRename: () -> Void
    let onRemove: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                Text(cluster.displayName)
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text(cluster.serverHost)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
                Text(KubernetesSettingsFormatting.namespaceServiceAccountLine(cluster))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
                Text(KubernetesSettingsFormatting.importedLine(at: cluster.importedAt))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            HStack(spacing: Theme.Spacing.gutterXS) {
                SettingsOutlineButton(title: String(localized: "Rename"), action: onRename)
                SettingsOutlineButton(title: String(localized: "Replace"), action: onReplace)
                SettingsOutlineButton(title: String(localized: "Remove"), role: .destructive, action: onRemove)
            }
        }
        .padding(Theme.Spacing.gutterLG)
    }
}

// MARK: - Kubeconfig draft (never rendered)

/// Holds kubeconfig text for import. The sheet view binds only ``displaySnapshot`` into
/// Text / controls — never `text` — so a client key or token cannot appear on screen or via
/// Accessibility.
struct KubernetesKubeconfigDraft: Equatable {
    enum Origin: Equatable {
        case none
        case pasted
        case file(name: String)
    }

    /// Display-only fields. Intentionally has no kubeconfig body property.
    struct DisplaySnapshot: Equatable {
        var statusLine: String?
        var contextNames: [String]
        var selectedContext: String
        var parseError: String?
        var isLoaded: Bool
    }

    private(set) var text: String = ""
    private(set) var origin: Origin = .none
    private(set) var contextNames: [String] = []
    private(set) var selectedContext: String = ""
    private(set) var parseError: String?

    var isLoaded: Bool {
        !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// "kubeconfig loaded · N contexts · <file|pasted>"; `nil` when empty.
    var statusLine: String? {
        guard isLoaded else { return nil }
        let originLabel: String
        switch origin {
        case .none:
            originLabel = String(localized: "pasted")
        case .pasted:
            originLabel = String(localized: "pasted")
        case .file(let name):
            originLabel = name
        }
        let count = max(contextNames.count, 1)
        return String(localized: "kubeconfig loaded · \(count) contexts · \(originLabel)")
    }

    var displaySnapshot: DisplaySnapshot {
        DisplaySnapshot(
            statusLine: statusLine,
            contextNames: contextNames,
            selectedContext: selectedContext,
            parseError: parseError,
            isLoaded: isLoaded
        )
    }

    mutating func load(_ raw: String, origin: Origin) {
        text = raw
        self.origin = origin
        refreshContexts(keepingSelection: false)
    }

    mutating func selectContext(_ name: String) {
        guard contextNames.contains(name) else { return }
        selectedContext = name
    }

    mutating func clear() {
        text = ""
        origin = .none
        contextNames = []
        selectedContext = ""
        parseError = nil
    }

    private mutating func refreshContexts(keepingSelection: Bool) {
        parseError = nil
        let previous = selectedContext
        guard isLoaded else {
            contextNames = []
            selectedContext = ""
            return
        }
        do {
            let listed = try KubernetesKubeconfig.contexts(text)
            contextNames = listed.names
            if keepingSelection, listed.names.contains(previous) {
                selectedContext = previous
            } else {
                selectedContext = listed.current
            }
        } catch {
            contextNames = []
            selectedContext = ""
            parseError = KubernetesSettingsFormatting.errorSentence(error)
        }
    }
}

/// Presentational kubeconfig picker: status line + Choose File / Paste. Takes no kubeconfig body.
struct KubernetesKubeconfigSourceControls: View {
    let statusLine: String?
    let onChooseFile: () -> Void
    let onPaste: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(spacing: Theme.Spacing.gutterSM) {
                SettingsOutlineButton(
                    title: String(localized: "Choose file…"),
                    systemImage: "doc",
                    action: onChooseFile
                )
                SettingsOutlineButton(
                    title: String(localized: "Paste"),
                    systemImage: "doc.on.clipboard",
                    action: onPaste
                )
            }
            if let statusLine {
                Text(statusLine)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
            }
        }
    }
}

// MARK: - Add / replace sheet content (renderable)

/// Token-for-agent panel state for the root import sheet. Presentational only.
enum KubernetesRootTokenTargetUI: Equatable {
    case idle
    case loading
    case issuedServiceAccount(identity: String)
    /// Successful list, no agent SA outside system namespaces — yellow banner + Create.
    case fresh(systemNamespaces: [String])
    /// List failed or cancelled — Create stays available; no invented system-namespace banner.
    case createAvailable
    case ready(namespaces: [String], serviceAccounts: [String], verifiedLine: String?)

    /// Fresh vs Create-without-banner when root admin and no agent SA. Never invents names.
    static func rootAdminWithoutAgent(
        discoverySucceeded: Bool,
        discovery: KubernetesRootImport.Discovery
    ) -> KubernetesRootTokenTargetUI {
        if discoverySucceeded {
            let systemFound = discovery.namespaces.filter { KubernetesRootImport.systemNamespaces.contains($0) }
            return .fresh(systemNamespaces: systemFound)
        }
        return .createAvailable
    }
}

/// Presentational Add/Replace Kubernetes sheet body; fixture-friendly for ImageRenderer.
/// No AppDelegate — kubeconfig body never enters this view. No free-text Namespace/SA.
/// Title and Cancel / Seal & Import stay put; middle scrolls when `scrolls` is true.
struct ImportKubernetesClusterSheetContent: View {
    private static var sealNotice: String {
        String(localized: "Touch ID will seal this kubeconfig in hardware. Gate425 never displays raw credentials; they leave this Mac only in an encrypted backup you make.")
    }

    let title: String
    let kubeconfigStatusLine: String?
    let parsedServer: String?
    let parsedIdentity: String?
    let identityModePill: String?
    let contextNames: [String]
    @Binding var selectedContext: String
    let onChooseFile: () -> Void
    let onPaste: () -> Void
    let tokenTarget: KubernetesRootTokenTargetUI
    @Binding var namespace: String
    @Binding var serviceAccount: String
    let onNamespaceChange: (String) -> Void
    let onServiceAccountChange: (String) -> Void
    let onCreatePreferredAgent: () -> Void
    let onCopyKubectlLine: () -> Void
    let isCreatingAgent: Bool
    @Binding var alias: String
    let parseError: String?
    let errorMessage: String?
    let isImporting: Bool
    let canSubmit: Bool
    let onCancel: () -> Void
    let onImport: () -> Void
    /// `false` for ImageRenderer snapshots (ScrollView lays out empty there).
    var scrolls: Bool = true
    /// The "High-risk secret" row; nil hides it (render fixtures).
    var highRisk: Binding<Bool>? = nil
    @State private var sheetHeightCap = Theme.Layout.kubernetesImportSheetHeight

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            titleBar
                .fixedSize(horizontal: false, vertical: true)
            SettingsCardDivider()
            if scrolls {
                ScrollView {
                    middleColumn
                }
                .frame(minHeight: 0, maxHeight: .infinity)
            } else {
                middleColumn
            }
            SettingsCardDivider()
            footerBar
                .fixedSize(horizontal: false, vertical: true)
        }
        // Stitch 3c companion is max-w-lg. Height fits the three sections; the middle scrolls
        // inside that, and a short settings window is grown so Cancel / Seal stay on screen.
        .frame(
            width: Theme.Layout.kubernetesImportSheetWidth,
            height: min(Theme.Layout.kubernetesImportSheetHeight, sheetHeightCap)
        )
        .background(Theme.Colors.card)
        .background(ImportSheetWindowFit { available in
            if abs(available - sheetHeightCap) > 1 {
                sheetHeightCap = available
            }
        })
    }

    private var titleBar: some View {
        HStack {
            Text(title)
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
            Spacer()
            Image(systemName: "lock.fill")
                .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                .foregroundStyle(Theme.Colors.primary)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
        .background(Theme.Colors.surfaceContainerLow)
    }

    private var footerBar: some View {
        HStack {
            SettingsOutlineButton(title: String(localized: "Cancel"), action: onCancel)
            Spacer()
            SettingsPrimaryButton(
                title: isImporting
                    ? String(localized: "Importing…")
                    : String(localized: "Seal & Import"),
                isEnabled: !isImporting && canSubmit,
                action: onImport
            )
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
        .background(Theme.Colors.surfaceContainerLow)
    }

    private var middleColumn: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            fieldBlock(title: String(localized: "1. Kubeconfig")) {
                KubernetesKubeconfigSourceControls(
                    statusLine: kubeconfigStatusLine,
                    onChooseFile: onChooseFile,
                    onPaste: onPaste
                )
            }

            if showsDetectedClusterCard {
                detectedClusterCard
            }

            SettingsGroupedCard {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                    Text(KubernetesSettingsFormatting.agentTokenTargetTitle)
                        .font(Theme.Typography.labelLG)
                        .foregroundStyle(Theme.Colors.onSurface)
                    tokenTargetBody
                }
                .padding(Theme.Spacing.gutterLG)
            }

            if let parseError {
                Text(parseError)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.warning)
            }

            if let highRisk {
                HighRiskSourceField(isOn: highRisk)
            }

            HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
                Image(systemName: "touchid")
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
                Text(Self.sealNotice)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(Theme.Spacing.gutterMD)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.Colors.surfaceContainer)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )

            if let errorMessage {
                Text(errorMessage)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.error)
                    .textSelection(.enabled)
            }
        }
        .padding(Theme.Spacing.gutterLG)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    var showsDetectedClusterCard: Bool {
        !contextNames.isEmpty || parsedServer != nil || parsedIdentity != nil
    }

    private var detectedClusterCard: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack {
                Text(String(localized: "2. Detected Cluster & Identity"))
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textCase(.uppercase)
                Spacer(minLength: Theme.Spacing.gutterSM)
                if let identityModePill {
                    Text(identityModePill)
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSecondaryContainer)
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXXS)
                        .background(Theme.Colors.secondaryContainer)
                        .clipShape(Capsule())
                }
            }
            if parsedServer != nil || parsedIdentity != nil {
                HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                        Text(String(localized: "API Server"))
                            .font(Theme.Typography.labelSM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        Text(parsedServer ?? "—")
                            .font(Theme.Typography.monoSM)
                            .foregroundStyle(Theme.Colors.onSurface)
                            .textSelection(.enabled)
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                        Text(String(localized: "Who you are in this config"))
                            .font(Theme.Typography.labelSM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        Text(parsedIdentity ?? "—")
                            .font(Theme.Typography.monoSM)
                            .foregroundStyle(Theme.Colors.onSurface)
                            .textSelection(.enabled)
                            .lineLimit(2)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            HStack(alignment: .bottom, spacing: Theme.Spacing.gutterSM) {
                if !contextNames.isEmpty {
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                        Text(String(localized: "Context"))
                            .font(Theme.Typography.labelSM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        Picker("", selection: $selectedContext) {
                            ForEach(contextNames, id: \.self) { name in
                                Text(name).tag(name)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    Text(String(localized: "Alias"))
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                    TextField("", text: $alias)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.bodyMD)
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXS)
                        .background(Theme.Colors.surfaceContainerLowest)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                        )
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(Theme.Spacing.gutterMD)
        .background(Theme.Colors.surfaceContainerLow)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    @ViewBuilder
    private var tokenTargetBody: some View {
        switch tokenTarget {
        case .idle:
            Text(KubernetesSettingsFormatting.agentTokenIdleNote)
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
        case .loading:
            Text(String(localized: "Listing namespaces and ServiceAccounts…"))
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
        case .issuedServiceAccount(let identity):
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                Text(identity)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .textSelection(.enabled)
                Text(KubernetesSettingsFormatting.issuedServiceAccountNotThisSheetNote)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .fixedSize(horizontal: false, vertical: true)
            }
        case .fresh(let systemNamespaces):
            freshBanner(systemNamespaces: systemNamespaces)
        case .createAvailable:
            // List failed/cancelled: Create stays hittable; no invented fresh banner.
            createAgentOptions
        case .ready(let namespaces, let serviceAccounts, let verifiedLine):
            readyPickers(
                namespaces: namespaces,
                serviceAccounts: serviceAccounts,
                verifiedLine: verifiedLine
            )
        }
    }

    private func freshBanner(systemNamespaces: [String]) -> some View {
        let listed = systemNamespaces.sorted().joined(separator: ", ")
        return VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterXS) {
                Image(systemName: "info.circle")
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                Text(KubernetesSettingsFormatting.freshClusterBanner(systemNamespacesListed: listed))
                    .font(Theme.Typography.bodySM)
                    .fixedSize(horizontal: false, vertical: true)
            }
            createAgentOptions
            Text(KubernetesSettingsFormatting.masterMintsOnlyNote)
                .font(Theme.Typography.bodySM)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.gutterSM)
        .foregroundStyle(Theme.Colors.onWarningContainer)
        .background(Theme.Colors.warningContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
    }

    /// Option A + Option B. Button title stays fully visible; description wraps under it.
    private var createAgentOptions: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                Text(String(localized: "Option A: Create with this root kubeconfig"))
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .fixedSize(horizontal: false, vertical: true)
                SettingsPrimaryButton(
                    title: String(localized: "Create agents/gate-agent"),
                    isEnabled: !isCreatingAgent,
                    action: onCreatePreferredAgent
                )
                Text(KubernetesSettingsFormatting.createPreferredAgentNote)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(Theme.Spacing.gutterSM)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.Colors.surfaceContainerLowest)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
            HStack(spacing: Theme.Spacing.gutterSM) {
                HStack(alignment: .top, spacing: Theme.Spacing.gutterXS) {
                    Text(KubernetesSettingsFormatting.optionBLabel)
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                    Text(KubernetesRootImport.kubectlCreateLine)
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .lineLimit(2)
                        .textSelection(.enabled)
                }
                Button(String(localized: "Copy"), action: onCopyKubectlLine)
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.primary)
                    .buttonStyle(.plain)
            }
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXS)
            .background(Theme.Colors.surfaceContainerLowest)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
            if case .createAvailable = tokenTarget {
                Text(KubernetesSettingsFormatting.masterMintsOnlyNote)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func readyPickers(
        namespaces: [String],
        serviceAccounts: [String],
        verifiedLine: String?
    ) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    Text(String(localized: "Namespace (from cluster)"))
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                    Picker("", selection: Binding(
                        get: { namespace },
                        set: { onNamespaceChange($0) }
                    )) {
                        ForEach(namespaces, id: \.self) { name in
                            Text(name).tag(name)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    Text(String(localized: "ServiceAccount (existing)"))
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                    Picker("", selection: Binding(
                        get: { serviceAccount },
                        set: { onServiceAccountChange($0) }
                    )) {
                        ForEach(serviceAccounts, id: \.self) { name in
                            Text(name).tag(name)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            if let verifiedLine {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    Text(verifiedLine)
                        .font(Theme.Typography.bodySM)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, Theme.Spacing.gutterMD)
                .padding(.vertical, Theme.Spacing.gutterXS)
                .frame(maxWidth: .infinity, alignment: .leading)
                .foregroundStyle(Theme.Colors.onSuccessContainer)
                .background(Theme.Colors.successContainer)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            }
            Text(KubernetesSettingsFormatting.masterMintsOnlyNote)
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func fieldBlock<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            Text(title)
                .font(Theme.Typography.labelLG)
                .foregroundStyle(Theme.Colors.onSurface)
            content()
                .padding(.horizontal, Theme.Spacing.gutterMD)
                .padding(.vertical, Theme.Spacing.gutterXS)
                .background(Theme.Colors.surfaceContainerLow)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                )
        }
    }
}

/// Grows a short settings window so the import sheet is not clipped, and reports how tall
/// the sheet may be on this screen.
private struct ImportSheetWindowFit: NSViewRepresentable {
    var onCap: (CGFloat) -> Void

    func makeNSView(context: Context) -> FitView {
        let view = FitView()
        view.onCap = onCap
        return view
    }

    func updateNSView(_ view: FitView, context: Context) {
        view.onCap = onCap
    }

    final class FitView: NSView {
        var onCap: (CGFloat) -> Void = { _ in }
        private var didFit = false

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard window != nil, !didFit else { return }
            didFit = true
            DispatchQueue.main.async { self.apply() }
        }

        override func layout() {
            super.layout()
            // SwiftUI lays the sheet out after this returns and will put the footer on the Dock.
            // Clamp on the next turn so the correction is the last write.
            guard !clampScheduled else { return }
            clampScheduled = true
            DispatchQueue.main.async { [weak self] in
                self?.clampScheduled = false
                self?.apply()
            }
        }

        private var clampScheduled = false

        private func apply() {
            guard let screen = window?.screen ?? window?.sheetParent?.screen else { return }
            let full = screen.frame
            let visible = screen.visibleFrame
            let topInset = full.maxY - visible.maxY
            let bottomInset = visible.minY - full.minY
            // A sheet SwiftUI centers on the full frame still has to clear the Dock.
            let available = max(
                Theme.Layout.settingsWindowMinHeight,
                full.height - (max(topInset, bottomInset) * 2) - 48
            )
            onCap(available)
            if let parent = window?.sheetParent {
                let desired = min(available + 28, visible.height)
                var frame = parent.frame
                if desired > frame.height + 2 {
                    let delta = desired - frame.height
                    frame.size.height = desired
                    frame.origin.y = max(visible.minY, frame.origin.y - delta)
                }
                frame = Self.fitted(frame, to: visible)
                if frame != parent.frame {
                    parent.setFrame(frame, display: true)
                }
            }
            clampIntoVisibleFrame(visible)
        }

        /// The sheet window is not the settings window. A tall sheet hangs past `visibleFrame`
        /// and the footer buttons land on the Dock.
        private func clampIntoVisibleFrame(_ visible: NSRect) {
            guard let window else { return }
            let fitted = Self.fitted(window.frame, to: visible)
            guard fitted != window.frame else { return }
            window.setFrame(fitted, display: true)
        }

        private static func fitted(_ frame: NSRect, to visible: NSRect) -> NSRect {
            var frame = frame
            if frame.width > visible.width { frame.size.width = visible.width }
            if frame.height > visible.height { frame.size.height = visible.height }
            if frame.maxX > visible.maxX { frame.origin.x -= frame.maxX - visible.maxX }
            if frame.minX < visible.minX { frame.origin.x = visible.minX }
            if frame.maxY > visible.maxY { frame.origin.y -= frame.maxY - visible.maxY }
            if frame.minY < visible.minY { frame.origin.y = visible.minY }
            return frame
        }
    }
}

// MARK: - Add / replace sheet

/// Owns the current sheet probe and the TokenRequest bound to its selected target.
struct KubernetesImportProbeState {
    struct Verification: Equatable {
        let id = UUID()
        let generation: Int
        let context: String
        let namespace: String
        let serviceAccount: String
    }

    private(set) var generation = 0
    private(set) var isCreatingAgent = false
    var isDiscovering = false
    private(set) var verifiedLine: String?
    var errorMessage: String?
    private var currentVerification: Verification?

    var isLoading: Bool { isDiscovering || isCreatingAgent }
    var verifySucceeded: Bool { verifiedLine != nil }

    mutating func beginDiscovery() -> Int {
        generation += 1
        isDiscovering = false
        isCreatingAgent = false
        invalidateVerification()
        errorMessage = nil
        return generation
    }

    mutating func beginCreation() -> Int {
        let generation = beginDiscovery()
        isCreatingAgent = true
        return generation
    }

    mutating func finishCreation(_ generation: Int) {
        if self.generation == generation { isCreatingAgent = false }
    }

    mutating func invalidateVerification() {
        currentVerification = nil
        verifiedLine = nil
    }

    mutating func beginVerification(context: String, namespace: String, serviceAccount: String) -> Verification {
        verifiedLine = nil
        errorMessage = nil
        let verification = Verification(
            generation: generation,
            context: context,
            namespace: namespace,
            serviceAccount: serviceAccount
        )
        currentVerification = verification
        return verification
    }

    func isCurrent(_ verification: Verification) -> Bool {
        generation == verification.generation && currentVerification == verification
    }

    mutating func finishVerification(_ verification: Verification, result: Result<Void, Error>) {
        guard isCurrent(verification) else { return }
        switch result {
        case .success:
            verifiedLine = KubernetesSettingsFormatting.verifiedTokenRequestLine(
                namespace: verification.namespace,
                serviceAccount: verification.serviceAccount
            )
            errorMessage = nil
        case .failure(let error):
            invalidateVerification()
            errorMessage = KubernetesSettingsFormatting.errorSentence(error)
        }
    }
}

struct ImportKubernetesClusterSheet: View {
    let appDelegate: Gate425AppDelegate
    let replacing: KubernetesClusterRecord?
    let onImported: (KubernetesClusterRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var draft = KubernetesKubeconfigDraft()
    @State private var namespace: String
    @State private var serviceAccount: String
    @State private var alias: String
    @State private var isImporting = false
    @State private var highRisk = false
    @State private var parsedServer: String?
    @State private var parsedIdentity: String?
    @State private var identityModePill: String?
    @State private var identityKind: KubernetesRootImport.IdentityKind?
    @State private var discovery = KubernetesRootImport.Discovery.empty()
    /// True only after a namespace list that completed successfully.
    @State private var discoverySucceeded = false
    @State private var probe = KubernetesImportProbeState()
    @State private var discoverTask: Task<Void, Never>?

    init(
        appDelegate: Gate425AppDelegate,
        replacing: KubernetesClusterRecord?,
        onImported: @escaping (KubernetesClusterRecord) -> Void
    ) {
        self.appDelegate = appDelegate
        self.replacing = replacing
        self.onImported = onImported
        _namespace = State(initialValue: replacing?.namespace ?? "")
        _serviceAccount = State(initialValue: replacing?.serviceAccount ?? "")
        _alias = State(initialValue: replacing?.alias ?? "")
    }

    var body: some View {
        let snapshot = draft.displaySnapshot
        return ImportKubernetesClusterSheetContent(
            title: replacing == nil
                ? String(localized: "Add Kubernetes Cluster")
                : String(localized: "Replace Kubernetes cluster"),
            kubeconfigStatusLine: snapshot.statusLine,
            parsedServer: parsedServer,
            parsedIdentity: parsedIdentity,
            identityModePill: identityModePill,
            contextNames: snapshot.contextNames,
            selectedContext: contextSelection,
            onChooseFile: chooseFile,
            onPaste: pasteFromPasteboard,
            tokenTarget: tokenTargetUI,
            namespace: $namespace,
            serviceAccount: $serviceAccount,
            onNamespaceChange: { selectNamespace($0) },
            onServiceAccountChange: { selectServiceAccount($0) },
            onCreatePreferredAgent: startCreate,
            onCopyKubectlLine: copyKubectlLine,
            isCreatingAgent: probe.isCreatingAgent,
            alias: $alias,
            parseError: snapshot.parseError,
            errorMessage: probe.errorMessage,
            isImporting: isImporting,
            canSubmit: canSubmit,
            onCancel: {
                clearSensitiveFields()
                dismiss()
            },
            onImport: { Task { await runImport() } },
            highRisk: $highRisk
        )
        .onDisappear(perform: clearSensitiveFields)
        .task {
            if let replacing { highRisk = await appDelegate.isHighRisk(replacing.id) }
        }
    }

    private var contextSelection: Binding<String> {
        Binding(
            get: { draft.selectedContext },
            set: { newValue in
                guard newValue != draft.selectedContext, draft.contextNames.contains(newValue) else { return }
                draft.selectContext(newValue)
                applySuggestedAlias(for: newValue)
                startDiscover()
            }
        )
    }

    private var canSubmit: Bool {
        KubernetesRootImport.canSubmit(
            identity: identityKind,
            namespace: namespace,
            serviceAccount: serviceAccount,
            verifySucceeded: probe.verifySucceeded
        )
    }

    private var tokenTargetUI: KubernetesRootTokenTargetUI {
        if !draft.isLoaded { return .idle }
        if probe.isLoading { return .loading }
        switch identityKind {
        case .none:
            return .idle
        case .issuedServiceAccount(let display):
            return .issuedServiceAccount(identity: display)
        case .rootAdmin:
            if discovery.hasAgentServiceAccount {
                let namespaces = discovery.selectableNamespaces
                let sas = discovery.serviceAccountsByNamespace[namespace] ?? []
                return .ready(
                    namespaces: namespaces,
                    serviceAccounts: sas,
                    verifiedLine: probe.verifiedLine
                )
            }
            return .rootAdminWithoutAgent(
                discoverySucceeded: discoverySucceeded,
                discovery: discovery
            )
        }
    }

    /// Single-flight discover: cancel the previous probe before starting.
    private func startDiscover() {
        let generation = resetProbeStateKeepingAlias()
        discoverTask = Task {
            await refreshParsedAndDiscover(generation: generation)
        }
    }

    /// Fills the alias from the context name when the field is empty or still holds a
    /// previous context suggestion (so a typed alias is not overwritten).
    private func applySuggestedAlias(for contextName: String) {
        guard replacing == nil else { return }
        let suggestion = KubernetesClusterImporter.suggestedAlias(for: contextName)
        let trimmed = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || draft.contextNames.contains(where: {
            KubernetesClusterImporter.suggestedAlias(for: $0) == trimmed
        }) {
            alias = suggestion
        }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.plainText, .data]
        panel.allowsOtherFileTypes = true
        panel.message = String(localized: "Choose a kubeconfig file")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let text = try String(contentsOf: url, encoding: .utf8)
            draft.load(text, origin: .file(name: url.lastPathComponent))
            if replacing == nil, alias.isEmpty {
                alias = KubernetesClusterImporter.suggestedAlias(for: draft.selectedContext)
            }
            startDiscover()
        } catch {
            probe.errorMessage = String(localized: "Could not read that file.")
        }
    }

    private func pasteFromPasteboard() {
        guard let text = NSPasteboard.general.string(forType: .string),
              !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            probe.errorMessage = String(localized: "Clipboard has no kubeconfig text.")
            return
        }
        draft.load(text, origin: .pasted)
        if replacing == nil, alias.isEmpty {
            alias = KubernetesClusterImporter.suggestedAlias(for: draft.selectedContext)
        }
        startDiscover()
    }

    private func selectNamespace(_ name: String) {
        namespace = name
        let sas = discovery.serviceAccountsByNamespace[name] ?? []
        if !sas.contains(serviceAccount) {
            serviceAccount = sas.first ?? ""
        }
        guard let verification = verificationForSelection() else { return }
        Task { await verifySelection(verification) }
    }

    private func selectServiceAccount(_ name: String) {
        serviceAccount = name
        guard let verification = verificationForSelection() else { return }
        Task { await verifySelection(verification) }
    }

    private func copyKubectlLine() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(KubernetesRootImport.kubectlCreateLine, forType: .string)
    }

    private func refreshParsedAndDiscover(generation: Int) async {
        guard generation == probe.generation, draft.isLoaded, draft.parseError == nil else { return }
        let contextOverride = draft.contextNames.count > 1 ? draft.selectedContext : nil
        let parsed: KubernetesKubeconfigImport
        do {
            parsed = try KubernetesKubeconfig.parse(draft.text, contextName: contextOverride)
        } catch {
            guard generation == probe.generation else { return }
            probe.errorMessage = KubernetesSettingsFormatting.errorSentence(error)
            return
        }
        defer { KubernetesClusterImporter.wipeUser(parsed.user) }

        let kind = KubernetesRootImport.classify(parsed.user)
        identityKind = kind
        parsedServer = parsed.server.displayString
        switch kind {
        case .rootAdmin(let display):
            parsedIdentity = display
            identityModePill = String(localized: "Admin / Root")
        case .issuedServiceAccount(let display):
            parsedIdentity = display
            identityModePill = String(localized: "Restricted · SA Token")
            // Issued-SA form is not this sheet.
            return
        }

        guard KubernetesRootImport.shouldProbeCluster(for: kind) else { return }

        probe.isDiscovering = true
        defer { if generation == probe.generation { probe.isDiscovering = false } }
        let aliasForProbe = resolvedAliasForProbe()
        let credential: KubernetesCredential
        do {
            credential = try KubernetesRootImport.discoveryCredential(from: parsed, alias: aliasForProbe)
        } catch {
            probe.errorMessage = KubernetesSettingsFormatting.listErrorSentence(error)
            return
        }
        defer { credential.wipeSecret() }

        let recordID = UUID()
        let client = KubernetesAPIClient.make(recordID: recordID, pool: KubernetesIdentityPool.process)
        defer { client.endAccess() }
        do {
            let listed = try await KubernetesRootImport.discover(credential, client: client)
            guard generation == probe.generation else { return }
            discovery = listed
            discoverySucceeded = true
            probe.errorMessage = nil
            if let selection = preferredSelection(in: listed) {
                namespace = selection.namespace
                serviceAccount = selection.serviceAccount
                if let verification = verificationForSelection() {
                    await verifySelection(verification, credentialSeed: parsed, alias: aliasForProbe)
                }
            } else {
                namespace = ""
                serviceAccount = ""
                probe.invalidateVerification()
            }
        } catch {
            // Superseded probe (generation race or cancelled Task) must not set errorMessage.
            guard generation == probe.generation else { return }
            discovery = .empty()
            discoverySucceeded = false
            probe.invalidateVerification()
            probe.errorMessage = KubernetesSettingsFormatting.listErrorSentence(error)
        }
    }

    private func preferredSelection(
        in listed: KubernetesRootImport.Discovery
    ) -> (namespace: String, serviceAccount: String)? {
        if let replacing,
           let sas = listed.serviceAccountsByNamespace[replacing.namespace],
           sas.contains(replacing.serviceAccount)
        {
            return (replacing.namespace, replacing.serviceAccount)
        }
        return KubernetesRootImport.defaultSelection(in: listed)
    }

    private func startCreate() {
        guard case .rootAdmin = identityKind, !probe.isLoading else { return }
        discoverTask?.cancel()
        discoverTask = nil
        let generation = probe.beginCreation()
        Task { await createPreferredAgent(generation: generation) }
    }

    private func createPreferredAgent(generation: Int) async {
        guard generation == probe.generation else { return }
        defer { probe.finishCreation(generation) }
        let contextOverride = draft.contextNames.count > 1 ? draft.selectedContext : nil
        let parsed: KubernetesKubeconfigImport
        do {
            parsed = try KubernetesKubeconfig.parse(draft.text, contextName: contextOverride)
        } catch {
            probe.errorMessage = KubernetesSettingsFormatting.errorSentence(error)
            return
        }
        defer { KubernetesClusterImporter.wipeUser(parsed.user) }
        let aliasForProbe = resolvedAliasForProbe()
        let credential: KubernetesCredential
        do {
            credential = try KubernetesRootImport.discoveryCredential(from: parsed, alias: aliasForProbe)
        } catch {
            probe.errorMessage = KubernetesSettingsFormatting.errorSentence(error)
            return
        }
        defer { credential.wipeSecret() }
        let recordID = UUID()
        let client = KubernetesAPIClient.make(recordID: recordID, pool: KubernetesIdentityPool.process)
        defer { client.endAccess() }
        do {
            try await KubernetesRootImport.createPreferredAgentTarget(credential, client: client)
            guard generation == probe.generation else { return }
            let listed = try await KubernetesRootImport.discover(credential, client: client)
            guard generation == probe.generation else { return }
            discovery = listed
            discoverySucceeded = true
            namespace = KubernetesRootImport.preferredNamespace
            serviceAccount = KubernetesRootImport.preferredServiceAccount
            if let verification = verificationForSelection() {
                await verifySelection(verification, credentialSeed: parsed, alias: aliasForProbe)
            }
        } catch {
            guard generation == probe.generation else { return }
            probe.invalidateVerification()
            probe.errorMessage = KubernetesSettingsFormatting.errorSentence(error)
        }
    }

    private func verificationForSelection() -> KubernetesImportProbeState.Verification? {
        guard case .rootAdmin = identityKind else { return nil }
        let ns = namespace.trimmingCharacters(in: .whitespacesAndNewlines)
        let sa = serviceAccount.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ns.isEmpty, !sa.isEmpty else {
            probe.invalidateVerification()
            probe.errorMessage = nil
            return nil
        }
        return probe.beginVerification(context: draft.selectedContext, namespace: ns, serviceAccount: sa)
    }

    private func verifySelection(
        _ verification: KubernetesImportProbeState.Verification,
        credentialSeed: KubernetesKubeconfigImport? = nil,
        alias: String? = nil
    ) async {
        guard probe.isCurrent(verification) else { return }
        let parsed: KubernetesKubeconfigImport
        do {
            if let credentialSeed {
                parsed = credentialSeed
            } else {
                let contextOverride = draft.contextNames.count > 1 ? verification.context : nil
                parsed = try KubernetesKubeconfig.parse(draft.text, contextName: contextOverride)
            }
        } catch {
            probe.finishVerification(verification, result: .failure(error))
            return
        }
        defer {
            if credentialSeed == nil {
                KubernetesClusterImporter.wipeUser(parsed.user)
            }
        }

        let master: KubernetesCredential.Master
        switch parsed.user {
        case .clientCertificate(let certificatePEM, let keyPEM):
            master = .clientCertificate(certificatePEM: certificatePEM, keyPEM: keyPEM)
        case .bearer(let token):
            master = .bearer(token)
        }
        let result: Result<Void, Error>
        do {
            let credential = try KubernetesCredential(
                server: parsed.server,
                caPEM: parsed.caPEM,
                namespace: verification.namespace,
                serviceAccount: verification.serviceAccount,
                alias: alias ?? resolvedAliasForProbe(),
                master: master
            )
            defer { credential.wipeSecret() }
            try await KubernetesImportTargetVerifier.verify(credential)
            result = .success(())
        } catch {
            result = .failure(error)
        }
        probe.finishVerification(verification, result: result)
    }

    private func resolvedAliasForProbe() -> String {
        if let normalized = try? VaultConfig.normalizedAlias(alias) {
            return normalized
        }
        return KubernetesClusterImporter.suggestedAlias(for: draft.selectedContext)
    }

    private func runImport() async {
        guard canSubmit else { return }
        isImporting = true
        defer { isImporting = false }
        let text = draft.text
        do {
            let contextOverride = draft.contextNames.count > 1 ? draft.selectedContext : nil
            let record = try await appDelegate.importKubernetesCluster(
                kubeconfigText: text,
                contextName: contextOverride,
                namespace: namespace,
                serviceAccount: serviceAccount,
                alias: alias,
                replacing: replacing?.id
            )
            clearSensitiveFields()
            await appDelegate.setHighRisk(record.id, highRisk)
            onImported(record)
            dismiss()
        } catch {
            probe.errorMessage = KubernetesSettingsFormatting.errorSentence(error)
        }
    }

    private func resetProbeStateKeepingAlias() -> Int {
        discoverTask?.cancel()
        discoverTask = nil
        let generation = probe.beginDiscovery()
        parsedServer = nil
        parsedIdentity = nil
        identityModePill = nil
        identityKind = nil
        discovery = .empty()
        discoverySucceeded = false
        if replacing == nil {
            namespace = ""
            serviceAccount = ""
        }
        return generation
    }

    private func clearSensitiveFields() {
        draft.clear()
        _ = resetProbeStateKeepingAlias()
    }
}

// MARK: - Owner-facing strings (UIFormatting.swift is owned by another worker)

enum KubernetesSettingsFormatting {
    /// Section title for the Namespace/ServiceAccount card on the import sheet.
    static var agentTokenTargetTitle: String {
        String(localized: "3. Token for Agent")
    }

    /// Shown before a kubeconfig is loaded.
    static var agentTokenIdleNote: String {
        String(localized: "Load a kubeconfig to list namespaces and ServiceAccounts on the cluster.")
    }

    /// Bearer / issued-SA configs are not the root sheet.
    static var issuedServiceAccountNotThisSheetNote: String {
        String(localized: "This kubeconfig looks like an issued ServiceAccount identity. That import path is not this sheet yet.")
    }

    /// Fresh-cluster banner body.
    static func freshClusterBanner(systemNamespacesListed: String) -> String {
        if systemNamespacesListed.isEmpty {
            return String(localized: "There is no agent ServiceAccount yet outside system namespaces.")
        }
        return String(localized: "Fresh cluster: only \(systemNamespacesListed) found. There is no agent ServiceAccount yet.")
    }

    /// Option B label prefix. The kubectl line itself is not localized.
    static var optionBLabel: String {
        String(localized: "Option B:")
    }

    /// Under Option A create button. Wording matches agentClusterRoleRules.
    static var createPreferredAgentNote: String {
        String(localized: "Creates namespace agents, ServiceAccount gate-agent, and ClusterRole gate-agent. In every namespace that role can get, list, watch, create, delete, patch, and update namespaces, pods, pods/log, services, configmaps, and secrets. It can create pods/exec. It can get, list, and watch events. Not cluster-admin.")
    }

    /// Ceiling note under root token target.
    static var masterMintsOnlyNote: String {
        String(localized: "Master config only mints short-lived tokens for this ServiceAccount. Its RBAC is the agent's ceiling.")
    }

    /// Success line after TokenRequest verify.
    static func verifiedTokenRequestLine(namespace: String, serviceAccount: String) -> String {
        String(localized: "Verified: \(namespace)/\(serviceAccount) exists and accepts TokenRequest.")
    }

    /// Kept for older call sites / tests that still name the out-of-band note.
    static var agentTokenOutOfBandNote: String { masterMintsOnlyNote }

    static func importedLine(at date: Date) -> String {
        let importedText = date.formatted(date: .abbreviated, time: .omitted)
        return String(localized: "Imported \(importedText)")
    }

    static func importSuccessLine(_ record: KubernetesClusterRecord) -> String {
        String(localized: "Imported \(record.displayName).")
    }

    static func namespaceServiceAccountLine(_ record: KubernetesClusterRecord) -> String {
        "\(record.namespace)/\(record.serviceAccount)"
    }

    static func errorSentence(_ error: Error) -> String {
        if let kube = error as? KubernetesKubeconfigError {
            switch kube {
            case .empty:
                return String(localized: "Paste a kubeconfig or choose a file.")
            case .malformed:
                return String(localized: "That kubeconfig is not valid.")
            case .missingContext:
                return String(localized: "That kubeconfig has no usable context.")
            case .missingCluster:
                return String(localized: "That kubeconfig is missing its cluster.")
            case .missingUser:
                return String(localized: "That kubeconfig is missing its user.")
            case .exec:
                return String(localized: "Exec plugins are not accepted. Import a client certificate or a token.")
            case .authProvider:
                return String(localized: "Auth-provider plugins are not accepted. Import a client certificate or a token.")
            case .basicAuth:
                return String(localized: "Username and password auth is not accepted.")
            case .bothMethods:
                return String(localized: "Use either a client certificate or a token, not both.")
            case .incompleteClientCertificate:
                return String(localized: "Client certificate data is incomplete.")
            case .unexpectedAuth:
                return String(localized: "That user auth method is not accepted.")
            case .insecureSkipTLSVerify:
                return String(localized: "insecure-skip-tls-verify is not accepted.")
            case .notHTTPS:
                return String(localized: "The cluster server must use https.")
            case .invalidServer:
                return String(localized: "That cluster server URL is not valid.")
            case .missingCA:
                return String(localized: "The cluster needs a certificate authority.")
            case .unreadableCA:
                return String(localized: "The certificate-authority file could not be read.")
            }
        }
        if let validation = error as? KubernetesCredential.ValidationError {
            switch validation {
            case .invalidName:
                return String(localized: "Namespace and ServiceAccount must be DNS labels.")
            case .emptyAlias:
                return String(localized: "Enter an alias for this cluster.")
            case .invalidAlias:
                return String(localized: "The alias is at most 100 characters, with no control characters.")
            case .emptyCA, .missingMaster, .bothMasters, .emptySecret:
                return String(localized: "That kubeconfig credential is not usable.")
            }
        }
        if case VaultError.invalidConfig = error {
            return String(localized: "The alias is at most 100 characters, with no control characters.")
        }
        if case VaultError.notConfigured = error {
            return String(localized: "That Kubernetes cluster is not in the list.")
        }
        if case CredentialRenameError.aliasInUse = error {
            return String(localized: "Another cluster already has that alias.")
        }
        if let provider = error as? KubernetesProviderError {
            return importVerifySentence(provider)
        }
        if let key = error as? KubernetesKeyError {
            return importKeySentence(key)
        }
        if let url = error as? URLError {
            return importURLSentence(url)
        }
        return UIFormatting.vaultErrorSentence(error)
    }

    /// Owner-facing TokenRequest verify failures at import. No tokens or PEMs.
    private static func importVerifySentence(_ error: KubernetesProviderError) -> String {
        switch error {
        case .upstream(let status, let message):
            if status == 404 {
                return String(localized: "That Namespace or ServiceAccount was not found on the cluster.")
            }
            if status == 403 {
                return String(localized: "The imported credential is forbidden to mint tokens for that ServiceAccount.")
            }
            if message.isEmpty {
                return String(localized: "The cluster refused TokenRequest (HTTP \(status)).")
            }
            return String(localized: "The cluster refused TokenRequest (HTTP \(status)): \(message)")
        case .redirectRefused:
            return String(localized: "The cluster redirected the TokenRequest; import was refused.")
        case .malformedResponse:
            return String(localized: "The cluster TokenRequest response was not usable.")
        case .badRequest(let detail):
            return detail
        case .grantEnded:
            return String(localized: "The import TokenRequest was cancelled.")
        case .missingEntitlement:
            return String(localized: "Client certificate import needs the keychain entitlement.")
        case .clientIdentity:
            return String(localized: "The client certificate could not be installed for TokenRequest verify.")
        }
    }

    private static func importKeySentence(_ error: KubernetesKeyError) -> String {
        switch error {
        case .notPEM:
            return String(localized: "The client key or certificate is not PEM.")
        case .encrypted:
            return String(localized: "The client key is encrypted and cannot be imported.")
        case .unsupported:
            return String(localized: "That client key or certificate type is unsupported.")
        case .malformed:
            return String(localized: "The client key or certificate is malformed.")
        }
    }

    private static func importURLSentence(_ error: URLError) -> String {
        switch error.code {
        case .timedOut:
            return String(localized: "The cluster timed out during TokenRequest verify.")
        case .cannotFindHost, .dnsLookupFailed:
            return String(localized: "The cluster host could not be found.")
        case .cannotConnectToHost:
            return String(localized: "The cluster host could not be connected.")
        case .notConnectedToInternet:
            return String(localized: "This Mac is offline; TokenRequest verify could not reach the cluster.")
        case .networkConnectionLost:
            return String(localized: "The connection to the cluster was lost during TokenRequest verify.")
        case .secureConnectionFailed:
            return String(localized: "TLS handshake with the cluster failed.")
        case .serverCertificateUntrusted, .serverCertificateHasBadDate,
             .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot:
            return String(localized: "The cluster server certificate was refused.")
        case .clientCertificateRejected, .clientCertificateRequired:
            return String(localized: "The cluster refused the client certificate.")
        case .cancelled:
            return String(localized: "TokenRequest verify was cancelled.")
        default:
            return String(localized: "The cluster could not be reached during TokenRequest verify.")
        }
    }

    /// Namespace / ServiceAccount list failures on the import sheet.
    /// Cancellation is "list was cancelled", never the TokenRequest verify sentence.
    static func listErrorSentence(_ error: Error) -> String {
        if error is CancellationError {
            return listCancelledSentence
        }
        if let url = error as? URLError {
            return listURLSentence(url)
        }
        if let provider = error as? KubernetesProviderError {
            return listProviderSentence(provider)
        }
        if let key = error as? KubernetesKeyError {
            return importKeySentence(key)
        }
        return UIFormatting.vaultErrorSentence(error)
    }

    static var listCancelledSentence: String {
        String(localized: "Namespace list was cancelled.")
    }

    /// True when a discover/list error is a cancellation (Task or URLSession).
    static func isListCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let url = error as? URLError, url.code == .cancelled { return true }
        return false
    }

    private static func listURLSentence(_ error: URLError) -> String {
        switch error.code {
        case .cancelled:
            return listCancelledSentence
        case .timedOut:
            return String(localized: "The cluster timed out while listing namespaces.")
        case .cannotFindHost, .dnsLookupFailed:
            return String(localized: "The cluster host could not be found.")
        case .cannotConnectToHost:
            return String(localized: "The cluster host could not be connected.")
        case .notConnectedToInternet:
            return String(localized: "This Mac is offline; namespaces could not be listed.")
        case .networkConnectionLost:
            return String(localized: "The connection to the cluster was lost while listing namespaces.")
        case .secureConnectionFailed:
            return String(localized: "TLS handshake with the cluster failed.")
        case .serverCertificateUntrusted, .serverCertificateHasBadDate,
             .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot:
            return String(localized: "The cluster server certificate was refused.")
        case .clientCertificateRejected, .clientCertificateRequired:
            return String(localized: "The cluster refused the client certificate.")
        default:
            return String(localized: "Namespaces could not be listed on the cluster.")
        }
    }

    private static func listProviderSentence(_ error: KubernetesProviderError) -> String {
        switch error {
        case .upstream(let status, let message):
            if status == 403 {
                return String(localized: "The imported credential is forbidden to list namespaces.")
            }
            if message.isEmpty {
                return String(localized: "The cluster refused the namespace list (HTTP \(status)).")
            }
            return String(localized: "The cluster refused the namespace list (HTTP \(status)): \(message)")
        case .redirectRefused:
            return String(localized: "The cluster redirected the namespace list; import was refused.")
        case .malformedResponse:
            return String(localized: "The cluster namespace list response was not usable.")
        case .badRequest(let detail):
            return detail
        case .grantEnded:
            return listCancelledSentence
        case .missingEntitlement:
            return String(localized: "Client certificate import needs the keychain entitlement.")
        case .clientIdentity:
            return String(localized: "The client certificate could not be installed for the namespace list.")
        }
    }
}
