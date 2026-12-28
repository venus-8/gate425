import AppKit
import SwiftUI
import UniformTypeIdentifiers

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
        HStack(spacing: Theme.Spacing.gutterSM) {
            Text(statusLine ?? String(localized: "Choose a kubeconfig file"))
                .font(Theme.Typography.bodySM)
                .lineLimit(1)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
            SettingsOutlineButton(title: String(localized: "Choose file…"), action: onChooseFile)
            SettingsOutlineButton(title: String(localized: "Paste"), action: onPaste)
        }
    }
}

// MARK: - Add / replace sheet content (renderable)

/// Token-for-agent panel state for the root import sheet. Presentational only.
enum KubernetesRootTokenTargetUI: Equatable {
    case idle
    case loading
    case issuedServiceAccount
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
    @FocusState private var aliasFocused: Bool
    let title: String
    let kubeconfigStatusLine: String?
    let parsedServer: String?
    let identityModePill: String?
    let parsedIdentity: String?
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
    /// The import asks for the Mac password.
    var usesPassword = false
    var showSourceSelector = true
    @Environment(\.settingsSourceImportContext) private var context

    @ViewBuilder
    var body: some View {
        if scrolls {
            SettingsSheetScaffold(title: title) {
                middleColumn
            } footer: {
                SettingsSealFooter(
                    usesPassword: usesPassword,
                    primaryTitle: isImporting ? String(localized: "Importing…") : String(localized: "Seal & Import"),
                    isPrimaryEnabled: !isImporting && canSubmit,
                    isCancelEnabled: !isImporting,
                    onCancel: onCancel,
                    onPrimary: onImport
                )
            }
            .settingsInitialFieldFocus($aliasFocused)
        } else {
            middleColumn.padding(Theme.Spacing.gutterXL)
        }
    }

    private var middleColumn: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            if showSourceSelector, let context {
                SettingsSourceTypeSelector(selection: context.kind, isEnabled: !isImporting && !isCreatingAgent)
            }
            SettingsFormField(String(localized: "Kubeconfig")) {
                KubernetesKubeconfigSourceControls(
                    statusLine: kubeconfigStatusLine,
                    onChooseFile: onChooseFile,
                    onPaste: onPaste
                )
            }
            if let parseError {
                Text(parseError).font(Theme.Typography.bodySM).foregroundStyle(Theme.Colors.warning)
            }
            detectedClusterCard
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                if let parsedServer {
                    Text(parsedServer).font(Theme.Typography.monoSM).lineLimit(1).textSelection(.enabled)
                }
                if let identityModePill {
                    Text(identityModePill).font(Theme.Typography.labelSM)
                }
                if let parsedIdentity {
                    SettingsChrome.sectionCaption(String(localized: "Who you are in this config"))
                    Text(verbatim: parsedIdentity)
                        .font(Theme.Typography.monoSM)
                        .textSelection(.enabled)
                }
                tokenTargetBody
                if let errorMessage {
                    Text(errorMessage).font(Theme.Typography.bodyMD).foregroundStyle(Theme.Colors.error)
                        .textSelection(.enabled)
                }
            }
            .padding(Theme.Spacing.gutterSM)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.Colors.surfaceContainerLow)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            if let highRisk {
                SettingsRiskAndLabelRow(isHighRisk: highRisk)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var detectedClusterCard: some View {
        HStack(alignment: .bottom, spacing: Theme.Spacing.gutterSM) {
            SettingsFormField(String(localized: "Context")) {
                if contextNames.isEmpty {
                    Button {} label: {
                        HStack(spacing: Theme.Spacing.gutterXS) {
                            Text("No kubeconfig")
                            Spacer(minLength: Theme.Spacing.gutterXS)
                            Image(systemName: "chevron.up.chevron.down")
                                .accessibilityHidden(true)
                        }
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    }
                    .buttonStyle(.plain)
                    .disabled(true)
                    .accessibilityLabel("Context")
                    .accessibilityValue("No kubeconfig")
                } else {
                    Picker("Context", selection: $selectedContext) {
                        ForEach(contextNames, id: \.self) { name in Text(name).tag(name) }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                }
            }
            SettingsFormField(String(localized: "Alias (optional)")) {
                TextField("Alias", text: $alias, prompt: Text(verbatim: ""))
                    .focused($aliasFocused)
                    .textFieldStyle(.plain)
                    .font(Theme.Typography.bodyMD)
            }
        }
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
        case .issuedServiceAccount:
            Text(KubernetesSettingsFormatting.issuedServiceAccountNotThisSheetNote)
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .fixedSize(horizontal: false, vertical: true)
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
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            Text("No agent ServiceAccount found yet.")
                .font(Theme.Typography.bodySM)
            createAgentOptions
        }
        .padding(Theme.Spacing.gutterSM)
        .foregroundStyle(Theme.Colors.onWarningContainer)
        .background(Theme.Colors.warningContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
    }

    private var createAgentOptions: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            SettingsPrimaryButton(
                title: String(localized: "Create agents/gate-agent"),
                isEnabled: !isCreatingAgent,
                action: onCreatePreferredAgent
            )
            Text("Grants cluster-wide administrator rights to agents/gate-agent.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            DisclosureGroup(String(localized: "Create it with kubectl instead")) {
                HStack {
                    Text(KubernetesRootImport.kubectlCreateLine)
                        .font(Theme.Typography.monoSM)
                        .textSelection(.enabled)
                    Button(String(localized: "Copy"), action: onCopyKubectlLine)
                }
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
            Text("The ServiceAccount's RBAC limits agent access.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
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
    @State private var usesPassword = false
    @State private var parsedServer: String?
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
                ? String(localized: "Add Source")
                : String(localized: "Replace Kubernetes cluster"),
            kubeconfigStatusLine: snapshot.statusLine,
            parsedServer: parsedServer,
            identityModePill: identityModePill,
            parsedIdentity: parsedIdentity,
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
            highRisk: $highRisk,
            usesPassword: usesPassword,
            showSourceSelector: replacing == nil
        )
        .onDisappear(perform: clearSensitiveFields)
        .task {
            usesPassword = ApprovalProtection.system().asksPassword(for: replacing?.atRestMode)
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

    private var parsedIdentity: String? {
        switch identityKind {
        case .rootAdmin(let display), .issuedServiceAccount(let display): display
        case nil: nil
        }
    }

    private var tokenTargetUI: KubernetesRootTokenTargetUI {
        if !draft.isLoaded { return .idle }
        if probe.isLoading { return .loading }
        switch identityKind {
        case .none:
            return .idle
        case .issuedServiceAccount:
            return .issuedServiceAccount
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
        case .rootAdmin:
            identityModePill = String(localized: "Admin / Root")
        case .issuedServiceAccount:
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
            probe.errorMessage = UIFormatting.sentence(
                error, usesPassword: usesPassword, otherwise: KubernetesSettingsFormatting.errorSentence
            )
        }
    }

    private func resetProbeStateKeepingAlias() -> Int {
        discoverTask?.cancel()
        discoverTask = nil
        let generation = probe.beginDiscovery()
        parsedServer = nil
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
    /// Shown before a kubeconfig is loaded.
    static var agentTokenIdleNote: String {
        String(localized: "Load a kubeconfig to list namespaces and ServiceAccounts on the cluster.")
    }

    /// Bearer / issued-SA configs are not the root sheet.
    static var issuedServiceAccountNotThisSheetNote: String {
        String(localized: "This kubeconfig looks like an issued ServiceAccount identity. That import path is not this sheet yet.")
    }

    /// Success line after TokenRequest verify.
    static func verifiedTokenRequestLine(namespace: String, serviceAccount: String) -> String {
        String(localized: "Verified: \(namespace)/\(serviceAccount) exists and accepts TokenRequest.")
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
