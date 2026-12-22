import AppKit
import SwiftUI

/// Settings → Sources: one list for GitHub Apps, Kubernetes, Infisical, and AWS profiles.
struct SourcesSettingsView: View {
    let appDelegate: Gate425AppDelegate

    @ObservedObject private var checkStore: GitHubAppCheckStore
    @State private var filter: SourceFilter = .all
    @State private var apps: [GitHubAppRecord] = []
    @State private var clusters: [KubernetesClusterRecord] = []
    @State private var identities: [InfisicalIdentityRecord] = []
    @State private var profiles: [R2ProfileRecord] = []
    @State private var kvRecords: [KVSourceRecord] = []
    @State private var avatars: [GitHubAppRecord.ID: Data] = [:]
    @State private var highRiskIDs: Set<UUID> = []
    @State private var updatingHighRisk: Set<UUID> = []
    @State private var checkingID: GitHubAppRecord.ID?
    @State private var checkingKVID: KVSourceRecord.ID?
    @State private var checkingAWSID: R2ProfileRecord.ID?
    @State private var statusMessage: String?
    @State private var statusIsError = false

    @State private var showAddTypeSheet = false
    @State private var pendingAddKind: AddSourceKind?
    @State private var showGitHubImport = false
    @State private var showKubernetesImport = false
    @State private var showInfisicalImport = false
    @State private var showAWSImport = false
    @State private var showKVImport = false

    @State private var replaceGitHub: GitHubAppRecord?
    @State private var renameGitHub: GitHubAppRecord?
    @State private var avatarGitHub: GitHubAppRecord?
    @State private var removeGitHub: GitHubAppRecord?

    @State private var replaceCluster: KubernetesClusterRecord?
    @State private var renameCluster: KubernetesClusterRecord?
    @State private var removeCluster: KubernetesClusterRecord?

    @State private var replaceIdentity: InfisicalIdentityRecord?
    @State private var renameIdentity: InfisicalIdentityRecord?
    @State private var removeIdentity: InfisicalIdentityRecord?
    @State private var revealIdentity: InfisicalIdentityRecord?

    @State private var editProfile: R2ProfileRecord?
    @State private var removeProfile: R2ProfileRecord?

    @State private var editKV: KVSourceRecord?
    @State private var removeKV: KVSourceRecord?

    @State private var showExportBackup = false
    @State private var restoreSelection: BackupRestoreSelection?
    @AppStorage(AppModeSetting.defaultsKey) private var modeRaw = AppMode.gate.rawValue

    init(appDelegate: Gate425AppDelegate) {
        self.appDelegate = appDelegate
        self._checkStore = ObservedObject(wrappedValue: appDelegate.checkStore)
    }

    private func present(_ kind: AddSourceKind) {
        switch kind {
        case .github: showGitHubImport = true
        case .kubernetes: showKubernetesImport = true
        case .infisical: showInfisicalImport = true
        case .aws: showAWSImport = true
        case .kv: showKVImport = true
        }
    }

    private func copyToPasteboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    var body: some View {
        SourcesSettingsContent(
            filter: $filter,
            rows: rows,
            githubCount: apps.count,
            kubernetesCount: clusters.count,
            infisicalCount: identities.count,
            awsCount: profiles.count,
            kvCount: kvRecords.count,
            checkingGitHubID: checkingID,
            checkingKVID: checkingKVID,
            checkingAWSID: checkingAWSID,
            statusMessage: statusMessage,
            statusIsError: statusIsError,
            highRiskIDs: highRiskIDs,
            updatingHighRisk: updatingHighRisk,
            onHighRiskChange: { id, highRisk in
                updatingHighRisk.insert(id)
                Task {
                    highRiskIDs = await appDelegate.broker.setSourceHighRisk(id, highRisk: highRisk)
                    updatingHighRisk.remove(id)
                }
            },
            onAdd: {
                if let kind = AddSourceKind(filter: filter) {
                    present(kind)
                } else {
                    showAddTypeSheet = true
                }
            },
            onCopyName: { name in
                NSPasteboard.general.clearContents()
                return NSPasteboard.general.setString(name, forType: .string)
            },
            onCopyKV: { text, target in
                copyToPasteboard(text)
                statusMessage = KVSettingsFormatting.copiedLine(target)
                statusIsError = false
            },
            onCopyAWS: { text, target in
                copyToPasteboard(text)
                statusMessage = R2SettingsFormatting.copiedLine(target)
                statusIsError = false
            },
            onCheckGitHub: { await runCheck($0) },
            onRenameGitHub: { renameGitHub = $0 },
            onReplaceGitHub: { replaceGitHub = $0 },
            onAvatarGitHub: { avatarGitHub = $0 },
            onRemoveGitHub: { removeGitHub = $0 },
            onRenameKubernetes: { renameCluster = $0 },
            onReplaceKubernetes: { replaceCluster = $0 },
            onRemoveKubernetes: { removeCluster = $0 },
            onRenameInfisical: { renameIdentity = $0 },
            onReplaceInfisical: { replaceIdentity = $0 },
            onRemoveInfisical: { removeIdentity = $0 },
            onRevealInfisical: { revealIdentity = $0 },
            onCheckAWS: { await runAWSCheck($0) },
            onEditAWS: { editProfile = $0 },
            onRemoveAWS: { removeProfile = $0 },
            onCheckKV: { await runKVCheck($0) },
            onEditKV: { editKV = $0 },
            onRemoveKV: { removeKV = $0 },
            backupUnavailableReason: AppMode(rawValue: modeRaw) == .relay ? BackupSettingsButtons.relayClientReason : nil,
            onExportBackup: { showExportBackup = true },
            onRestoreBackup: { chooseBackup() }
        )
        .task { await reload() }
        .sheet(isPresented: $showExportBackup) {
            ExportBackupSheet(service: appDelegate.backupService())
        }
        .sheet(item: $restoreSelection) { selection in
            RestoreBackupSheet(service: appDelegate.backupService(), selection: selection) {
                await reload()
            }
        }
        .sheet(isPresented: $showAddTypeSheet, onDismiss: {
            guard let pendingAddKind else { return }
            self.pendingAddKind = nil
            present(pendingAddKind)
        }) {
            AddSourceTypeSheet { kind in
                pendingAddKind = kind
                showAddTypeSheet = false
            }
        }
        .sheet(isPresented: $showGitHubImport) {
            ImportAppSheet(appDelegate: appDelegate, replacing: nil) { record, avatar in
                storeAvatar(avatar, for: record.id)
                statusMessage = UIFormatting.importSuccessLine(record)
                statusIsError = false
                await reload()
            }
        }
        .sheet(isPresented: $showKubernetesImport) {
            ImportKubernetesClusterSheet(appDelegate: appDelegate, replacing: nil) { record in
                statusMessage = KubernetesSettingsFormatting.importSuccessLine(record)
                statusIsError = false
                awaitMainReload()
            }
        }
        .sheet(isPresented: $showInfisicalImport) {
            ImportInfisicalIdentitySheet(appDelegate: appDelegate, replacing: nil) { record in
                statusMessage = UIFormatting.infisicalImportSuccessLine(record)
                statusIsError = false
                awaitMainReload()
            }
        }
        .sheet(item: $revealIdentity) { target in
            RevealInfisicalSecretSheet(appDelegate: appDelegate, identity: target)
        }
        .sheet(isPresented: $showAWSImport) {
            ImportR2ProfileSheet(appDelegate: appDelegate) { record in
                statusMessage = String(localized: "Imported \(record.alias).")
                statusIsError = false
                awaitMainReload()
            }
        }
        .sheet(item: $replaceGitHub) { target in
            ImportAppSheet(appDelegate: appDelegate, replacing: target) { record, avatar in
                storeAvatar(avatar, for: record.id)
                statusMessage = UIFormatting.importSuccessLine(record)
                statusIsError = false
                await reload()
            }
        }
        .sheet(item: $avatarGitHub) { target in
            GitHubAppAvatarSheet(app: target, current: avatars[target.id]) { data in
                saveAvatar(data, for: target.id)
                statusMessage = String(localized: "Avatar saved.")
                statusIsError = false
            }
        }
        .sheet(item: $renameGitHub) { target in
            RenameAliasSheet(
                title: String(localized: "Rename GitHub App"),
                fieldTitle: String(localized: "Alias (optional)"),
                placeholder: "App \(target.appID)",
                touchIDNote: String(localized: "The key stays as it is and live grants keep running."),
                initialAlias: target.alias ?? "",
                allowsEmpty: true,
                errorSentence: UIFormatting.vaultErrorSentence
            ) { alias in
                _ = try await appDelegate.vault.renameApp(id: target.id, alias: alias)
                statusMessage = String(localized: "Renamed.")
                statusIsError = false
                await reload()
            }
        }
        .confirmationDialog(
            "Remove \(removeGitHub?.displayName ?? String(localized: "this App"))?",
            isPresented: Binding(
                get: { removeGitHub != nil },
                set: { if !$0 { removeGitHub = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let removeGitHub {
                    Task { await removeGitHubApp(removeGitHub) }
                }
            }
            Button("Cancel", role: .cancel) { removeGitHub = nil }
        } message: {
            Text("Its key is deleted from this Mac. Live grants end.")
        }
        .sheet(item: $replaceCluster) { target in
            ImportKubernetesClusterSheet(appDelegate: appDelegate, replacing: target) { record in
                statusMessage = KubernetesSettingsFormatting.importSuccessLine(record)
                statusIsError = false
                awaitMainReload()
            }
        }
        .sheet(item: $renameCluster) { target in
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
                awaitMainReload()
            }
        }
        .confirmationDialog(
            "Remove \(removeCluster?.displayName ?? String(localized: "this cluster"))?",
            isPresented: Binding(
                get: { removeCluster != nil },
                set: { if !$0 { removeCluster = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let removeCluster {
                    Task { await removeKubernetes(removeCluster) }
                }
            }
            Button("Cancel", role: .cancel) { removeCluster = nil }
        } message: {
            Text("Its kubeconfig credential is deleted from this Mac. Live grants end.")
        }
        .sheet(item: $replaceIdentity) { target in
            ImportInfisicalIdentitySheet(appDelegate: appDelegate, replacing: target) { record in
                statusMessage = UIFormatting.infisicalImportSuccessLine(record)
                statusIsError = false
                awaitMainReload()
            }
        }
        .sheet(item: $renameIdentity) { target in
            RenameAliasSheet(
                title: String(localized: "Rename Infisical identity"),
                fieldTitle: String(localized: "Alias (optional)"),
                placeholder: target.displayHost,
                touchIDNote: String(localized: "Touch ID will confirm the new name. The client secret stays as it is and live grants keep running."),
                initialAlias: target.alias ?? "",
                allowsEmpty: true,
                errorSentence: UIFormatting.infisicalErrorSentence
            ) { alias in
                let record = try await appDelegate.renameInfisicalIdentity(target.id, alias: alias)
                statusMessage = String(localized: "Renamed to \(record.displayName).")
                statusIsError = false
                awaitMainReload()
            }
        }
        .confirmationDialog(
            "Remove \(removeIdentity?.displayName ?? String(localized: "this identity"))?",
            isPresented: Binding(
                get: { removeIdentity != nil },
                set: { if !$0 { removeIdentity = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let removeIdentity {
                    Task { await removeInfisical(removeIdentity) }
                }
            }
            Button("Cancel", role: .cancel) { removeIdentity = nil }
        } message: {
            Text("Its client secret is deleted from this Mac. Live grants end.")
        }
        .sheet(item: $editProfile) { target in
            EditR2ProfileSheet(appDelegate: appDelegate, record: target) { record in
                statusMessage = String(localized: "Saved \(record.alias).")
                statusIsError = false
                awaitMainReload()
            }
        }
        .confirmationDialog(
            "Remove \(removeProfile?.displayName ?? String(localized: "this profile"))?",
            isPresented: Binding(
                get: { removeProfile != nil },
                set: { if !$0 { removeProfile = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let removeProfile {
                    Task { await removeAWS(removeProfile) }
                }
            }
            Button("Cancel", role: .cancel) { removeProfile = nil }
        } message: {
            Text("Its access key is deleted from this Mac. Live grants end.")
        }
        .sheet(isPresented: $showKVImport) {
            ImportKVSourceSheet(appDelegate: appDelegate) { record in
                statusMessage = String(localized: "Imported \(record.name).")
                statusIsError = false
                awaitMainReload()
            }
        }
        .sheet(item: $editKV) { target in
            EditKVSourceSheet(appDelegate: appDelegate, record: target) { record in
                statusMessage = String(localized: "Saved \(record.name).")
                statusIsError = false
                awaitMainReload()
            }
        }
        .confirmationDialog(
            "Remove \(removeKV?.name ?? String(localized: "this KV source"))?",
            isPresented: Binding(
                get: { removeKV != nil },
                set: { if !$0 { removeKV = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let removeKV {
                    Task { await removeKVSource(removeKV) }
                }
            }
            Button("Cancel", role: .cancel) { removeKV = nil }
        } message: {
            Text("Its sealed secrets are deleted from this Mac.")
        }
    }

    private func chooseBackup() {
        statusMessage = nil
        do {
            restoreSelection = try BackupPanels.open()
        } catch {
            statusMessage = BackupFormatting.openError(error)
            statusIsError = true
        }
    }

    private var rows: [SourceRowModel] {
        var list: [SourceRowModel] = []
        list += apps.map { app in
            SourceRowModel(
                id: .github(app.id),
                title: app.displayName,
                chip: .github,
                subtitle: UIFormatting.githubSourceSubtitle(app: app, checkedAt: checkStore.entry(matching: app)?.checkedAt),
                avatar: avatars[app.id],
                githubApp: app,
                kubernetes: nil,
                infisical: nil,
                aws: nil
            )
        }
        list += clusters.map { cluster in
            SourceRowModel(
                id: .kubernetes(cluster.id),
                title: cluster.displayName,
                chip: .kubernetes,
                subtitle: "\(cluster.serverHost) · \(KubernetesSettingsFormatting.namespaceServiceAccountLine(cluster))",
                avatar: nil,
                githubApp: nil,
                kubernetes: cluster,
                infisical: nil,
                aws: nil
            )
        }
        list += identities.map { identity in
            SourceRowModel(
                id: .infisical(identity.id),
                title: identity.displayName,
                chip: .infisical,
                subtitle: identity.displayHost,
                avatar: nil,
                githubApp: nil,
                kubernetes: nil,
                infisical: identity,
                aws: nil
            )
        }
        list += profiles.map { profile in
            SourceRowModel(
                id: .aws(profile.id),
                title: profile.displayName,
                chip: .aws,
                subtitle: R2SettingsFormatting.subtitle(profile),
                avatar: nil,
                githubApp: nil,
                kubernetes: nil,
                infisical: nil,
                aws: profile
            )
        }
        list += kvRecords.map { source in
            SourceRowModel(
                id: .kv(source.id),
                title: source.name,
                chip: .kv,
                subtitle: KVSettingsFormatting.subtitle(source),
                avatar: nil,
                githubApp: nil,
                kubernetes: nil,
                infisical: nil,
                aws: nil,
                kv: source
            )
        }
        list.sort { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        return list
    }

    private func awaitMainReload() {
        Task { await reload() }
    }

    private func reload() async {
        let list = await appDelegate.vault.apps()
        apps = list
        clusters = appDelegate.kubernetesClusters()
        identities = appDelegate.infisicalIdentities()
        profiles = appDelegate.r2Profiles()
        kvRecords = appDelegate.kvSources()
        highRiskIDs = await appDelegate.broker.highRiskSourceIDs()
        avatars = Self.loadedAvatars(for: list)
    }

    private func storeAvatar(_ data: Data?, for id: GitHubAppRecord.ID) {
        guard let data, let directory = try? GitHubAppAvatarStore.applicationSupportDirectory() else { return }
        try? GitHubAppAvatarStore(directory: directory).save(data, for: id)
    }

    /// Set, change (`data`) or remove (`nil`) an existing App's avatar. Display data: no Touch ID.
    private func saveAvatar(_ data: Data?, for id: GitHubAppRecord.ID) {
        guard let directory = try? GitHubAppAvatarStore.applicationSupportDirectory() else { return }
        try? GitHubAppAvatarStore(directory: directory).replace(data, for: id)
        avatars[id] = data
    }

    private static func loadedAvatars(for apps: [GitHubAppRecord]) -> [GitHubAppRecord.ID: Data] {
        guard let directory = try? GitHubAppAvatarStore.applicationSupportDirectory() else { return [:] }
        let store = GitHubAppAvatarStore(directory: directory)
        var images: [GitHubAppRecord.ID: Data] = [:]
        for app in apps {
            if let data = store.load(app.id) {
                images[app.id] = data
            }
        }
        return images
    }

    private func runCheck(_ app: GitHubAppRecord) async {
        checkingID = app.id
        defer { checkingID = nil }
        statusMessage = nil
        let report = await appDelegate.checkGitHubApp(id: app.id)
        await reload()
        guard let report, report.isCurrent(in: apps) else { return }
        statusIsError = !report.succeeded
        statusMessage = report.summaryLine
    }

    private func runKVCheck(_ source: KVSourceRecord) async {
        checkingKVID = source.id
        defer { checkingKVID = nil }
        statusMessage = nil
        do {
            let count = try await appDelegate.checkKVSource(source.id)
            statusMessage = KVSettingsFormatting.checkOKLine(name: source.name, count: count)
            statusIsError = false
        } catch {
            statusMessage = "\(source.name): \(KVSettingsFormatting.errorSentence(error))"
            statusIsError = true
        }
    }

    private func runAWSCheck(_ profile: R2ProfileRecord) async {
        checkingAWSID = profile.id
        defer { checkingAWSID = nil }
        statusMessage = nil
        do {
            let accessKeyId = try await appDelegate.checkR2Profile(profile.id)
            statusMessage = R2SettingsFormatting.checkOKLine(name: profile.displayName, accessKeyId: accessKeyId)
            statusIsError = false
            // A check also fills in the access key id of an older record.
            await reload()
        } catch {
            statusMessage = "\(profile.displayName): \(R2SettingsFormatting.errorSentence(error))"
            statusIsError = true
        }
    }

    private func removeKVSource(_ source: KVSourceRecord) async {
        removeKV = nil
        do {
            try appDelegate.removeKVSource(source.id)
            statusMessage = String(localized: "Removed \(source.name).")
            statusIsError = false
            await reload()
        } catch {
            statusMessage = KVSettingsFormatting.errorSentence(error)
            statusIsError = true
        }
    }

    private func removeGitHubApp(_ app: GitHubAppRecord) async {
        removeGitHub = nil
        do {
            try await appDelegate.removeGitHubApp(id: app.id)
            statusMessage = String(localized: "Removed \(app.displayName).")
            statusIsError = false
            await reload()
        } catch {
            statusMessage = UIFormatting.vaultErrorSentence(error)
            statusIsError = true
        }
    }

    private func removeKubernetes(_ cluster: KubernetesClusterRecord) async {
        removeCluster = nil
        do {
            try await appDelegate.removeKubernetesCluster(cluster.id)
            statusMessage = String(localized: "Removed \(cluster.displayName).")
            statusIsError = false
            await reload()
        } catch {
            statusMessage = KubernetesSettingsFormatting.errorSentence(error)
            statusIsError = true
        }
    }

    private func removeInfisical(_ identity: InfisicalIdentityRecord) async {
        removeIdentity = nil
        do {
            try await appDelegate.removeInfisicalIdentity(identity.id)
            statusMessage = String(localized: "Removed \(identity.displayName).")
            statusIsError = false
            await reload()
        } catch {
            statusMessage = UIFormatting.infisicalErrorSentence(error)
            statusIsError = true
        }
    }

    private func removeAWS(_ profile: R2ProfileRecord) async {
        removeProfile = nil
        do {
            try await appDelegate.removeR2Profile(profile.id)
            statusMessage = String(localized: "Removed \(profile.displayName).")
            statusIsError = false
            await reload()
        } catch {
            statusMessage = String(localized: "Could not remove this AWS profile.")
            statusIsError = true
        }
    }

}

// MARK: - Models

enum SourceFilter: String, CaseIterable, Identifiable {
    case all
    case github
    case kubernetes
    case infisical
    case aws
    case kv

    var id: String { rawValue }
}

enum SourceChip: String {
    case github
    case kubernetes
    case infisical
    case aws
    case kv

    var label: String {
        switch self {
        case .github: String(localized: "GitHub")
        case .kubernetes: String(localized: "k8s")
        case .infisical: String(localized: "Infisical")
        case .aws: String(localized: "AWS")
        case .kv: String(localized: "KV")
        }
    }
}

enum SourceRowID: Hashable {
    case github(GitHubAppRecord.ID)
    case kubernetes(KubernetesClusterRecord.ID)
    case infisical(InfisicalIdentityRecord.ID)
    case aws(R2ProfileRecord.ID)
    case kv(KVSourceRecord.ID)

    var uuid: UUID {
        switch self {
        case .github(let id), .kubernetes(let id), .infisical(let id),
            .aws(let id), .kv(let id):
            id
        }
    }
}

private struct SourceGroupManager: View {
    let rows: [SourceRowModel]
    let highRiskIDs: Set<UUID>
    let store: SourceGroupSettingsStore
    @Environment(\.dismiss) private var dismiss
    @State private var groups: [SourceGroup]
    @State private var selectedID: UUID?
    @State private var label = ""
    @State private var risk: SourceGroupRisk = .ordinary
    @State private var members = Set<UUID>()
    @State private var error: String?

    init(rows: [SourceRowModel], highRiskIDs: Set<UUID>, store: SourceGroupSettingsStore) {
        self.rows = rows
        self.highRiskIDs = highRiskIDs
        self.store = store
        _groups = State(initialValue: store.groups)
    }

    private var sourcesForRisk: [SourceRowModel] {
        rows.filter {
            guard $0.chip != .github else { return false }
            let matchesRisk = highRiskIDs.contains($0.id.uuid) == (risk == .highRisk)
            return matchesRisk || members.contains($0.id.uuid)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Source labels").font(.title2)
            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading) {
                    ForEach(groups) { group in
                        HStack {
                            Button(group.label) { select(group) }
                            Spacer()
                            Button(role: .destructive) { delete(group) } label: { Image(systemName: "trash") }
                        }
                        // The same rule `eligibleGroups` applies: such a label is never offered.
                        if !SourceGroupConfiguration.validate(
                            [group], memberLimit: store.memberLimit, highRiskSourceIDs: highRiskIDs
                        ) {
                            Text("Not offered: a source changed risk.")
                                .font(Theme.Typography.bodySM)
                                .foregroundStyle(Theme.Colors.error)
                        }
                    }
                    Button("New label…") { select(nil) }
                    Spacer(minLength: 0)
                }
                .frame(width: 170)
                Form {
                    TextField("Label", text: $label)
                    Picker("Risk", selection: $risk) {
                        Text("Ordinary").tag(SourceGroupRisk.ordinary)
                        Text("High risk").tag(SourceGroupRisk.highRisk)
                    }
                    List(sourcesForRisk) { source in
                        let hasRiskMismatch = highRiskIDs.contains(source.id.uuid) != (risk == .highRisk)
                        Toggle(
                            hasRiskMismatch ? "\(source.title) · Risk changed" : source.title,
                            isOn: Binding(
                            get: { members.contains(source.id.uuid) },
                            set: { checked in
                                if checked, !hasRiskMismatch { members.insert(source.id.uuid) }
                                else { members.remove(source.id.uuid) }
                            }
                        ))
                        .disabled(hasRiskMismatch && !members.contains(source.id.uuid))
                    }
                    if let error { Text(error).foregroundStyle(.red) }
                }
            }
            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Save label", action: save)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(minWidth: 620, minHeight: 420)
    }

    private func select(_ group: SourceGroup?) {
        selectedID = group?.id
        label = group?.label ?? ""
        risk = group?.risk ?? .ordinary
        members = group?.sourceIDs ?? []
        error = nil
    }

    private func save() {
        let updated = SourceGroup(id: selectedID ?? UUID(), label: label, risk: risk, sourceIDs: members)
        let next = groups.filter { $0.id != selectedID } + [updated]
        guard store.save(next) else {
            error = "Labels must be unique, use one risk level, and fit the configured member limit."
            return
        }
        groups = next
        select(updated)
    }

    private func delete(_ group: SourceGroup) {
        let next = groups.filter { $0.id != group.id }
        guard store.save(next) else { error = "Could not save label changes."; return }
        groups = next
        if selectedID == group.id { select(nil) }
    }
}

struct SourceRowModel: Identifiable {
    let id: SourceRowID
    let title: String
    let chip: SourceChip
    let subtitle: String
    let avatar: Data?
    let githubApp: GitHubAppRecord?
    let kubernetes: KubernetesClusterRecord?
    let infisical: InfisicalIdentityRecord?
    let aws: R2ProfileRecord?
    var kv: KVSourceRecord? = nil

    func matches(filter: SourceFilter, query: String) -> Bool {
        guard filter == .all || filter.rawValue == chip.rawValue else { return false }
        let query = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return true }
        let displayFields = [title, subtitle, chip.label, id.uuid.uuidString]
        let identifiers = [githubApp?.appID, aws?.uid, aws?.accessKeyId, kv?.uid]
        let searchableFields = displayFields + identifiers.compactMap { $0 } + (kv?.keyNames ?? [])
        return searchableFields.contains { $0.localizedStandardContains(query) }
    }
}

enum AddSourceKind: String, CaseIterable, Identifiable {
    case github
    case kubernetes
    case infisical
    case aws
    case kv

    var id: String { rawValue }

    /// The kind the add flow starts on for the selected filter; `nil` for "All" (the type chooser).
    init?(filter: SourceFilter) {
        switch filter {
        case .all: return nil
        case .github: self = .github
        case .kubernetes: self = .kubernetes
        case .infisical: self = .infisical
        case .aws: self = .aws
        case .kv: self = .kv
        }
    }

    var title: String {
        switch self {
        case .github: String(localized: "GitHub")
        case .kubernetes: String(localized: "Kubernetes")
        case .infisical: String(localized: "Infisical")
        case .aws: String(localized: "AWS")
        case .kv: String(localized: "KV")
        }
    }

    var systemImage: String {
        switch self {
        case .github: "key"
        case .kubernetes: "shippingbox"
        case .infisical: "server.rack"
        case .aws: "cloud"
        case .kv: "curlybraces"
        }
    }
}

// MARK: - Content

struct SourcesSettingsContent: View {
    private let sourceGroupSettings = SourceGroupSettingsStore()
    // The store is plain UserDefaults, which SwiftUI does not observe: the controls draw these
    // copies, and every write reads the stored value back into them (#522).
    @State private var groupsEnabled = SourceGroupSettingsStore().enabled
    @State private var memberLimit = SourceGroupSettingsStore().memberLimit
    @State private var memberFloor = SourceGroupSettingsStore().minimumMemberLimit
    @State private var showSourceGroups = false
    @Binding var filter: SourceFilter
    @State private var query = ""
    let rows: [SourceRowModel]
    let githubCount: Int
    let kubernetesCount: Int
    let infisicalCount: Int
    let awsCount: Int
    let kvCount: Int
    let checkingGitHubID: GitHubAppRecord.ID?
    let checkingKVID: KVSourceRecord.ID?
    var checkingAWSID: R2ProfileRecord.ID? = nil
    let statusMessage: String?
    let statusIsError: Bool
    var highRiskIDs: Set<UUID> = []
    var updatingHighRisk: Set<UUID> = []
    var onHighRiskChange: (UUID, Bool) -> Void = { _, _ in }
    var scrolls: Bool = true
    let onAdd: () -> Void
    var onCopyName: (String) -> Bool = { _ in false }
    var onCopyKV: (String, KVSettingsFormatting.CopyTarget) -> Void = { _, _ in }
    var onCopyAWS: (String, R2SettingsFormatting.CopyTarget) -> Void = { _, _ in }
    let onCheckGitHub: (GitHubAppRecord) async -> Void
    let onRenameGitHub: (GitHubAppRecord) -> Void
    let onReplaceGitHub: (GitHubAppRecord) -> Void
    var onAvatarGitHub: (GitHubAppRecord) -> Void = { _ in }
    let onRemoveGitHub: (GitHubAppRecord) -> Void
    let onRenameKubernetes: (KubernetesClusterRecord) -> Void
    let onReplaceKubernetes: (KubernetesClusterRecord) -> Void
    let onRemoveKubernetes: (KubernetesClusterRecord) -> Void
    let onRenameInfisical: (InfisicalIdentityRecord) -> Void
    let onReplaceInfisical: (InfisicalIdentityRecord) -> Void
    let onRemoveInfisical: (InfisicalIdentityRecord) -> Void
    var onRevealInfisical: (InfisicalIdentityRecord) -> Void = { _ in }
    var onCheckAWS: (R2ProfileRecord) async -> Void = { _ in }
    let onEditAWS: (R2ProfileRecord) -> Void
    let onRemoveAWS: (R2ProfileRecord) -> Void
    let onCheckKV: (KVSourceRecord) async -> Void
    let onEditKV: (KVSourceRecord) -> Void
    let onRemoveKV: (KVSourceRecord) -> Void
    var backupUnavailableReason: String? = nil
    var onExportBackup: () -> Void = {}
    var onRestoreBackup: () -> Void = {}

    private var totalCount: Int {
        githubCount + kubernetesCount + infisicalCount + awsCount + kvCount
    }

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
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterLG) {
            header
            sourceGroupControls
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                FilterSearchField(
                    query: $query,
                    prompt: String(localized: "Search by name, UID, host, or key…")
                )
                filterPills
            }
            listCard
            Text("Parent keys stay in the keychain; a copy leaves only in an encrypted backup you make. An agent receives one only for the Touch ID grant.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            if let statusMessage {
                Text(statusMessage)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(statusIsError ? Theme.Colors.error : Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
            }
        }
        .padding(Theme.Spacing.gutterXL)
    }

    private var sourceGroupControls: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            Toggle("Enable source group grants", isOn: Binding(
                get: { groupsEnabled },
                set: {
                    sourceGroupSettings.enabled = $0
                    groupsEnabled = sourceGroupSettings.enabled
                }
            ))
            HStack {
                Text("Maximum group members")
                Spacer()
                Stepper(value: Binding(
                    get: { memberLimit },
                    set: {
                        sourceGroupSettings.memberLimit = $0
                        memberLimit = sourceGroupSettings.memberLimit
                    }
                ), in: memberFloor...SourceGroupConfiguration.maximumMemberLimit) {
                    Text(String(memberLimit))
                        .monospacedDigit()
                        .accessibilityIdentifier("source-group-member-limit")
                }
                .fixedSize()
            }
            .disabled(!groupsEnabled)
            if groupsEnabled, memberFloor > 1, memberLimit == memberFloor {
                Text("The largest label has \(String(memberFloor)) sources, so the limit cannot go lower.")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            HStack {
                Text("Source labels")
                Spacer()
                Button("Manage…") { showSourceGroups = true }
                    .disabled(!groupsEnabled)
            }
            Text("New groups allow up to 10 sources by default. Groups cannot mix ordinary and high-risk sources.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
        }
        .padding(Theme.Spacing.gutterMD)
        .background(Theme.Colors.settingsNoticeFill, in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .sheet(isPresented: $showSourceGroups, onDismiss: {
            memberFloor = sourceGroupSettings.minimumMemberLimit
        }) {
            SourceGroupManager(rows: rows, highRiskIDs: highRiskIDs, store: sourceGroupSettings)
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            // One row where it fits; at the minimum window width the backup buttons take their own.
            ViewThatFits(in: .horizontal) {
                titleRow(withBackup: true)
                VStack(alignment: .trailing, spacing: Theme.Spacing.gutterXS) {
                    titleRow(withBackup: false)
                    backupButtons
                }
            }
            if let backupUnavailableReason {
                SettingsChrome.sectionCaption(backupUnavailableReason)
            }
        }
    }

    private func titleRow(withBackup: Bool) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            SettingsChrome.sectionHeader(
                String(localized: "Configured Sources (\(String(totalCount)))")
            )
            Spacer(minLength: Theme.Spacing.gutterMD)
            if withBackup { backupButtons }
            SettingsPrimaryButton(
                title: String(localized: "Add Source…"),
                systemImage: "plus",
                action: onAdd
            )
        }
    }

    private var backupButtons: some View {
        BackupSettingsButtons(
            unavailableReason: backupUnavailableReason,
            onExport: onExportBackup,
            onRestore: onRestoreBackup
        )
    }

    private var filterPills: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            filterButton(.all, label: String(localized: "All (\(String(totalCount)))"))
            filterButton(.github, label: String(localized: "GitHub"))
            filterButton(.kubernetes, label: String(localized: "k8s"))
            filterButton(.infisical, label: String(localized: "Infisical"))
            filterButton(.aws, label: String(localized: "AWS"))
            filterButton(.kv, label: String(localized: "KV"))
        }
        .padding(Theme.Spacing.gutterXS)
        .background(Theme.Colors.surfaceContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    private func filterButton(_ value: SourceFilter, label: String) -> some View {
        let selected = filter == value
        return Button {
            filter = value
        } label: {
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(selected ? Theme.Colors.onSurface : Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(selected ? Theme.Colors.surfaceContainerLowest : Color.clear)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .shadow(color: selected ? Color.black.opacity(0.06) : .clear, radius: 1, y: 1)
        }
        .buttonStyle(.plain)
    }

    private var listCard: some View {
        let visibleRows = rows.filter { $0.matches(filter: filter, query: query) }
        return SettingsGroupedCard {
            if visibleRows.isEmpty {
                let hasQuery = !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                HStack {
                    Text(hasQuery ? String(localized: "No sources match your search.") : emptyCopy)
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    Spacer(minLength: Theme.Spacing.gutterMD)
                    if !hasQuery {
                        SettingsPrimaryButton(
                            title: String(localized: "Add Source…"),
                            systemImage: "plus",
                            action: onAdd
                        )
                    }
                }
                .padding(Theme.Spacing.gutterLG)
            } else {
                ForEach(Array(visibleRows.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { SettingsCardDivider() }
                    SourceRowView(
                        row: row,
                        highRisk: highRiskIDs.contains(row.id.uuid),
                        isUpdatingHighRisk: updatingHighRisk.contains(row.id.uuid),
                        onHighRiskChange: { onHighRiskChange(row.id.uuid, $0) },
                        isChecking: {
                            if let app = row.githubApp { return checkingGitHubID == app.id }
                            if let source = row.kv { return checkingKVID == source.id }
                            if let profile = row.aws { return checkingAWSID == profile.id }
                            return false
                        }(),
                        onCheck: {
                            if let app = row.githubApp {
                                Task { await onCheckGitHub(app) }
                            } else if let source = row.kv {
                                Task { await onCheckKV(source) }
                            } else if let profile = row.aws {
                                Task { await onCheckAWS(profile) }
                            }
                        },
                        onEdit: {
                            if let source = row.kv { onEditKV(source) }
                            else if let profile = row.aws { onEditAWS(profile) }
                        },
                        onCopyName: onCopyName,
                        onCopy: onCopyKV,
                        onCopyAWS: onCopyAWS,
                        onRename: {
                            if let app = row.githubApp { onRenameGitHub(app) }
                            else if let cluster = row.kubernetes { onRenameKubernetes(cluster) }
                            else if let identity = row.infisical { onRenameInfisical(identity) }
                        },
                        onReplace: {
                            if let app = row.githubApp { onReplaceGitHub(app) }
                            else if let cluster = row.kubernetes { onReplaceKubernetes(cluster) }
                            else if let identity = row.infisical { onReplaceInfisical(identity) }
                        },
                        onAvatar: {
                            if let app = row.githubApp { onAvatarGitHub(app) }
                        },
                        onRemove: {
                            if let app = row.githubApp { onRemoveGitHub(app) }
                            else if let cluster = row.kubernetes { onRemoveKubernetes(cluster) }
                            else if let identity = row.infisical { onRemoveInfisical(identity) }
                            else if let profile = row.aws { onRemoveAWS(profile) }
                            else if let source = row.kv { onRemoveKV(source) }
                        },
                        onRevealInfisical: {
                            if let identity = row.infisical { onRevealInfisical(identity) }
                        }
                    )
                }
            }
        }
    }

    private var emptyCopy: String {
        switch filter {
        case .all:
            String(localized: "No sources yet.")
        case .github:
            String(localized: "No GitHub Apps in this filter.")
        case .kubernetes:
            String(localized: "No Kubernetes clusters in this filter.")
        case .infisical:
            String(localized: "No Infisical identities in this filter.")
        case .aws:
            String(localized: "No AWS profiles in this filter.")
        case .kv:
            String(localized: "No KV sources in this filter.")
        }
    }
}

private struct SourceRowView: View {
    let row: SourceRowModel
    let highRisk: Bool
    let isUpdatingHighRisk: Bool
    let onHighRiskChange: @MainActor (Bool) -> Void
    let isChecking: Bool
    let onCheck: () -> Void
    let onEdit: () -> Void
    let onCopyName: (String) -> Bool
    let onCopy: (String, KVSettingsFormatting.CopyTarget) -> Void
    let onCopyAWS: (String, R2SettingsFormatting.CopyTarget) -> Void
    let onRename: () -> Void
    let onReplace: () -> Void
    var onAvatar: () -> Void = {}
    let onRemove: () -> Void
    var onRevealInfisical: () -> Void = {}

    @State private var nameCopyConfirmation: UUID?

    private var showsCheck: Bool { row.chip == .github || row.chip == .kv || row.chip == .aws }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                HStack(spacing: Theme.Spacing.gutterSM) {
                    avatar
                    if row.kv != nil || row.aws != nil || row.infisical != nil {
                        nameCopyButton
                    } else {
                        Text(row.title)
                            .font(Theme.Typography.titleSM)
                            .foregroundStyle(Theme.Colors.onSurface)
                            .lineLimit(1)
                    }
                    Text(row.chip.label)
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(
                            row.chip == .github
                                ? Theme.Colors.onSecondaryContainer
                                : Theme.Colors.onSurfaceVariant
                        )
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXXS)
                        .background(
                            row.chip == .github
                                ? Theme.Colors.secondaryContainer
                                : Theme.Colors.surfaceVariant
                        )
                        .clipShape(Capsule())
                    if highRisk {
                        HighRiskSourceBadge()
                    }
                }
                Spacer(minLength: Theme.Spacing.gutterSM)
                HStack(spacing: Theme.Spacing.gutterXS) {
                    if showsCheck {
                        SettingsOutlineButton(
                            title: isChecking
                                ? String(localized: "Checking…")
                                : String(localized: "Check"),
                            action: onCheck
                        )
                        .disabled(isChecking)
                    }
                    if row.chip == .kv || row.chip == .aws {
                        SettingsOutlineButton(title: String(localized: "Edit"), action: onEdit)
                    } else {
                        Menu {
                            Button(String(localized: "Rename"), action: onRename)
                            Button(String(localized: "Replace"), action: onReplace)
                            if row.infisical != nil {
                                Button(String(localized: "Reveal secret"), action: onRevealInfisical)
                            }
                            if row.chip == .github {
                                Button(String(localized: "Change avatar…"), action: onAvatar)
                            }
                            Divider()
                            Toggle(
                                String(localized: "High-risk secret"),
                                isOn: Binding(get: { highRisk }, set: onHighRiskChange)
                            )
                            .disabled(isUpdatingHighRisk)
                        } label: {
                            Text(String(localized: "Edit"))
                                .font(Theme.Typography.labelSM)
                                .foregroundStyle(Theme.Colors.onSurface)
                                .padding(.horizontal, Theme.Spacing.gutterSM)
                                .padding(.vertical, Theme.Spacing.gutterXXS)
                                .background(Theme.Colors.settingsActionFill)
                                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                                )
                        }
                        .menuStyle(.borderlessButton)
                    }
                    SettingsOutlineButton(
                        title: String(localized: "Remove"),
                        role: .destructive,
                        action: onRemove
                    )
                }
            }
            if let source = row.kv {
                HStack(spacing: 0) {
                    Text(verbatim: "UID: ")
                    copyButton(source.uid, font: Theme.Typography.monoSM, color: Theme.Colors.onSurfaceVariant) {
                        onCopy(source.uid, .uid)
                    }
                    Text(verbatim: " · ")
                    copyButton(
                        KVSettingsFormatting.keysSummary(source),
                        font: Theme.Typography.monoSM,
                        color: Theme.Colors.onSurfaceVariant
                    ) {
                        onCopy(KVSettingsFormatting.copyKeysText(source), .keys)
                    }
                }
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .monospacedDigit()
            } else if let profile = row.aws {
                HStack(spacing: 0) {
                    Text(verbatim: "UID: ")
                    copyButton(profile.uid, font: Theme.Typography.monoSM, color: Theme.Colors.onSurfaceVariant) {
                        onCopyAWS(profile.uid, .uid)
                    }
                    Text(verbatim: " · ")
                    if let accessKeyId = profile.accessKeyId {
                        copyButton(accessKeyId, font: Theme.Typography.monoSM, color: Theme.Colors.onSurfaceVariant) {
                            onCopyAWS(accessKeyId, .accessKeyId)
                        }
                    } else {
                        Text(verbatim: R2SettingsFormatting.unknownAccessKeyId)
                            .help(String(localized: "Unknown until Check or Edit reads the sealed key"))
                    }
                }
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .monospacedDigit()
            } else {
                Text(row.subtitle)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
                    .monospacedDigit()
            }
            if let identity = row.infisical {
                IdentityUIDLine(uid: identity.uidText)
            }
        }
        .padding(Theme.Spacing.gutterLG)
    }

    private var nameCopyButton: some View {
        let copied = nameCopyConfirmation != nil
        return Button {
            if onCopyName(row.title) {
                nameCopyConfirmation = UUID()
            }
        } label: {
            HStack(spacing: Theme.Spacing.gutterXXS) {
                Text(verbatim: row.title)
                    .font(Theme.Typography.titleSM)
                    .lineLimit(1)
                if copied {
                    Image(systemName: "checkmark")
                        .font(Theme.Typography.labelSM)
                        .accessibilityHidden(true)
                }
            }
            .foregroundStyle(copied ? Theme.Colors.success : Theme.Colors.onSurface)
        }
        .buttonStyle(.plain)
        .help(String(localized: "Click to copy"))
        .accessibilityValue(copied ? String(localized: "Copied name.") : "")
        .task(id: nameCopyConfirmation) {
            guard let confirmation = nameCopyConfirmation else { return }
            do {
                try await Task.sleep(for: .seconds(2))
                if nameCopyConfirmation == confirmation { nameCopyConfirmation = nil }
            } catch {
                return
            }
        }
    }

    private func copyButton(
        _ text: String,
        font: Font,
        color: Color,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Text(verbatim: text)
                .font(font)
                .foregroundStyle(color)
        }
        .buttonStyle(.plain)
        .help(String(localized: "Click to copy"))
    }

    @ViewBuilder
    private var avatar: some View {
        if let avatar = row.avatar, let image = NSImage(data: avatar) {
            Image(nsImage: image)
                .resizable()
                .scaledToFill()
                .frame(
                    width: Theme.Layout.githubAppAvatarSide,
                    height: Theme.Layout.githubAppAvatarSide
                )
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                )
        } else {
            ZStack {
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .fill(Theme.Colors.surfaceContainer)
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
                Image(systemName: iconName)
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            .frame(
                width: Theme.Layout.githubAppAvatarSide,
                height: Theme.Layout.githubAppAvatarSide
            )
        }
    }

    private var iconName: String {
        switch row.chip {
        case .github: "key"
        case .kubernetes: "shippingbox"
        case .infisical: "server.rack"
        case .aws: "cloud"
        case .kv: "curlybraces"
        }
    }
}

private struct AddSourceTypeSheet: View {
    let onSelect: (AddSourceKind) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Add Source")
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Spacer()
                Image(systemName: "lock.fill")
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)

            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                Text("1. Source Type")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .tracking(Theme.Layout.settingsSectionTracking)
                    .textCase(.uppercase)

                HStack(spacing: Theme.Spacing.gutterXS) {
                    ForEach(AddSourceKind.allCases) { kind in
                        Button {
                            onSelect(kind)
                        } label: {
                            VStack(spacing: Theme.Spacing.gutterXS) {
                                Image(systemName: kind.systemImage)
                                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                                Text(kind.title)
                                    .font(Theme.Typography.labelSM)
                            }
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .frame(maxWidth: .infinity)
                            .padding(Theme.Spacing.gutterSM)
                            .background(Theme.Colors.surfaceContainerLow)
                            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .padding(Theme.Spacing.gutterLG)

            HStack {
                Spacer()
                Button(String(localized: "Cancel")) { dismiss() }
            }
            .padding(Theme.Spacing.gutterLG)
        }
        .frame(minWidth: 500)
    }
}

private struct RevealInfisicalSecretSheet: View {
    let appDelegate: Gate425AppDelegate
    let identity: InfisicalIdentityRecord
    @Environment(\.dismiss) private var dismiss
    @State private var secret: String?
    @State private var error: String?
    @State private var task: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            Text("Saved client secret").font(Theme.Typography.titleSM)
            if let secret {
                Text(verbatim: secret).font(Theme.Typography.monoSM).textSelection(.enabled)
            } else if let error {
                Text(error).foregroundStyle(Theme.Colors.error)
            } else {
                ProgressView("Waiting for Touch ID…")
            }
            HStack {
                Spacer()
                SettingsPrimaryButton(title: String(localized: "Hide")) { dismiss() }
            }
        }
        .padding(Theme.Spacing.gutterLG)
        .frame(minWidth: 480)
        .task {
            task = Task {
                do {
                    let value = try await appDelegate.revealInfisicalClientSecret(identity.id)
                    guard !Task.isCancelled else { return }
                    secret = value
                } catch {
                    guard !Task.isCancelled else { return }
                    self.error = UIFormatting.infisicalErrorSentence(error)
                }
            }
        }
        .onDisappear {
            task?.cancel()
            secret = nil
        }
    }
}
