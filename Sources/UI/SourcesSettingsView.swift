import AppKit
import SwiftUI

/// Settings → Sources: local inventory and provider actions.
struct SourcesSettingsView: View {
    let appDelegate: Gate425AppDelegate

    @ObservedObject private var checkStore: GitHubAppCheckStore
    @State private var filter: SourceFilter = .all
    @State private var apps: [GitHubAppRecord] = []
    @State private var biometryAvailable = true
    @AppStorage(PasswordApprovalSetting.defaultsKey) private var allowPasswordApproval = false
    @State private var clusters: [KubernetesClusterRecord] = []
    @State private var identities: [InfisicalIdentityRecord] = []
    @State private var profiles: [R2ProfileRecord] = []
    @State private var kvRecords: [KVSourceRecord] = []
    @State private var avatars: [GitHubAppRecord.ID: Data] = [:]
    @State private var labels: [SourceGroup] = []
    @State private var highRiskIDs: Set<UUID> = []
    @State private var updatingHighRisk: Set<UUID> = []
    @State private var checkingID: GitHubAppRecord.ID?
    @State private var checkingKVID: KVSourceRecord.ID?
    @State private var checkingAWSID: R2ProfileRecord.ID?
    @State private var statusMessage: String?
    @State private var statusIsError = false

    @State private var showingAddSource = false
    @State private var labelTarget: SettingsSourceDescriptor?
    @State private var editTarget: EditSourceSheet.Target?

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

    @State private var removeProfile: R2ProfileRecord?

    @State private var removeKV: KVSourceRecord?

    @AppStorage(SettingsTab.storageKey) private var selectedTab = SettingsTab.sources.rawValue

    init(appDelegate: Gate425AppDelegate) {
        self.appDelegate = appDelegate
        self._checkStore = ObservedObject(wrappedValue: appDelegate.checkStore)
    }

    var body: some View {
        SourcesSettingsContent(
            filter: $filter,
            rows: rows,
            checkingGitHubID: checkingID,
            checkingKVID: checkingKVID,
            checkingAWSID: checkingAWSID,
            statusMessage: statusMessage,
            statusIsError: statusIsError,
            highRiskIDs: highRiskIDs,
            updatingHighRisk: updatingHighRisk,
            biometryAvailable: biometryAvailable,
            onHighRiskChange: { id, highRisk in
                updatingHighRisk.insert(id)
                Task {
                    highRiskIDs = await appDelegate.broker.setSourceHighRisk(id, highRisk: highRisk)
                    updatingHighRisk.remove(id)
                }
            },
            onAdd: { showingAddSource = true },
            onEditLabel: { labelTarget = $0 },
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
            onEditAWS: { editTarget = .aws($0) },
            onRemoveAWS: { removeProfile = $0 },
            onCheckKV: { await runKVCheck($0) },
            onEditKV: { editTarget = .kv($0) },
            onRemoveKV: { removeKV = $0 },
            passwordApproval: offersPasswordApproval ? $allowPasswordApproval : nil
        )
        .task(id: selectedTab) {
            guard selectedTab == SettingsTab.sources.rawValue else { return }
            await reload()
        }
        .sheet(isPresented: $showingAddSource) {
            AddSourceSheet(
                appDelegate: appDelegate,
                initialKind: SettingsSourceKind(filter: filter) ?? .github,
                labelOptions: labels.map(SettingsLabelOption.init),
                onGitHubAvatar: { id, avatar in storeAvatar(avatar, for: id) },
                onCompleted: sourceSaved
            )
        }
        .sheet(item: $editTarget) { target in
            EditSourceSheet(
                appDelegate: appDelegate,
                target: target,
                labels: labels,
                onCompleted: sourceSaved
            )
        }
        .sheet(item: $labelTarget) { target in
            EditSourceLabelSheet(source: target, labels: labels) {
                labels = SourceGroupSettingsStore().groups
            }
        }
        .sheet(item: $revealIdentity) { target in
            RevealInfisicalSecretSheet(appDelegate: appDelegate, identity: target)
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
                fieldTitle: String(localized: "Name"),
                placeholder: "App \(target.appID)",
                touchIDNote: String(localized: "The key stays as it is and live grants keep running."),
                initialAlias: target.alias ?? "",
                allowsEmpty: false,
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
                usesPassword: ApprovalProtection.system().asksPassword(for: target.atRestMode),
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
                fieldTitle: String(localized: "Name"),
                placeholder: target.displayHost,
                touchIDNote: String(localized: "Touch ID will confirm the new name. The client secret stays as it is and live grants keep running."),
                usesPassword: ApprovalProtection.system().asksPassword(for: target.atRestMode),
                initialAlias: target.alias ?? "",
                allowsEmpty: false,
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

    /// Offered on a Mac without biometry, and wherever a password source exists so it can be turned
    /// off.
    private var offersPasswordApproval: Bool {
        let modes = apps.map(\.atRestMode) + clusters.map(\.atRestMode) + identities.map(\.atRestMode)
            + profiles.map(\.atRestMode) + kvRecords.map(\.atRestMode)
        return !biometryAvailable || modes.contains(.password)
    }

    private var rows: [SourceRowModel] {
        var list: [SourceRowModel] = []
        list += apps.map { app in
            SourceRowModel(
                id: .github(app.id),
                title: app.displayName,
                kind: .github,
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
                kind: .kubernetes,
                subtitle: UIFormatting.sourceSubtitle(
                    "\(cluster.serverHost) · \(KubernetesSettingsFormatting.namespaceServiceAccountLine(cluster))",
                    mode: cluster.atRestMode
                ),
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
                kind: .infisical,
                subtitle: UIFormatting.sourceSubtitle(identity.displayHost, mode: identity.atRestMode),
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
                kind: .aws,
                subtitle: UIFormatting.sourceSubtitle(R2SettingsFormatting.subtitle(profile), mode: profile.atRestMode),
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
                kind: .kv,
                subtitle: UIFormatting.sourceSubtitle(KVSettingsFormatting.subtitle(source), mode: source.atRestMode),
                avatar: nil,
                githubApp: nil,
                kubernetes: nil,
                infisical: nil,
                aws: nil,
                kv: source
            )
        }
        for index in list.indices {
            let sourceID = list[index].id.uuid
            list[index].labels = labels.filter { $0.sourceIDs.contains(sourceID) }
        }
        list.sort { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        return list
    }

    private func sourceSaved(_ message: String, _ labelError: String?) {
        if let labelError {
            statusMessage = String(localized: "\(message) Label could not be saved. \(labelError)")
        } else {
            statusMessage = message
        }
        statusIsError = labelError != nil
        awaitMainReload()
    }

    private func awaitMainReload() {
        Task { await reload() }
    }

    private func reload() async {
        let list = await appDelegate.vault.apps()
        apps = list
#if DEBUG
        // The UI-test stub stands for a Mac with Touch ID, on a guest that has none.
        biometryAvailable = UITestStub.isActive || Biometry.system()
#else
        biometryAvailable = Biometry.system()
#endif
        clusters = appDelegate.kubernetesClusters()
        identities = appDelegate.infisicalIdentities()
        profiles = appDelegate.r2Profiles()
        kvRecords = appDelegate.kvSources()
        highRiskIDs = await appDelegate.broker.highRiskSourceIDs()
        labels = SourceGroupSettingsStore().groups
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
            let sentence = UIFormatting.sentence(
                error,
                usesPassword: ApprovalProtection.system().asksPassword(for: source.atRestMode),
                otherwise: KVSettingsFormatting.errorSentence
            )
            statusMessage = "\(source.name): \(sentence)"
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
            let sentence = UIFormatting.sentence(
                error,
                usesPassword: ApprovalProtection.system().asksPassword(for: profile.atRestMode),
                otherwise: R2SettingsFormatting.errorSentence
            )
            statusMessage = "\(profile.displayName): \(sentence)"
            statusIsError = true
        }
    }

    private func removeKVSource(_ source: KVSourceRecord) async {
        removeKV = nil
        do {
            try appDelegate.removeKVSource(source.id)
            await sourceRemoved(id: source.id, name: source.name)
        } catch {
            statusMessage = KVSettingsFormatting.errorSentence(error)
            statusIsError = true
        }
    }

    private func removeGitHubApp(_ app: GitHubAppRecord) async {
        removeGitHub = nil
        do {
            try await appDelegate.removeGitHubApp(id: app.id)
            await sourceRemoved(id: app.id, name: app.displayName)
        } catch {
            statusMessage = UIFormatting.vaultErrorSentence(error)
            statusIsError = true
        }
    }

    private func removeKubernetes(_ cluster: KubernetesClusterRecord) async {
        removeCluster = nil
        do {
            try await appDelegate.removeKubernetesCluster(cluster.id)
            await sourceRemoved(id: cluster.id, name: cluster.displayName)
        } catch {
            statusMessage = KubernetesSettingsFormatting.errorSentence(error)
            statusIsError = true
        }
    }

    private func removeInfisical(_ identity: InfisicalIdentityRecord) async {
        removeIdentity = nil
        do {
            try await appDelegate.removeInfisicalIdentity(identity.id)
            await sourceRemoved(id: identity.id, name: identity.displayName)
        } catch {
            statusMessage = UIFormatting.infisicalErrorSentence(error)
            statusIsError = true
        }
    }

    private func removeAWS(_ profile: R2ProfileRecord) async {
        removeProfile = nil
        do {
            try await appDelegate.removeR2Profile(profile.id)
            await sourceRemoved(id: profile.id, name: profile.displayName)
        } catch {
            statusMessage = String(localized: "Could not remove this AWS profile.")
            statusIsError = true
        }
    }

    private func sourceRemoved(id: UUID, name: String) async {
        do {
            try SourceGroupSettingsStore().dropSource(id)
            statusMessage = String(localized: "Removed \(name).")
            statusIsError = false
        } catch {
            statusMessage = String(localized: "Removed \(name). Label memberships could not be cleared. \(error.localizedDescription)")
            statusIsError = true
        }
        await reload()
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
                ProgressView(
                    ApprovalProtection.system().asksPassword(for: identity.atRestMode)
                        ? String(localized: "Waiting for your Mac password…")
                        : String(localized: "Waiting for Touch ID…")
                )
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
                    self.error = UIFormatting.sentence(
                        error,
                        usesPassword: ApprovalProtection.system().asksPassword(for: identity.atRestMode),
                        otherwise: UIFormatting.infisicalErrorSentence
                    )
                }
            }
        }
        .onDisappear {
            task?.cancel()
            secret = nil
        }
    }
}
