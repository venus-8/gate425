import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Settings → GitHub Apps (/ Stitch screen 3): list of Apps, add/replace/remove, alias, Check.
struct GitHubAppsSettingsView: View {
    let appDelegate: Gate425AppDelegate

    @ObservedObject private var checkStore: GitHubAppCheckStore
    @State private var apps: [GitHubAppRecord] = []
    @State private var statusMessage: String?
    @State private var statusIsError = false
    @State private var showAddSheet = false
    @State private var replaceTarget: GitHubAppRecord?
    @State private var removeTarget: GitHubAppRecord?
    @State private var checkingID: GitHubAppRecord.ID?
    @State private var aliasDrafts: [GitHubAppRecord.ID: String] = [:]
    @State private var avatars: [GitHubAppRecord.ID: Data] = [:]

    init(appDelegate: Gate425AppDelegate) {
        self.appDelegate = appDelegate
        self._checkStore = ObservedObject(wrappedValue: appDelegate.checkStore)
    }

    var body: some View {
        let displayed = checkStore.newestMatching(in: apps)
        GitHubAppsSettingsContent(
            apps: apps,
            aliasDrafts: $aliasDrafts,
            checkingID: checkingID,
            checkedAtByAppID: checkedAtByAppID,
            checkReport: displayed?.entry.report,
            checkReportAppName: displayed?.app.displayName,
            checkReportCheckedAt: displayed?.entry.checkedAt,
            statusMessage: statusMessage,
            statusIsError: statusIsError,
            avatars: avatars,
            onAdd: { showAddSheet = true },
            onCommitAlias: { await commitAlias($0) },
            onReplace: { replaceTarget = $0 },
            onRemove: { removeTarget = $0 },
            onCheck: { await runCheck($0) }
        )
        .task { await reload() }
        .sheet(isPresented: $showAddSheet) {
            ImportAppSheet(appDelegate: appDelegate, replacing: nil) { record, avatar in
                storeAvatar(avatar, for: record.id)
                statusMessage = UIFormatting.importSuccessLine(record)
                statusIsError = false
                await reload()
            }
        }
        .sheet(item: $replaceTarget) { target in
            ImportAppSheet(appDelegate: appDelegate, replacing: target) { record, avatar in
                storeAvatar(avatar, for: record.id)
                statusMessage = UIFormatting.importSuccessLine(record)
                statusIsError = false
                await reload()
            }
        }
        .confirmationDialog(
            "Remove \(removeTarget?.displayName ?? "this App")?",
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
            Text("Its key is deleted from this Mac. Live grants end.")
        }
    }

    private var checkedAtByAppID: [GitHubAppRecord.ID: Date] {
        var map: [GitHubAppRecord.ID: Date] = [:]
        for app in apps {
            if let entry = checkStore.entry(matching: app) {
                map[app.id] = entry.checkedAt
            }
        }
        return map
    }

    private func reload() async {
        let list = await appDelegate.vault.apps()
        apps = list
        var drafts = aliasDrafts
        for app in list where drafts[app.id] == nil {
            drafts[app.id] = app.alias ?? ""
        }
        let ids = Set(list.map(\.id))
        drafts = drafts.filter { ids.contains($0.key) }
        aliasDrafts = drafts
        avatars = Self.loadedAvatars(for: list)
    }

    /// Writes an icon the owner chose to load. `nil` leaves whatever is already stored
    /// (Skip on Replace keeps the previous icon).
    private func storeAvatar(_ data: Data?, for id: GitHubAppRecord.ID) {
        guard let data, let directory = try? GitHubAppAvatarStore.applicationSupportDirectory() else { return }
        try? GitHubAppAvatarStore(directory: directory).save(data, for: id)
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

    private func commitAlias(_ app: GitHubAppRecord) async {
        let draft = aliasDrafts[app.id] ?? app.alias ?? ""
        do {
            let updated = try await appDelegate.vault.renameApp(id: app.id, alias: draft)
            aliasDrafts[app.id] = updated.alias ?? ""
            statusMessage = nil
            statusIsError = false
            await reload()
        } catch {
            statusMessage = UIFormatting.vaultErrorSentence(error)
            statusIsError = true
        }
    }

    private func remove(_ app: GitHubAppRecord) async {
        removeTarget = nil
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
}

// MARK: - Content (renderable)

/// Presentational GitHub Apps pane; fixture-friendly for ImageRenderer tests.
struct GitHubAppsSettingsContent: View {
    let apps: [GitHubAppRecord]
    @Binding var aliasDrafts: [GitHubAppRecord.ID: String]
    let checkingID: GitHubAppRecord.ID?
    /// Per-App check timestamps from ``GitHubAppCheckStore``.
    var checkedAtByAppID: [GitHubAppRecord.ID: Date] = [:]
    let checkReport: GitHubAppCheckReport?
    let checkReportAppName: String?
    var checkReportCheckedAt: Date? = nil
    let statusMessage: String?
    let statusIsError: Bool
    /// Icon bytes keyed by record id. Empty when the owner skipped the load.
    var avatars: [GitHubAppRecord.ID: Data] = [:]
    /// `false` for ImageRenderer snapshots (ScrollView lays out empty there).
    var scrolls: Bool = true
    let onAdd: () -> Void
    let onCommitAlias: (GitHubAppRecord) async -> Void
    let onReplace: (GitHubAppRecord) -> Void
    let onRemove: (GitHubAppRecord) -> Void
    let onCheck: (GitHubAppRecord) async -> Void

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
            appsSection
            if let checkReport {
                checkSection(checkReport)
            }
            if let statusMessage {
                Text(statusMessage)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(statusIsError ? Theme.Colors.error : Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
            }
        }
        .padding(Theme.Spacing.gutterXL)
    }

    private var appsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack {
                SettingsChrome.sectionHeader(String(localized: "Configured GitHub Apps"))
                Spacer(minLength: Theme.Spacing.gutterSM)
                SettingsOutlineButton(title: String(localized: "Add"), systemImage: "plus", action: onAdd)
                    .help("Add a GitHub App")
            }

            if apps.isEmpty {
                SettingsGroupedCard {
                    HStack {
                        Text("No GitHub Apps yet. Add one to import a key.")
                            .font(Theme.Typography.bodyMD)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        Spacer(minLength: Theme.Spacing.gutterMD)
                        Button(action: onAdd) {
                            Image(systemName: "plus")
                                .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                                .foregroundStyle(Theme.Colors.onPrimary)
                                .padding(Theme.Spacing.gutterXS)
                                .background(Theme.Colors.primary)
                                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .help("Add a GitHub App")
                    }
                    .padding(Theme.Spacing.gutterLG)
                }
            } else {
                SettingsGroupedCard {
                    ForEach(Array(apps.enumerated()), id: \.element.id) { index, app in
                        if index > 0 { SettingsCardDivider() }
                        AppRow(
                            app: app,
                            aliasDraft: bindingAlias(for: app),
                            avatar: avatars[app.id],
                            checkedAt: checkedAtByAppID[app.id],
                            isChecking: checkingID == app.id,
                            onCommitAlias: { await onCommitAlias(app) },
                            onReplace: { onReplace(app) },
                            onRemove: { onRemove(app) },
                            onCheck: { await onCheck(app) }
                        )
                    }
                }
            }
        }
    }

    private func checkSection(_ report: GitHubAppCheckReport) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack {
                let name = checkReportAppName ?? report.appName ?? String(localized: "App")
                SettingsChrome.sectionHeader(String(localized: "Check Report · \(name)"))
                Spacer(minLength: Theme.Spacing.gutterSM)
                if let checkReportCheckedAt {
                    SettingsChrome.sectionCaption(UIFormatting.checkedReportCaption(at: checkReportCheckedAt))
                } else {
                    SettingsChrome.sectionCaption(String(localized: "No token values shown"))
                }
            }

            SettingsGroupedCard {
                ForEach(Array(report.steps.enumerated()), id: \.offset) { index, step in
                    if index > 0 { SettingsCardDivider() }
                    HStack(spacing: Theme.Spacing.gutterSM) {
                        Image(systemName: step.ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                            .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                            .foregroundStyle(step.ok ? Theme.Colors.success : Theme.Colors.error)
                        Text(checkStepLabel(step.step))
                            .font(Theme.Typography.bodyMD)
                            .foregroundStyle(Theme.Colors.onSurface)
                        Spacer(minLength: Theme.Spacing.gutterSM)
                        if let message = step.message, !message.isEmpty, !step.ok {
                            Text(message)
                                .font(Theme.Typography.bodySM)
                                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                                .lineLimit(2)
                        } else {
                            Text(step.ok ? String(localized: "Pass") : String(localized: "Fail"))
                                .font(Theme.Typography.labelSM)
                                .foregroundStyle(step.ok ? Theme.Colors.success : Theme.Colors.error)
                        }
                    }
                    .padding(.horizontal, Theme.Spacing.gutterLG)
                    .padding(.vertical, Theme.Spacing.gutterSM)
                }
            }
        }
    }

    private func bindingAlias(for app: GitHubAppRecord) -> Binding<String> {
        Binding(
            get: { aliasDrafts[app.id] ?? app.alias ?? "" },
            set: { aliasDrafts[app.id] = $0 }
        )
    }

    private func checkStepLabel(_ step: GitHubAppCheckStep) -> String {
        switch step {
        case .unlock: return String(localized: "Unlock sealed key")
        case .jwt: return String(localized: "Sign RS256 JWT with sealed key")
        case .getApp: return String(localized: "GET /app authenticated")
        case .installations: return String(localized: "List installations")
        case .mint: return String(localized: "Mint + revoke metadata-only token")
        case .revoke: return String(localized: "Revoke test token")
        }
    }
}

// MARK: - Row

private struct AppRow: View {
    let app: GitHubAppRecord
    @Binding var aliasDraft: String
    let avatar: Data?
    let checkedAt: Date?
    let isChecking: Bool
    let onCommitAlias: () async -> Void
    let onReplace: () -> Void
    let onRemove: () -> Void
    let onCheck: () async -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                HStack(spacing: Theme.Spacing.gutterSM) {
                    GitHubAppAvatarMark(data: avatar, side: Theme.Layout.githubAppAvatarSide)
                    TextField("Alias", text: $aliasDraft)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.titleSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXXS)
                        .background(Theme.Colors.surfaceContainerLow)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                        )
                        .frame(maxWidth: 200)
                        .onSubmit { Task { await onCommitAlias() } }
                    Text(UIFormatting.appIDLabel(app.appID))
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .monospacedDigit()
                    Text(UIFormatting.atRestModeLabel(app.atRestMode))
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                }
                Spacer(minLength: Theme.Spacing.gutterSM)
                HStack(spacing: Theme.Spacing.gutterXS) {
                    SettingsOutlineButton(
                        title: isChecking ? String(localized: "Checking…") : String(localized: "Check")
                    ) {
                        Task { await onCheck() }
                    }
                    .disabled(isChecking)
                    SettingsOutlineButton(title: String(localized: "Replace"), action: onReplace)
                    SettingsOutlineButton(title: String(localized: "Remove"), role: .destructive, action: onRemove)
                }
            }

            Text(UIFormatting.keyMetadataLine(
                bits: app.keyBits,
                fingerprint: app.keyFingerprintSHA256,
                importedAt: app.keyImportedAt,
                checkedAt: checkedAt
            ))
            .font(Theme.Typography.monoSM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .monospacedDigit()
            .textSelection(.enabled)

            Text("Shown only here. Leave empty for “App \(app.appID)”.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
        }
        .padding(Theme.Spacing.gutterLG)
    }
}

// MARK: - Add / replace sheet

struct ImportAppSheet: View {
    private static var sealNotice: String {
        String(localized: "Touch ID will seal this key in hardware. Gate425 never displays PEM material; it leaves this Mac only in an encrypted backup you make.")
    }

    let appDelegate: Gate425AppDelegate
    let replacing: GitHubAppRecord?
    /// Second value is icon bytes when the owner loaded or chose a picture.
    /// `nil` means none: the import still proceeds, and a previous icon is left in place.
    let onImported: (GitHubAppRecord, Data?) async -> Void

    @Environment(\.dismiss) private var dismiss
    @StateObject private var model: GitHubAppImportModel
    @State private var showAppIDHelp = false
    @State private var showImporter = false
    @State private var highRisk = false

    private static let pemTypes: [UTType] = {
        var types: [UTType] = [.data, .plainText]
        if let pem = UTType(filenameExtension: "pem") {
            types.insert(pem, at: 0)
        }
        return types
    }()

    init(
        appDelegate: Gate425AppDelegate,
        replacing: GitHubAppRecord?,
        onImported: @escaping (GitHubAppRecord, Data?) async -> Void
    ) {
        self.appDelegate = appDelegate
        self.replacing = replacing
        self.onImported = onImported
        _model = StateObject(wrappedValue: GitHubAppImportModel(replacing: replacing) { url, appID, alias, replacingID in
            var data = try Data(contentsOf: url)
            let pem = SecretBytes.consuming(&data)
            return try await appDelegate.importGitHubAppKey(
                pem: pem,
                appID: appID,
                alias: alias,
                replacing: replacingID
            )
        })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(replacing == nil ? String(localized: "Add GitHub App Key") : String(localized: "Replace key"))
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

            SettingsCardDivider()

            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    HStack(spacing: Theme.Spacing.gutterSM) {
                        Text("App ID")
                            .font(Theme.Typography.labelLG)
                            .foregroundStyle(Theme.Colors.onSurface)
                        Button {
                            showAppIDHelp.toggle()
                        } label: {
                            Image(systemName: "questionmark.circle")
                                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        }
                        .buttonStyle(.plain)
                        .popover(isPresented: $showAppIDHelp, arrowEdge: .bottom) {
                            Text("GitHub → Settings → Developer settings → GitHub Apps → your App → General → App ID. It is not inside the key file, so it is entered here.")
                                .font(Theme.Typography.bodyMD)
                                .frame(maxWidth: 280)
                                .padding(Theme.Spacing.gutterMD)
                        }
                        .help("Where to find the App ID")
                    }
                    TextField("App ID", text: $model.appID)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.monoSM)
                        .monospacedDigit()
                        .padding(.horizontal, Theme.Spacing.gutterMD)
                        .padding(.vertical, Theme.Spacing.gutterXS)
                        .background(Theme.Colors.surfaceContainerLow)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                        )
                    Text("Found in GitHub → Developer settings → GitHub Apps → General (not inside the key file).")
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                }

                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    Text("Alias (optional)")
                        .font(Theme.Typography.labelLG)
                        .foregroundStyle(Theme.Colors.onSurface)
                    TextField("e.g. acme-ci-broker", text: $model.alias)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.bodyMD)
                        .padding(.horizontal, Theme.Spacing.gutterMD)
                        .padding(.vertical, Theme.Spacing.gutterXS)
                        .background(Theme.Colors.surfaceContainerLow)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                        )
                }

                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    Text("Private Key (.pem)")
                        .font(Theme.Typography.labelLG)
                        .foregroundStyle(Theme.Colors.onSurface)
                    HStack {
                        Text(model.keyFile?.lastPathComponent ?? String(localized: "Choose a PEM file to seal."))
                            .font(Theme.Typography.monoSM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        SettingsOutlineButton(
                            title: model.isImporting
                                ? String(localized: "Importing…")
                                : String(localized: "Choose File…")
                        ) {
                            showImporter = true
                        }
                        .disabled(model.isImporting)
                    }
                    .padding(Theme.Spacing.gutterSM)
                    .background(Theme.Colors.surfaceContainerLow)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
                }

                avatarSection

                HighRiskSourceField(isOn: $highRisk)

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

                if let errorMessage = model.errorMessage {
                    Text(errorMessage)
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.error)
                }
            }
            .padding(Theme.Spacing.gutterLG)

            SettingsCardDivider()

            HStack {
                SettingsOutlineButton(title: String(localized: "Cancel")) { dismiss() }
                Spacer()
                SettingsPrimaryButton(
                    title: String(localized: "Seal & Import"),
                    isEnabled: model.canSubmit
                ) {
                    Task { await submit() }
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)
        }
        .frame(minWidth: Theme.Layout.settingsImportSheetMinWidth)
        .background(Theme.Colors.card)
        .onChange(of: model.appID) { _, _ in
            model.avatarPick = .skipped
        }
        .onDisappear { model.releaseKeyFile() }
        .task {
            if let replacing { highRisk = await appDelegate.isHighRisk(replacing.id) }
        }
        .fileImporter(
            isPresented: $showImporter,
            allowedContentTypes: Self.pemTypes,
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .failure(let error):
                model.errorMessage = UIFormatting.vaultErrorSentence(error)
            case .success(let urls):
                // Picking the key only fills the form. The import (Touch ID) is Seal & Import.
                if let url = urls.first { model.pickKey(url) }
            }
        }
    }

    private func submit() async {
        guard let done = await model.submit(describe: UIFormatting.vaultErrorSentence) else { return }
        await appDelegate.setHighRisk(done.record.id, highRisk)
        await onImported(done.record, done.avatar)
        dismiss()
    }

    private var avatarSection: some View {
        GitHubAppAvatarEditor(
            appID: model.appID,
            pick: $model.avatarPick,
            clearTitle: String(localized: "Skip"),
            isBusy: model.isImporting
        )
    }
}

/// Avatar controls shared by the Add / Replace sheet and the avatar sheet of an existing App:
/// load the icon from GitHub, choose an image file, or clear.
struct GitHubAppAvatarEditor: View {
    let appID: String
    @Binding var pick: AvatarPick
    let clearTitle: String
    var isBusy = false

    /// Bumped when the App ID changes or the owner clears, so a load already in flight is dropped.
    @State private var generation = 0
    @State private var showImagePicker = false
    @State private var fileError: String?

    private var trimmedAppID: String { appID.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var appIDReady: Bool { VaultConfig.isValidAppID(trimmedAppID) }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack {
                Text("Avatar (optional)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Spacer(minLength: Theme.Spacing.gutterSM)
                Text(statusLine)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            HStack(alignment: .center, spacing: Theme.Spacing.gutterSM) {
                GitHubAppAvatarMark(data: pick.data, side: Theme.Layout.githubAppAvatarPreviewSide)
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text(appIDReady ? UIFormatting.appIDLabel(trimmedAppID) : String(localized: "App ID"))
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .lineLimit(1)
                    Text(fileError ?? String(localized: "Optional. Skip if this App has no avatar."))
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(fileError == nil ? Theme.Colors.onSurfaceVariant : Theme.Colors.error)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: Theme.Spacing.gutterSM)
                SettingsOutlineButton(title: String(localized: "Load from GitHub")) {
                    Task { await load() }
                }
                .disabled(!appIDReady || pick == .loading || isBusy)
                SettingsOutlineButton(title: String(localized: "Choose Image…")) {
                    showImagePicker = true
                }
                .disabled(isBusy)
                SettingsOutlineButton(title: clearTitle) {
                    generation += 1
                    fileError = nil
                    pick = .skipped
                }
                .disabled(isBusy)
            }
            .padding(Theme.Spacing.gutterSM)
            .background(Theme.Colors.surfaceContainerLow)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
        }
        .onChange(of: appID) { _, _ in generation += 1 }
        .fileImporter(
            isPresented: $showImagePicker,
            allowedContentTypes: [.image],
            allowsMultipleSelection: false
        ) { result in
            guard case .success(let urls) = result, let url = urls.first else { return }
            let accessed = url.startAccessingSecurityScopedResource()
            defer { if accessed { url.stopAccessingSecurityScopedResource() } }
            switch GitHubAppAvatar.load(file: url) {
            case .image(let data):
                generation += 1
                fileError = nil
                pick = .ready(data)
            case .missing:
                fileError = String(localized: "Not a PNG, JPEG, GIF or WebP image under 256 KB.")
            }
        }
    }

    private var statusLine: String {
        switch pick {
        case .skipped: return String(localized: "Not loaded")
        case .loading: return String(localized: "Loading…")
        case .ready: return String(localized: "Avatar set")
        case .unavailable: return String(localized: "No avatar on GitHub for this App ID.")
        }
    }

    private func load() async {
        let requested = appID
        let mine = generation
        fileError = nil
        pick = .loading
        let outcome = await GitHubAppAvatar.fetch(appID: requested, session: GitHubAPIClient.makeSession())
        guard mine == generation, appID == requested else { return }
        switch outcome {
        case .image(let loaded): pick = .ready(loaded)
        case .missing: pick = .unavailable
        }
    }
}

/// Set, change or remove the avatar of an existing GitHub App. The avatar is display data in
/// Application Support, so saving needs no Touch ID.
struct GitHubAppAvatarSheet: View {
    let app: GitHubAppRecord
    let onSave: (Data?) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var pick: AvatarPick
    private let initial: Data?

    init(app: GitHubAppRecord, current: Data?, onSave: @escaping (Data?) -> Void) {
        self.app = app
        self.onSave = onSave
        initial = current
        _pick = State(initialValue: current.map { .ready($0) } ?? .skipped)
    }

    private var canSave: Bool {
        switch pick {
        case .ready, .skipped: pick.data != initial
        case .loading, .unavailable: false
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Avatar: \(app.displayName)")
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.Colors.surfaceContainerLow)
            SettingsCardDivider()
            GitHubAppAvatarEditor(appID: app.appID, pick: $pick, clearTitle: String(localized: "Remove"))
                .padding(Theme.Spacing.gutterLG)
            SettingsCardDivider()
            HStack {
                SettingsOutlineButton(title: String(localized: "Cancel")) { dismiss() }
                Spacer()
                SettingsPrimaryButton(title: String(localized: "Save"), isEnabled: canSave) {
                    onSave(pick.data)
                    dismiss()
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)
        }
        .frame(minWidth: Theme.Layout.settingsImportSheetMinWidth)
        .background(Theme.Colors.card)
    }
}

/// Square App icon, or a key glyph when there is nothing to show.
struct GitHubAppAvatarMark: View {
    let data: Data?
    let side: CGFloat

    var body: some View {
        Group {
            if let data, let image = NSImage(data: data), image.isValid {
                Image(nsImage: image)
                    .resizable()
                    .interpolation(.high)
                    .scaledToFill()
            } else {
                Image(systemName: "key")
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
        .frame(width: side, height: side)
        .background(Theme.Colors.surfaceContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
        .accessibilityLabel(Text(data == nil ? "No avatar" : "GitHub App avatar"))
    }
}
