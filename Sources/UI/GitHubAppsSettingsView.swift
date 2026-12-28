import AppKit
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Add / replace sheet

struct ImportAppSheet: View {
    @FocusState private var appIDFocused: Bool
    private static func sealNotice(usesPassword: Bool) -> String {
        usesPassword
            ? String(localized: "This Mac has no Touch ID: your Mac password will approve every use of this key. Gate425 never displays PEM material, and backups leave this key out.")
            : String(localized: "Touch ID will seal this key in hardware. Gate425 never displays PEM material; it leaves this Mac only in an encrypted backup you make.")
    }

    /// The import asks for the password: no biometry here and password approval on.
    private static var usesPassword: Bool {
        ApprovalProtection.system().asksPassword()
    }

    let appDelegate: Gate425AppDelegate
    let replacing: GitHubAppRecord?
    /// Second value is icon bytes when the owner loaded or chose a picture.
    /// `nil` means none: the import still proceeds, and a previous icon is left in place.
    let onImported: (GitHubAppRecord, Data?) async -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.settingsSourceImportContext) private var context
    @StateObject private var model: GitHubAppImportModel
    @State private var showAppIDHelp = false
    @State private var showImporter = false
    @State private var highRisk = false
    @State private var usesPassword = false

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
        SettingsSheetScaffold(title: replacing == nil ? String(localized: "Add Source") : String(localized: "Replace key")) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                if replacing == nil, let context {
                    SettingsSourceTypeSelector(selection: context.kind, isEnabled: !model.isImporting)
                }
                HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
                    SettingsFormField {
                        HStack(spacing: Theme.Spacing.gutterSM) {
                            Text("App ID")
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
                    } content: {
                        TextField("App ID", text: $model.appID)
                            .focused($appIDFocused)
                            .textFieldStyle(.plain)
                            .font(Theme.Typography.monoSM)
                            .monospacedDigit()
                    }

                    SettingsFormField(String(localized: "Alias")) {
                        TextField("e.g. acme-ci-broker", text: $model.alias)
                            .textFieldStyle(.plain)
                            .font(Theme.Typography.bodyMD)
                    }
                }
                SettingsFormField(String(localized: "Private Key (.pem)")) {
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
                }

                if let errorMessage = model.errorMessage {
                    Text(errorMessage)
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.error)
                }
                avatarSection
                SettingsRiskAndLabelRow(isHighRisk: $highRisk)
                    .environment(\.settingsSourceImportContext, nil)
            }
        } footer: {
            SettingsSealFooter(
                usesPassword: usesPassword,
                passwordNotice: Self.sealNotice(usesPassword: true),
                isPrimaryEnabled: model.canSubmit,
                isCancelEnabled: !model.isImporting,
                onCancel: { model.releaseKeyFile(); dismiss() },
                onPrimary: { Task { await submit() } }
            )
        }
        .settingsInitialFieldFocus($appIDFocused)
        .onChange(of: model.appID) { _, _ in
            model.avatarPick = .skipped
        }
        .onDisappear { model.releaseKeyFile() }
        .task {
            usesPassword = Self.usesPassword
            if let replacing { highRisk = await appDelegate.isHighRisk(replacing.id) }
        }
        .fileImporter(
            isPresented: $showImporter,
            allowedContentTypes: Self.pemTypes,
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .failure(let error):
                model.errorMessage = describe(error)
            case .success(let urls):
                // Picking the key only fills the form. The import (Touch ID) is Seal & Import.
                if let url = urls.first { model.pickKey(url) }
            }
        }
    }

    private func describe(_ error: Error) -> String {
        UIFormatting.vaultErrorSentence(error, factor: usesPassword ? .password : .biometric)
    }

    private func submit() async {
        guard let done = await model.submit(describe: describe) else { return }
        await appDelegate.setHighRisk(done.record.id, highRisk)
        await onImported(done.record, done.avatar)
        dismiss()
    }

    private var avatarSection: some View {
        GitHubAppAvatarEditor(
            appID: model.appID,
            pick: $model.avatarPick,
            clearTitle: String(localized: "Skip"),
            isBusy: model.isImporting,
            compact: true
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
    var compact = false

    /// Bumped when the App ID changes or the owner clears, so a load already in flight is dropped.
    @State private var generation = 0
    @State private var showImagePicker = false
    @State private var fileError: String?

    private var trimmedAppID: String { appID.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var appIDReady: Bool { VaultConfig.isValidAppID(trimmedAppID) }

    var body: some View {
        Group {
            if compact {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    HStack(spacing: Theme.Spacing.gutterSM) {
                        GitHubAppAvatarMark(data: pick.data, side: Theme.Layout.githubAppAvatarPreviewSide)
                        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                            Text("Avatar (optional)")
                                .font(Theme.Typography.labelLG)
                            Text(statusLine)
                                .font(Theme.Typography.bodySM)
                                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        }
                        Spacer(minLength: Theme.Spacing.gutterSM)
                        SettingsOutlineButton(title: String(localized: "Load")) {
                            Task { await load() }
                        }
                        .disabled(!appIDReady || pick == .loading || isBusy)
                        SettingsOutlineButton(title: String(localized: "Choose Image…")) { showImagePicker = true }
                            .disabled(isBusy)
                        SettingsOutlineButton(title: clearTitle) {
                            generation += 1
                            fileError = nil
                            pick = .skipped
                        }
                        .disabled(isBusy)
                    }
                    if let fileError {
                        Text(fileError)
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.error)
                    }
                }
            } else {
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
            }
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
