import SwiftUI

/// Settings → Sources → AWS: the add and edit sheets. The list row lives in
/// `SourcesSettingsView`. Saved values can be revealed from the edit sheet after Touch ID.

// MARK: - Add sheet

struct ImportR2ProfileSheet: View {
    let appDelegate: Gate425AppDelegate
    let onImported: (R2ProfileRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.settingsSourceImportContext) private var context
    @State private var model = R2FormModel()
    @State private var highRisk = false
    @State private var isImporting = false
    @State private var errorMessage: String?
    @State private var usesPassword = false

    var body: some View {
        SettingsSheetScaffold(title: String(localized: "Add Source")) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                if let context {
                    SettingsSourceTypeSelector(selection: context.kind, isEnabled: !isImporting)
                }
                R2FormFields(model: $model, uidText: nil,
                    secretPlaceholder: String(localized: "Secret access key"),
                    sessionTokenPlaceholder: String(localized: "Session token (optional)"),
                    storedSessionToken: false, revealsSecret: .constant(false),
                    revealsSessionToken: .constant(false),
                    savedSecretText: nil, savedSessionTokenText: nil,
                    canRevealSaved: false, belowName: { EmptyView() })
                SettingsRiskAndLabelRow(isHighRisk: $highRisk)
                if let errorMessage {
                    Text(errorMessage).font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.error).fixedSize(horizontal: false, vertical: true)
                }
            }
        } footer: {
            SettingsSealFooter(usesPassword: usesPassword,
                primaryTitle: isImporting ? String(localized: "Sealing…") : String(localized: "Seal & Import"), isPrimaryEnabled: !isImporting && model.canSubmitAdd, isCancelEnabled: !isImporting,
                onCancel: { model.wipeTyped(); dismiss() }, onPrimary: { Task { await runImport() } })
        }
        .task { usesPassword = ApprovalProtection.system().asksPassword() }
        .onDisappear { model.wipeTyped() }
    }

    private func runImport() async {
        isImporting = true
        errorMessage = nil
        defer { isImporting = false }
        var secretData = Data(model.secretAccessKey.utf8)
        let secret = SecretBytes.consuming(&secretData)
        do {
            let record = try await appDelegate.importR2Profile(
                alias: model.alias,
                accessKeyId: model.accessKeyId,
                secretAccessKey: secret,
                sessionToken: model.addSessionToken
            )
            await appDelegate.setHighRisk(record.id, highRisk)
            model.wipeTyped()
            onImported(record)
            dismiss()
        } catch {
            secret.wipe()
            errorMessage = UIFormatting.sentence(
                error, usesPassword: usesPassword, otherwise: R2SettingsFormatting.errorSentence
            )
        }
    }
}

// MARK: - Edit sheet

/// One sheet for name, access key id, secret and session token. It opens with one Touch ID that
/// reads the sealed credential (the access key id is prefilled; the secret and the token stay
/// hidden and an empty field keeps the stored value). Save writes under that same Touch ID
/// (`R2ProfileImporter` keeps it valid for `editSessionLifetime`). When the read is cancelled or
/// fails, the name can still be changed and the other fields stay hidden until "Try again".
struct EditR2ProfileSheet: View {
    let appDelegate: Gate425AppDelegate
    let record: R2ProfileRecord
    let onSaved: (R2ProfileRecord) -> Void

    private enum Phase: Equatable {
        case loading
        case loaded
        case failed(String)
    }

    @Environment(\.dismiss) private var dismiss
    @State private var model: R2FormModel
    @State private var session: R2EditSession?
    @State private var phase: Phase = .loading
    @State private var storedSessionToken = false
    @State private var revealsSecret = false
    @State private var revealsSessionToken = false
    @State private var savedSecretText: String?
    @State private var savedSessionTokenText: String?
    @State private var highRisk = false
    @State private var isSaving = false
    @State private var errorMessage: String?
    @State private var usesPassword = false

    init(
        appDelegate: Gate425AppDelegate,
        record: R2ProfileRecord,
        onSaved: @escaping (R2ProfileRecord) -> Void
    ) {
        self.appDelegate = appDelegate
        self.record = record
        self.onSaved = onSaved
        _model = State(initialValue: R2FormModel(alias: record.alias))
    }

    var body: some View {
        SettingsSheetScaffold(title: String(localized: "Edit AWS Profile")) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                R2FormFields(model: $model, uidText: record.uid, showsFields: phase == .loaded,
                    secretPlaceholder: String(localized: "Leave empty to keep the stored secret"),
                    sessionTokenPlaceholder: String(localized: "Leave empty to keep the stored token"),
                    storedSessionToken: storedSessionToken, revealsSecret: $revealsSecret,
                    revealsSessionToken: $revealsSessionToken,
                    savedSecretText: savedSecretText, savedSessionTokenText: savedSessionTokenText,
                    canRevealSaved: phase == .loaded, belowName: { statusBlock })
                SettingsRiskAndLabelRow(isHighRisk: $highRisk)
                if let errorMessage {
                    Text(errorMessage).font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.error).fixedSize(horizontal: false, vertical: true)
                }
            }
        } footer: {
            SettingsSealFooter(usesPassword: usesPassword,
                biometricNotice: String(localized: "Touch ID seals in hardware on save"),
                primaryTitle: isSaving ? String(localized: "Saving…") : String(localized: "Save"), isPrimaryEnabled: canSave, isCancelEnabled: !isSaving,
                onCancel: { end(); dismiss() }, onPrimary: { Task { await runSave() } })
        }
        .task { highRisk = await appDelegate.isHighRisk(record.id) }
        .task { usesPassword = ApprovalProtection.system().asksPassword(for: record.atRestMode) }
        .task { await load() }
        .onDisappear { end() }
    }

    @ViewBuilder
    private var statusBlock: some View {
        switch phase {
        case .loading:
            HStack(spacing: Theme.Spacing.gutterSM) {
                ProgressView().controlSize(.small)
                Text(
                    usesPassword
                        ? String(localized: "Waiting for your Mac password to read the sealed credential…")
                        : String(localized: "Waiting for Touch ID to read the sealed credential…")
                )
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        case .failed(let message):
            HStack(alignment: .center, spacing: Theme.Spacing.gutterSM) {
                Text(message)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.error)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: Theme.Spacing.gutterSM)
                SettingsOutlineButton(title: String(localized: "Try again")) {
                    Task { await load() }
                }
            }
        case .loaded:
            EmptyView()
        }
    }

    /// With the credential loaded, Save needs a name and an access key id; without it, it is a
    /// rename and needs a name.
    private var canSave: Bool {
        guard !isSaving, phase != .loading else { return false }
        return phase == .loaded ? model.canSubmitEdit : model.hasAlias
    }

    private func load() async {
        end()
        phase = .loading
        errorMessage = nil
        do {
            let opened = try await appDelegate.beginR2Edit(record.id)
            guard !Task.isCancelled else {
                opened.end()
                return
            }
            session = opened
            storedSessionToken = opened.credential.sessionToken != nil
            model = R2FormModel(alias: model.alias, loadedAccessKeyId: opened.credential.accessKeyId)
            savedSecretText = opened.credential.secretAccessKey.withUnsafeBytes {
                String(bytes: $0, encoding: .utf8) ?? ""
            }
            savedSessionTokenText = opened.credential.sessionToken
            phase = .loaded
        } catch {
            guard !Task.isCancelled else { return }
            phase = .failed(UIFormatting.sentence(
                error,
                usesPassword: ApprovalProtection.system().asksPassword(for: record.atRestMode),
                otherwise: R2SettingsFormatting.errorSentence
            ))
        }
    }

    private func runSave() async {
        isSaving = true
        errorMessage = nil
        defer { isSaving = false }
        let loaded = phase == .loaded
        var secret: SecretBytes?
        if loaded, model.hasNewSecret {
            var data = Data(model.secretAccessKey.utf8)
            secret = SecretBytes.consuming(&data)
        }
        do {
            let saved = try await appDelegate.saveR2Edit(
                record.id,
                alias: model.alias,
                accessKeyId: loaded ? model.accessKeyIdEdit : nil,
                secretAccessKey: secret,
                sessionToken: loaded ? model.sessionTokenEdit : .keep,
                session: session
            )
            await appDelegate.setHighRisk(saved.id, highRisk)
            end()
            onSaved(saved)
            dismiss()
        } catch {
            // `saveEdit` wipes the secret on every path.
            errorMessage = UIFormatting.sentence(
                error, usesPassword: usesPassword, otherwise: R2SettingsFormatting.errorSentence
            )
        }
    }

    /// Drops the Touch ID context and the values this sheet holds.
    private func end() {
        session?.end()
        session = nil
        model.wipeTyped()
        savedSecretText = nil
        savedSessionTokenText = nil
        revealsSecret = false
        revealsSessionToken = false
    }
}

// MARK: - Shared pieces

/// UID (read-only), Name, Access key id, Secret access key and Session token.
private struct R2FormFields<Below: View>: View {
    @FocusState private var nameFocused: Bool
    @Binding var model: R2FormModel
    @State private var advancedExpanded = false
    let uidText: String?
    var showsFields: Bool = true
    let secretPlaceholder: String
    let sessionTokenPlaceholder: String
    /// Edit only: the sealed credential carries a session token.
    let storedSessionToken: Bool
    @Binding var revealsSecret: Bool
    @Binding var revealsSessionToken: Bool
    let savedSecretText: String?
    let savedSessionTokenText: String?
    let canRevealSaved: Bool
    @ViewBuilder var belowName: () -> Below

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            if let uidText {
                CopyableText(uidText, display: String(localized: "UID: \(uidText)"), accessibilityID: "source-uid")
            }

            SettingsFormField(String(localized: "Profile name")) {
                TextField("e.g. profile_aaa", text: $model.alias)
                    .focused($nameFocused)
                    .textFieldStyle(.plain)
                    .font(Theme.Typography.bodyMD)
            }

            belowName()

            if showsFields {
                HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                    SettingsFormField(String(localized: "Access Key ID")) {
                        TextField("AKIA…", text: $model.accessKeyId)
                            .textFieldStyle(.plain)
                            .font(Theme.Typography.monoSM)
                    }
                    SettingsFormField(String(localized: "Secret Access Key")) {
                        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                            SecureField(secretPlaceholder, text: $model.secretAccessKey)
                                .textFieldStyle(.plain)
                                .font(Theme.Typography.monoSM)
                            if canRevealSaved {
                                SettingsOutlineButton(title: String(localized: revealsSecret ? "Hide saved value" : "Reveal saved value")) {
                                    revealsSecret.toggle()
                                }
                                if revealsSecret, let savedSecretText {
                                    Text(verbatim: savedSecretText).font(Theme.Typography.monoSM).textSelection(.enabled)
                                }
                            }
                        }
                    }
                }
                DisclosureGroup("Advanced", isExpanded: $advancedExpanded) {
                    SettingsFormField(String(localized: "Session token (optional)")) {
                        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                            SecureField(sessionTokenPlaceholder, text: $model.sessionToken)
                                .textFieldStyle(.plain)
                                .font(Theme.Typography.monoSM)
                                .disabled(model.clearSessionToken)
                            if canRevealSaved, savedSessionTokenText != nil {
                                SettingsOutlineButton(title: String(localized: revealsSessionToken ? "Hide saved value" : "Reveal saved value")) {
                                    revealsSessionToken.toggle()
                                }
                                if revealsSessionToken, let savedSessionTokenText {
                                    Text(verbatim: savedSessionTokenText).font(Theme.Typography.monoSM).textSelection(.enabled)
                                }
                            }
                        }
                    }
                    if storedSessionToken {
                        HStack {
                            Toggle(String(localized: "Clear session token"), isOn: $model.clearSessionToken)
                                .toggleStyle(.checkbox)
                                .font(Theme.Typography.bodySM)
                                .onChange(of: model.clearSessionToken) { _, cleared in
                                    if cleared { model.sessionToken = "" }
                                }
                            Spacer(minLength: Theme.Spacing.gutterSM)
                        }
                    }
                }
            }
        }
        .settingsInitialFieldFocus($nameFocused)
        .onAppear { if storedSessionToken { advancedExpanded = true } }
        .onChange(of: storedSessionToken) { _, value in if value { advancedExpanded = true } }
    }
}
