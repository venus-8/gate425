import SwiftUI

/// Settings → Sources → AWS: the add and edit sheets. The list row lives in
/// `SourcesSettingsView`. Saved values can be revealed from the edit sheet after Touch ID.

private enum R2SheetLayout {
    static let minWidth: CGFloat = 480
}

// MARK: - Add sheet

struct ImportR2ProfileSheet: View {
    let appDelegate: Gate425AppDelegate
    let onImported: (R2ProfileRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var model = R2FormModel()
    @State private var highRisk = false
    @State private var isImporting = false
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            KVSheetHeader(title: String(localized: "Add AWS Profile"))
            SettingsCardDivider()

            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                R2FormFields(
                    model: $model,
                    uidText: String(localized: "Assigned on import"),
                    secretPlaceholder: String(localized: "Secret access key"),
                    sessionTokenPlaceholder: String(localized: "Session token (optional)"),
                    storedSessionToken: false,
                    revealsSecret: .constant(false),
                    revealsSessionToken: .constant(false),
                    savedSecretText: nil,
                    savedSessionTokenText: nil,
                    canRevealSaved: false,
                    belowName: { EmptyView() }
                )
                HighRiskSourceField(isOn: $highRisk)
                R2SealNote()
                if let errorMessage {
                    Text(errorMessage)
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.error)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(Theme.Spacing.gutterLG)

            SettingsCardDivider()

            HStack {
                SettingsOutlineButton(title: String(localized: "Cancel")) {
                    model.wipeTyped()
                    dismiss()
                }
                Spacer()
                SettingsPrimaryButton(
                    title: isImporting
                        ? String(localized: "Sealing…")
                        : String(localized: "Seal & Import"),
                    isEnabled: !isImporting && model.canSubmitAdd
                ) {
                    Task { await runImport() }
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)
        }
        .frame(minWidth: R2SheetLayout.minWidth)
        .background(Theme.Colors.card)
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
            errorMessage = R2SettingsFormatting.errorSentence(error)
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
        VStack(alignment: .leading, spacing: 0) {
            KVSheetHeader(title: String(localized: "Edit AWS Profile"))
            SettingsCardDivider()

            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                R2FormFields(
                    model: $model,
                    uidText: record.uid,
                    showsFields: phase == .loaded,
                    secretPlaceholder: String(localized: "Leave empty to keep the stored secret"),
                    sessionTokenPlaceholder: String(localized: "Leave empty to keep the stored token"),
                    storedSessionToken: storedSessionToken,
                    revealsSecret: $revealsSecret,
                    revealsSessionToken: $revealsSessionToken,
                    savedSecretText: savedSecretText,
                    savedSessionTokenText: savedSessionTokenText,
                    canRevealSaved: phase == .loaded,
                    belowName: { statusBlock }
                )
                HighRiskSourceField(isOn: $highRisk)
                R2SealNote()
                if let errorMessage {
                    Text(errorMessage)
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.error)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(Theme.Spacing.gutterLG)

            SettingsCardDivider()

            HStack {
                SettingsOutlineButton(title: String(localized: "Cancel")) {
                    end()
                    dismiss()
                }
                Spacer()
                SettingsPrimaryButton(
                    title: isSaving ? String(localized: "Saving…") : String(localized: "Save"),
                    isEnabled: canSave
                ) {
                    Task { await runSave() }
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)
        }
        .frame(minWidth: R2SheetLayout.minWidth)
        .background(Theme.Colors.card)
        .task { highRisk = await appDelegate.isHighRisk(record.id) }
        .task { await load() }
        .onDisappear { end() }
    }

    @ViewBuilder
    private var statusBlock: some View {
        switch phase {
        case .loading:
            HStack(spacing: Theme.Spacing.gutterSM) {
                ProgressView().controlSize(.small)
                Text("Waiting for Touch ID to read the sealed credential…")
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
            phase = .failed(R2SettingsFormatting.errorSentence(error))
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
            errorMessage = R2SettingsFormatting.errorSentence(error)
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

private struct R2SealNote: View {
    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
            Image(systemName: "touchid")
                .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                .foregroundStyle(Theme.Colors.primary)
            Text("Touch ID seals this access key on this Mac. Agents get a temporary credential only through gate425 under a Touch ID grant.")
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
    }
}

/// UID (read-only), Name, Access key id, Secret access key and Session token.
private struct R2FormFields<Below: View>: View {
    @Binding var model: R2FormModel
    let uidText: String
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
            fieldBlock(title: String(localized: "UID")) {
                HStack {
                    Text(verbatim: uidText)
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textSelection(.enabled)
                    Spacer(minLength: Theme.Spacing.gutterSM)
                    Image(systemName: "lock.fill")
                        .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .accessibilityHidden(true)
                }
            }
            .accessibilityElement(children: .combine)

            fieldBlock(title: String(localized: "Name")) {
                TextField("e.g. profile_aaa", text: $model.alias)
                    .textFieldStyle(.plain)
                    .font(Theme.Typography.bodyMD)
            }

            belowName()

            if showsFields {
                fieldBlock(title: String(localized: "Access key id")) {
                    TextField("AKIA…", text: $model.accessKeyId)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.monoSM)
                }
                fieldBlock(title: String(localized: "Secret access key")) {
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
                fieldBlock(title: String(localized: "Session token")) {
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
