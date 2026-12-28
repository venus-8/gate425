import SwiftUI

/// Settings → Sources → KV: the add and edit sheets. The list row lives in
/// `SourcesSettingsView`. Values are masked until the user reveals them.

// MARK: - Add sheet

struct ImportKVSourceSheet: View {
    let appDelegate: Gate425AppDelegate
    let onImported: (KVSourceRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.settingsSourceImportContext) private var context
    @State private var model = KVFormModel()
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
                KVFormFields(model: $model, uidText: nil, showsFields: true)
                SettingsRiskAndLabelRow(isHighRisk: $highRisk)
                if let errorMessage {
                    Text(errorMessage).font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.error).fixedSize(horizontal: false, vertical: true)
                }
            }
        } footer: {
            SettingsSealFooter(usesPassword: usesPassword,
                primaryTitle: isImporting ? String(localized: "Sealing…") : String(localized: "Seal & Import"), isPrimaryEnabled: !isImporting && model.canSubmit, isCancelEnabled: !isImporting,
                onCancel: { clearValues(); dismiss() }, onPrimary: { Task { await runImport() } })
        }
        .task { usesPassword = ApprovalProtection.system().asksPassword() }
        .onDisappear { clearValues() }
    }

    private func runImport() async {
        isImporting = true
        errorMessage = nil
        defer { isImporting = false }
        do {
            let record = try await appDelegate.importKVSource(name: model.name, fields: model.pairs)
            await appDelegate.setHighRisk(record.id, highRisk)
            clearValues()
            onImported(record)
            dismiss()
        } catch {
            errorMessage = UIFormatting.sentence(
                error, usesPassword: usesPassword, otherwise: KVSettingsFormatting.errorSentence
            )
        }
    }

    private func clearValues() {
        for index in model.rows.indices { model.rows[index].value = "" }
    }
}

// MARK: - Edit sheet

/// One sheet for rename and fields. It opens with one Touch ID that loads the sealed values into
/// masked fields; Save then renames and replaces under that same Touch ID (`KVSourceImporter`
/// keeps it valid for `editSessionLifetime`). When the read is cancelled or fails, the name can
/// still be changed (no Touch ID) and the fields stay hidden until "Try again" succeeds.
struct EditKVSourceSheet: View {
    let appDelegate: Gate425AppDelegate
    let record: KVSourceRecord
    let onSaved: (KVSourceRecord) -> Void

    private enum Phase: Equatable {
        case loading
        case loaded
        case failed(String)
    }

    @Environment(\.dismiss) private var dismiss
    @State private var model: KVFormModel
    @State private var session: KVEditSession?
    @State private var phase: Phase = .loading
    @State private var highRisk = false
    @State private var isSaving = false
    @State private var errorMessage: String?
    @State private var usesPassword = false

    init(
        appDelegate: Gate425AppDelegate,
        record: KVSourceRecord,
        onSaved: @escaping (KVSourceRecord) -> Void
    ) {
        self.appDelegate = appDelegate
        self.record = record
        self.onSaved = onSaved
        _model = State(initialValue: KVFormModel(name: record.name))
    }

    var body: some View {
        SettingsSheetScaffold(title: String(localized: "Edit KV Source")) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                KVFormFields(model: $model, uidText: record.uid, showsFields: phase == .loaded, belowName: { statusBlock })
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
                        ? String(localized: "Waiting for your Mac password to read the sealed values…")
                        : String(localized: "Waiting for Touch ID to read the sealed values…")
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

    /// With the fields loaded, Save needs a name and a row; without them it is a rename and
    /// needs a name.
    private var canSave: Bool {
        guard !isSaving, phase != .loading else { return false }
        if phase == .loaded { return model.canSubmit }
        return !model.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func load() async {
        end()
        phase = .loading
        errorMessage = nil
        do {
            let opened = try await appDelegate.beginKVEdit(record.id)
            guard !Task.isCancelled else {
                opened.end()
                return
            }
            session = opened
            model = KVFormModel(name: model.name, credential: opened.credential)
            phase = .loaded
        } catch {
            guard !Task.isCancelled else { return }
            phase = .failed(UIFormatting.sentence(
                error,
                usesPassword: ApprovalProtection.system().asksPassword(for: record.atRestMode),
                otherwise: KVSettingsFormatting.errorSentence
            ))
        }
    }

    private func runSave() async {
        isSaving = true
        errorMessage = nil
        defer { isSaving = false }
        do {
            let saved = try await appDelegate.saveKVEdit(
                record.id,
                name: model.name,
                fields: phase == .loaded ? model.pairs : nil,
                session: session
            )
            await appDelegate.setHighRisk(saved.id, highRisk)
            end()
            onSaved(saved)
            dismiss()
        } catch {
            errorMessage = UIFormatting.sentence(
                error, usesPassword: usesPassword, otherwise: KVSettingsFormatting.errorSentence
            )
        }
    }

    /// Drops the Touch ID context and the values this sheet holds.
    private func end() {
        session?.end()
        session = nil
        for index in model.rows.indices { model.rows[index].value = "" }
    }
}

// MARK: - Shared pieces

/// UID (read-only), Name and the Key / Value rows.
private struct KVFormFields<Below: View>: View {
    @FocusState private var nameFocused: Bool
    @Binding var model: KVFormModel
    let uidText: String?
    let showsFields: Bool
    @ViewBuilder var belowName: () -> Below

    init(
        model: Binding<KVFormModel>,
        uidText: String?,
        showsFields: Bool,
        @ViewBuilder belowName: @escaping () -> Below
    ) {
        _model = model
        self.uidText = uidText
        self.showsFields = showsFields
        self.belowName = belowName
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            if let uidText {
                CopyableText(uidText, display: String(localized: "UID: \(uidText)"), accessibilityID: "source-uid")
            }

            SettingsFormField(String(localized: "Name")) {
                TextField("e.g. app-secrets", text: $model.name)
                    .focused($nameFocused)
                    .textFieldStyle(.plain)
                    .font(Theme.Typography.bodyMD)
                    .accessibilityIdentifier("kv-name-field")
            }

            belowName()

            if showsFields {
                fieldsSection
            }
        }
        .settingsInitialFieldFocus($nameFocused)
    }

    private var fieldsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack {
                Text("Fields (Key / Value)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Spacer(minLength: Theme.Spacing.gutterSM)
                SettingsOutlineButton(title: String(localized: "New field"), systemImage: "plus") {
                    model.addRow()
                }
            }
            rowList
        }
    }

    private var rowList: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            ForEach($model.rows) { $row in
                HStack(spacing: Theme.Spacing.gutterXS) {
                    TextField("Key", text: $row.key)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.monoSM)
                        .accessibilityLabel("Secret key")
                        .accessibilityIdentifier("kv-key-field")
                        .settingsFormFieldChrome()
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        Group {
                            if row.isValueRevealed {
                                TextField("Value", text: $row.value)
                            } else {
                                SecureField("Value", text: $row.value)
                            }
                        }
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.monoSM)
                        .accessibilityLabel("Secret value")
                        .accessibilityIdentifier("kv-value-field")
                        Button {
                            row.isValueRevealed.toggle()
                        } label: {
                            Image(systemName: row.isValueRevealed ? "eye.slash" : "eye")
                                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(row.isValueRevealed ? "Hide value" : "Show value")
                    }
                    .settingsFormFieldChrome()
                    Button {
                        model.removeRow(id: row.id)
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    }
                    .buttonStyle(.plain)
                    .disabled(model.rows.count == 1)
                    .accessibilityLabel("Remove field")
                    .help("Remove field")
                }
            }
        }
    }
}

extension KVFormFields where Below == EmptyView {
    init(model: Binding<KVFormModel>, uidText: String?, showsFields: Bool) {
        self.init(model: model, uidText: uidText, showsFields: showsFields) { EmptyView() }
    }
}
