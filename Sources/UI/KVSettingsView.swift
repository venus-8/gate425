import SwiftUI

/// Settings → Sources → KV: the add and edit sheets. The list row lives in
/// `SourcesSettingsView`. No value is ever shown in clear text: the value fields are
/// `SecureField`s and there is no reveal button.

// MARK: - Add sheet

struct ImportKVSourceSheet: View {
    let appDelegate: Gate425AppDelegate
    let onImported: (KVSourceRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var model = KVFormModel()
    @State private var highRisk = false
    @State private var isImporting = false
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            KVSheetHeader(title: String(localized: "Add KV Source"))
            SettingsCardDivider()

            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                KVFormFields(
                    model: $model,
                    uidText: String(localized: "Assigned on import"),
                    showsFields: true
                )
                HighRiskSourceField(isOn: $highRisk)
                KVSealNote()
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
                    clearValues()
                    dismiss()
                }
                Spacer()
                SettingsPrimaryButton(
                    title: isImporting
                        ? String(localized: "Sealing…")
                        : String(localized: "Seal & Import"),
                    isEnabled: !isImporting && model.canSubmit
                ) {
                    Task { await runImport() }
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)
        }
        .frame(minWidth: KVSheetLayout.minWidth)
        .background(Theme.Colors.card)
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
            errorMessage = KVSettingsFormatting.errorSentence(error)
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
        VStack(alignment: .leading, spacing: 0) {
            KVSheetHeader(title: String(localized: "Edit KV Source"))
            SettingsCardDivider()

            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                KVFormFields(
                    model: $model,
                    uidText: record.uid,
                    showsFields: phase == .loaded,
                    belowName: { statusBlock }
                )
                HighRiskSourceField(isOn: $highRisk)
                KVSealNote()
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
        .frame(minWidth: KVSheetLayout.minWidth)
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
                Text("Waiting for Touch ID to read the sealed values…")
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
            phase = .failed(KVSettingsFormatting.errorSentence(error))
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
            errorMessage = KVSettingsFormatting.errorSentence(error)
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

private enum KVSheetLayout {
    static let minWidth: CGFloat = 480
    /// Rows past this many scroll instead of growing the sheet.
    static let visibleRows = 6
    static let rowHeight: CGFloat = 40
}

struct KVSheetHeader: View {
    let title: String

    var body: some View {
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
}

private struct KVSealNote: View {
    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
            Image(systemName: "touchid")
                .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                .foregroundStyle(Theme.Colors.primary)
            Text("Touch ID seals these secrets on this Mac. Agents get them only through gate425 kv-env under a Touch ID grant.")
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

/// UID (read-only), Name and the Key / Value rows.
private struct KVFormFields<Below: View>: View {
    @Binding var model: KVFormModel
    let uidText: String
    let showsFields: Bool
    @ViewBuilder var belowName: () -> Below

    init(
        model: Binding<KVFormModel>,
        uidText: String,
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
                TextField("e.g. app-secrets", text: $model.name)
                    .textFieldStyle(.plain)
                    .font(Theme.Typography.bodyMD)
                    .accessibilityIdentifier("kv-name-field")
            }

            belowName()

            if showsFields {
                fieldsSection
            }
        }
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
            if model.rows.count > KVSheetLayout.visibleRows {
                ScrollView {
                    rowList
                }
                .frame(height: CGFloat(KVSheetLayout.visibleRows) * KVSheetLayout.rowHeight)
            } else {
                rowList
            }
        }
    }

    private var rowList: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            ForEach($model.rows) { $row in
                HStack(spacing: Theme.Spacing.gutterXS) {
                    box {
                        TextField("Key", text: $row.key)
                            .textFieldStyle(.plain)
                            .font(Theme.Typography.monoSM)
                            .accessibilityLabel("Secret key")
                            .accessibilityIdentifier("kv-key-field")
                    }
                    box {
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
                    }
                    Button {
                        model.removeRow(id: row.id)
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Remove field")
                    .help("Remove field")
                }
            }
        }
    }

    private func fieldBlock<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            Text(title)
                .font(Theme.Typography.labelLG)
                .foregroundStyle(Theme.Colors.onSurface)
            box(content: content)
        }
    }

    private func box<Content: View>(@ViewBuilder content: () -> Content) -> some View {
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

extension KVFormFields where Below == EmptyView {
    init(model: Binding<KVFormModel>, uidText: String, showsFields: Bool) {
        self.init(model: model, uidText: uidText, showsFields: showsFields) { EmptyView() }
    }
}
