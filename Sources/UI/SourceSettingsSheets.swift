import SwiftUI

/// A staged change to one membership. Older sources can have several labels.
struct SourceLabelDraft {
    let previousLabelID: UUID?
    var selection: SettingsLabelSelection?

    init(previousLabelID: UUID? = nil) {
        self.previousLabelID = previousLabelID
        selection = previousLabelID.map(SettingsLabelSelection.existing)
    }

    var hasChanges: Bool {
        selection != previousLabelID.map(SettingsLabelSelection.existing)
    }

    static func risk(of sourceID: UUID, defaults: UserDefaults = AppDefaults.standard) -> SourceGroupRisk {
        HighRiskSourceStore(defaults: defaults).ids.contains(sourceID) ? .highRisk : .ordinary
    }

    func save(to sourceID: UUID, defaults: UserDefaults = AppDefaults.standard) throws {
        guard hasChanges else { return }
        try SourceGroupSettingsStore(defaults: defaults).assign(
            selection,
            to: sourceID,
            risk: Self.risk(of: sourceID, defaults: defaults),
            replacing: previousLabelID
        )
    }

    func saveError(for sourceID: UUID) -> String? {
        do {
            try save(to: sourceID)
            return nil
        } catch {
            return error.localizedDescription
        }
    }
}

/// Hosts one provider form inside the attached Add Source sheet.
struct AddSourceSheet: View {
    let appDelegate: Gate425AppDelegate
    let labelOptions: [SettingsLabelOption]
    let onGitHubAvatar: (UUID, Data?) -> Void
    let onCompleted: (String, String?) -> Void

    @State private var kind: SettingsSourceKind
    @State private var label = SourceLabelDraft()

    init(
        appDelegate: Gate425AppDelegate,
        initialKind: SettingsSourceKind,
        labelOptions: [SettingsLabelOption],
        onGitHubAvatar: @escaping (UUID, Data?) -> Void,
        onCompleted: @escaping (String, String?) -> Void
    ) {
        self.appDelegate = appDelegate
        self.labelOptions = labelOptions
        self.onGitHubAvatar = onGitHubAvatar
        self.onCompleted = onCompleted
        _kind = State(initialValue: initialKind)
    }

    var body: some View {
        form
            // Recreate provider state and run its onDisappear cleanup when changing type.
            .id(kind)
            .environment(\.settingsSourceImportContext, SettingsSourceImportContext(
                kind: Binding(get: { kind }, set: selectKind),
                label: kind == .github ? nil : $label.selection,
                labelOptions: labelOptions
            ))
    }

    private func selectKind(_ newKind: SettingsSourceKind) {
        guard newKind != kind else { return }
        label = SourceLabelDraft()
        kind = newKind
    }

    @ViewBuilder
    private var form: some View {
        switch kind {
        case .github:
            ImportAppSheet(appDelegate: appDelegate, replacing: nil) { record, avatar in
                onGitHubAvatar(record.id, avatar)
                onCompleted(UIFormatting.importSuccessLine(record), nil)
            }
        case .kubernetes:
            ImportKubernetesClusterSheet(appDelegate: appDelegate, replacing: nil) { record in
                onCompleted(KubernetesSettingsFormatting.importSuccessLine(record), label.saveError(for: record.id))
            }
        case .infisical:
            ImportInfisicalIdentitySheet(appDelegate: appDelegate, replacing: nil) { record in
                onCompleted(UIFormatting.infisicalImportSuccessLine(record), label.saveError(for: record.id))
            }
        case .aws:
            ImportR2ProfileSheet(appDelegate: appDelegate) { record in
                onCompleted(String(localized: "Imported \(record.alias)."), label.saveError(for: record.id))
            }
        case .kv:
            ImportKVSourceSheet(appDelegate: appDelegate) { record in
                onCompleted(String(localized: "Imported \(record.name)."), label.saveError(for: record.id))
            }
        }
    }
}

/// Supplies the label context to the existing AWS and KV edit forms.
struct EditSourceSheet: View {
    enum Target: Identifiable {
        case aws(R2ProfileRecord)
        case kv(KVSourceRecord)

        var id: UUID {
            switch self {
            case .aws(let profile): profile.id
            case .kv(let source): source.id
            }
        }

        var kind: SettingsSourceKind {
            switch self {
            case .aws: .aws
            case .kv: .kv
            }
        }
    }

    let appDelegate: Gate425AppDelegate
    let target: Target
    let labelOptions: [SettingsLabelOption]
    let onCompleted: (String, String?) -> Void
    @State private var label: SourceLabelDraft

    init(
        appDelegate: Gate425AppDelegate,
        target: Target,
        labels: [SourceGroup],
        onCompleted: @escaping (String, String?) -> Void
    ) {
        self.appDelegate = appDelegate
        self.target = target
        labelOptions = labels.map(SettingsLabelOption.init)
        self.onCompleted = onCompleted
        _label = State(initialValue: SourceLabelDraft(
            previousLabelID: labels.first { $0.sourceIDs.contains(target.id) }?.id
        ))
    }

    var body: some View {
        form.environment(\.settingsSourceImportContext, SettingsSourceImportContext(
            kind: .constant(target.kind),
            label: $label.selection,
            labelOptions: labelOptions
        ))
    }

    @ViewBuilder
    private var form: some View {
        switch target {
        case .aws(let profile):
            EditR2ProfileSheet(appDelegate: appDelegate, record: profile) { record in
                onCompleted(String(localized: "Saved \(record.alias)."), label.saveError(for: record.id))
            }
        case .kv(let source):
            EditKVSourceSheet(appDelegate: appDelegate, record: source) { record in
                onCompleted(String(localized: "Saved \(record.name)."), label.saveError(for: record.id))
            }
        }
    }
}

/// Label-only edit for a Kubernetes or Infisical source.
struct EditSourceLabelSheet: View {
    let source: SettingsSourceDescriptor
    let labelOptions: [SettingsLabelOption]
    let onSaved: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var label: SourceLabelDraft
    @State private var errorMessage: String?

    init(source: SettingsSourceDescriptor, labels: [SourceGroup], onSaved: @escaping () -> Void) {
        self.source = source
        labelOptions = labels.map(SettingsLabelOption.init)
        self.onSaved = onSaved
        _label = State(initialValue: SourceLabelDraft(
            previousLabelID: labels.first { $0.sourceIDs.contains(source.id) }?.id
        ))
    }

    var body: some View {
        SettingsSheetScaffold(title: String(localized: "Edit Label"), width: Theme.Layout.settingsSheetMinWidth) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                Text(source.displayName)
                    .font(Theme.Typography.bodyMD)
                    .lineLimit(1)
                    .truncationMode(.middle)
                SettingsLabelPicker(
                    selection: $label.selection,
                    risk: SourceLabelDraft.risk(of: source.id),
                    options: labelOptions
                )
                if let errorMessage {
                    Text(errorMessage)
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.error)
                }
            }
        } footer: {
            HStack(spacing: Theme.Spacing.gutterSM) {
                Spacer()
                SettingsOutlineButton(title: String(localized: "Cancel")) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                SettingsPrimaryButton(title: String(localized: "Save Label"), isEnabled: label.hasChanges) {
                    if let problem = label.saveError(for: source.id) {
                        errorMessage = problem
                    } else {
                        onSaved()
                        dismiss()
                    }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
    }
}
