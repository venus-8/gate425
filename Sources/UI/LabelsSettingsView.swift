import AppKit
import SwiftUI

struct LabelMemberLimitEdit {
    let store: SourceGroupSettingsStore
    private(set) var text: String
    private(set) var rejectedRange: ClosedRange<Int>?
    private var hasEdits = false

    init(store: SourceGroupSettingsStore) {
        self.store = store
        text = String(store.memberLimit)
    }

    mutating func updateText(_ value: String) {
        text = value
        hasEdits = true
        rejectedRange = nil
    }

    mutating func commit() {
        guard hasEdits else { return }
        let allowed = store.minimumMemberLimit...SourceGroupConfiguration.maximumMemberLimit
        if let number = Int(text), allowed.contains(number) {
            store.memberLimit = number
            if store.memberLimit != number {
                rejectedRange = store.minimumMemberLimit...SourceGroupConfiguration.maximumMemberLimit
            }
        } else {
            rejectedRange = allowed
        }
        hasEdits = false
        refresh()
    }

    mutating func refresh() {
        if !hasEdits { text = String(store.memberLimit) }
    }
}

struct LabelDraft {
    let original: SourceGroup?
    var name: String
    private(set) var risk: SourceGroupRisk
    var members: Set<UUID>
    private(set) var deselectedCount = 0
    private var membersByRisk: [SourceGroupRisk: Set<UUID>] = [:]
    let highRiskIDs: Set<UUID>
    let availableIDs: Set<UUID>

    init(group: SourceGroup?, rows: [SettingsSourceDescriptor], highRiskIDs: Set<UUID>) {
        original = group
        name = group?.label ?? ""
        risk = group?.risk ?? .ordinary
        members = group?.sourceIDs ?? []
        self.highRiskIDs = highRiskIDs
        availableIDs = Set(rows.filter { $0.kind != .github }.map(\.id))
    }

    func matchesRisk(_ id: UUID) -> Bool {
        highRiskIDs.contains(id) == (risk == .highRisk)
    }

    mutating func changeRisk(_ newRisk: SourceGroupRisk) {
        guard risk != newRisk else { return }
        let previousMembers = members
        membersByRisk[risk] = members.filter { availableIDs.contains($0) && matchesRisk($0) }
        risk = newRisk
        members = (membersByRisk[newRisk] ?? previousMembers).filter {
            availableIDs.contains($0) && matchesRisk($0)
        }
        deselectedCount = previousMembers.subtracting(members).count
    }
}

struct LabelsSettingsView: View {
    let appDelegate: Gate425AppDelegate
    var scrolls = true
    private let store = SourceGroupSettingsStore()
    @AppStorage(SettingsTab.storageKey) private var selectedTab = SettingsTab.sources.rawValue
    @State private var enabled = SourceGroupSettingsStore().enabled
    @State private var limitEdit = LabelMemberLimitEdit(store: SourceGroupSettingsStore())
    @FocusState private var limitFocused: Bool
    @State private var windowID: ObjectIdentifier?
    @State private var groups: [SourceGroup] = []
    @State private var rows: [SettingsSourceDescriptor] = []
    @State private var highRiskIDs: Set<UUID> = []
    @State private var editor: LabelEditorRequest?
    @State private var removing: SourceGroup?
    @State private var error: String?

    var body: some View {
        Group {
            if scrolls { ScrollView { content } } else { content }
        }
        .background(Theme.Colors.surface)
        .background(WindowReader { window in
            let id = window.map(ObjectIdentifier.init)
            Task { @MainActor in windowID = id }
        })
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { note in
            guard let window = note.object as? NSWindow, ObjectIdentifier(window) == windowID else { return }
            commitLimit()
        }
        .onChange(of: selectedTab) { _, tab in
            if tab != SettingsTab.labels.rawValue { commitLimit() }
        }
        .onDisappear(perform: commitLimit)
        .task(id: selectedTab) {
            guard selectedTab == SettingsTab.labels.rawValue else { return }
            highRiskIDs = await appDelegate.broker.highRiskSourceIDs()
            rows = (appDelegate.kubernetesClusters().map { SettingsSourceDescriptor(id: $0.id, kind: .kubernetes, displayName: $0.displayName) }
                + appDelegate.infisicalIdentities().map { SettingsSourceDescriptor(id: $0.id, kind: .infisical, displayName: $0.displayName) }
                + appDelegate.r2Profiles().map { SettingsSourceDescriptor(id: $0.id, kind: .aws, displayName: $0.displayName) }
                + appDelegate.kvSources().map { SettingsSourceDescriptor(id: $0.id, kind: .kv, displayName: $0.name) })
                .sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
            refresh()
        }
        .sheet(item: $editor, onDismiss: refresh) { request in
            LabelEditor(group: request.group, rows: rows, highRiskIDs: highRiskIDs, store: store)
        }
        .alert("Remove Label?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            Button("Cancel", role: .cancel) { removing = nil }
            Button("Remove", role: .destructive) {
                if let group = removing {
                    do { try store.remove(id: group.id); refresh() } catch { self.error = error.localizedDescription }
                }
                removing = nil
            }
        } message: { Text("Sources stay in Gate425 when the label is removed.") }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                SettingsChrome.sectionHeader(String(localized: "Source Group Grants"))
                SettingsGroupedCard {
                    HStack(spacing: Theme.Spacing.gutterMD) {
                        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                            Text("Enable source group grants")
                                .font(Theme.Typography.labelLG)
                                .accessibilityHidden(true)
                            SettingsChrome.sectionCaption(String(localized: "Allow agents to request all sources sharing a label in one approval."))
                        }
                        Spacer(minLength: Theme.Spacing.gutterSM)
                        Toggle("Enable source group grants", isOn: Binding(get: { enabled }, set: {
                            store.enabled = $0
                            enabled = store.enabled
                        }))
                        .toggleStyle(.checkbox)
                        .labelsHidden()
                        .accessibilityLabel("Enable source group grants")
                    }.padding(Theme.Spacing.gutterLG)
                    SettingsCardDivider()
                    HStack {
                        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                            Text("Maximum group members").font(Theme.Typography.labelLG)
                            SettingsChrome.sectionCaption(String(localized: "Groups cannot mix ordinary and high-risk sources."))
                            if let range = limitEdit.rejectedRange {
                                SettingsChrome.sectionCaption(String(localized: "Enter a whole number from \(String(range.lowerBound)) to \(String(range.upperBound))."))
                            }
                        }
                        Spacer()
                        TextField("Maximum group members", text: Binding(
                            get: { limitEdit.text }, set: { limitEdit.updateText($0) }
                        ))
                            .textFieldStyle(.plain)
                            .font(Theme.Typography.monoSM)
                            .monospacedDigit()
                            .labelsHidden()
                            .focused($limitFocused)
                            .frame(width: Theme.Layout.settingsTTLFieldWidth)
                            .padding(.horizontal, Theme.Spacing.gutterSM)
                            .padding(.vertical, Theme.Spacing.gutterXS)
                            .background(Theme.Colors.surfaceContainerLow, in: RoundedRectangle(cornerRadius: Theme.Radius.sm))
                            .overlay {
                                RoundedRectangle(cornerRadius: Theme.Radius.sm)
                                    .strokeBorder(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                            }
                            .accessibilityIdentifier("source-group-member-limit")
                            .onSubmit(commitLimit)
                            .onChange(of: limitFocused) { _, focused in if !focused { commitLimit() } }
                    }.padding(Theme.Spacing.gutterLG)
                    if store.minimumMemberLimit > 1 {
                        SettingsChrome.sectionCaption(String(localized: "The largest label has \(String(store.minimumMemberLimit)) sources, so the limit cannot go lower."))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding([.horizontal, .bottom], Theme.Spacing.gutterLG)
                    }
                }
            }
            HStack {
                SettingsChrome.sectionHeader(String(localized: "Labels (\(String(groups.count)))"))
                Spacer()
                SettingsPrimaryButton(title: String(localized: "New Label…"), systemImage: "plus") { editor = LabelEditorRequest(group: nil) }
            }
            if !enabled {
                SettingsChrome.sectionCaption(String(localized: "Source group grants are off. Agents ask for each source separately."))
            }
            if groups.isEmpty {
                Text("No labels yet. Create a label to group sources.")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            } else {
                SettingsGroupedCard {
                    ForEach(Array(groups.enumerated()), id: \.element.id) { index, group in
                        if index > 0 { SettingsCardDivider() }
                        groupRow(group)
                    }
                }
            }
            if let error { Text(error).foregroundStyle(Theme.Colors.error) }
        }.padding(Theme.Spacing.gutterXL)
    }

    private func groupRow(_ group: SourceGroup) -> some View {
        let issues = SourceGroupConfiguration.eligibilityIssues(
            for: group, memberLimit: store.memberLimit, highRiskSourceIDs: highRiskIDs
        )
        return VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack(spacing: Theme.Spacing.gutterSM) {
                CopyableText(group.label, font: Theme.Typography.labelLG, help: LocalizedStringKey("Click to copy name"))
                SettingsRiskPill(risk: group.risk)
                SettingsChrome.sectionCaption(SettingsLabelFormatting.sourceCount(group.sourceIDs.count))
                Spacer()
                SettingsOutlineButton(title: String(localized: "Edit")) { editor = LabelEditorRequest(group: group) }
                SettingsOutlineButton(title: String(localized: "Remove"), role: .destructive) { removing = group }
            }
            ForEach(Array(issues.enumerated()), id: \.offset) { _, issue in
                Text(eligibilityMessage(issue))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.error)
            }
        }
        .padding(Theme.Spacing.gutterLG)
    }

    private func eligibilityMessage(_ issue: SourceGroupConfiguration.EligibilityIssue) -> String {
        switch issue {
        case .invalidConfiguration:
            String(localized: "Not offered: the label configuration is invalid.")
        case .memberLimitExceeded(let limit):
            String(localized: "Not offered: the label exceeds the \(String(limit))-source limit.")
        case .sourceRiskChanged:
            String(localized: "Not offered: a source changed risk.")
        }
    }

    private func refresh() {
        groups = store.groups
        enabled = store.enabled
        limitEdit.refresh()
    }
    private func commitLimit() { limitEdit.commit() }
}

private struct LabelEditorRequest: Identifiable {
    let id = UUID()
    let group: SourceGroup?
}

struct LabelEditor: View {
    let rows: [SettingsSourceDescriptor]
    let store: SourceGroupSettingsStore
    let scrolls: Bool
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focusedRisk: SourceGroupRisk?
    @State private var draft: LabelDraft
    @State private var error: String?

    init(group: SourceGroup?, rows: [SettingsSourceDescriptor], highRiskIDs: Set<UUID>, store: SourceGroupSettingsStore, scrolls: Bool = true) {
        self.rows = rows.filter { $0.kind != .github }
        self.store = store
        self.scrolls = scrolls
        _draft = State(initialValue: LabelDraft(group: group, rows: rows, highRiskIDs: highRiskIDs))
    }

    private var visibleRows: [SettingsSourceDescriptor] {
        rows.filter { draft.matchesRisk($0.id) || draft.members.contains($0.id) }
    }
    private var missing: [UUID] {
        draft.members.subtracting(Set(rows.map(\.id))).sorted { $0.uuidString < $1.uuidString }
    }

    var body: some View {
        SettingsSheetScaffold(title: draft.original == nil ? String(localized: "New Label") : String(localized: "Edit Label"), scrolls: scrolls) {
            SettingsRiskPill(risk: draft.risk)
        } content: {
            fields
        } footer: {
            HStack {
                Spacer()
                SettingsOutlineButton(title: String(localized: "Cancel")) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                SettingsPrimaryButton(title: String(localized: "Save Label"), action: save)
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    private var fields: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            SettingsFormField(String(localized: "Label name")) {
                TextField("Label name", text: $draft.name)
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(Theme.Typography.bodyMD)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                Text("Risk level").font(Theme.Typography.labelLG)
                riskControl
            }
            SettingsChrome.sectionCaption(draft.risk == .ordinary ? String(localized: "Only ordinary sources can join an ordinary label.") : String(localized: "Only high-risk sources can join a high-risk label."))
            if draft.deselectedCount > 0 {
                Text(SettingsLabelFormatting.deselectedCount(draft.deselectedCount))
                    .font(Theme.Typography.bodySM).foregroundStyle(Theme.Colors.onWarningContainer)
            }
            HStack {
                SettingsChrome.sectionHeader(String(localized: "Sources (\(String(visibleRows.count + missing.count)))"))
                Spacer()
                SettingsChrome.sectionCaption(String(localized: "\(String(draft.members.count)) selected"))
            }
            if visibleRows.isEmpty && missing.isEmpty {
                SettingsChrome.sectionCaption(String(localized: "No sources match this risk level."))
            } else {
                sourceChoices
            }
            SettingsChrome.sectionCaption(String(localized: "GitHub sources cannot be added to labels."))
            if let error { Text(error).foregroundStyle(Theme.Colors.error) }
        }
    }

    private var riskControl: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            riskSegment(.ordinary, title: String(localized: "Ordinary"))
            riskSegment(.highRisk, title: String(localized: "High-risk"))
        }
        .padding(Theme.Spacing.gutterXXS)
        .background(Theme.Colors.surfaceContainerHigh, in: RoundedRectangle(cornerRadius: Theme.Radius.sm))
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Risk level")
        .onMoveCommand { direction in
            switch direction {
            case .left: selectRisk(.ordinary)
            case .right: selectRisk(.highRisk)
            default: break
            }
        }
    }

    private func riskSegment(_ risk: SourceGroupRisk, title: String) -> some View {
        let selected = risk == draft.risk
        return Button { selectRisk(risk) } label: {
            Text(title)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(selected ? Theme.Colors.onPrimary : Theme.Colors.onSurface)
                .padding(.vertical, Theme.Spacing.gutterXS)
                .frame(maxWidth: .infinity)
                .background(selected ? Theme.Colors.primary : .clear, in: RoundedRectangle(cornerRadius: Theme.Radius.sm))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .focused($focusedRisk, equals: risk)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func selectRisk(_ risk: SourceGroupRisk) {
        draft.changeRisk(risk)
        focusedRisk = risk
    }

    private var sourceChoices: some View {
        let available = visibleRows
        return SettingsGroupedCard {
            ForEach(Array(available.enumerated()), id: \.element.id) { index, source in
                if index > 0 { SettingsCardDivider() }
                HStack(spacing: Theme.Spacing.gutterSM) {
                    Toggle(isOn: Binding(get: { draft.members.contains(source.id) }, set: { selected in
                        if selected && draft.matchesRisk(source.id) { draft.members.insert(source.id) }
                        else { draft.members.remove(source.id) }
                    })) {
                        VStack(alignment: .leading) {
                            Text(source.displayName).font(Theme.Typography.bodyMD)
                            if !draft.matchesRisk(source.id) {
                                Text("Risk changed; this label is not offered.")
                                    .font(Theme.Typography.bodySM)
                                    .foregroundStyle(Theme.Colors.error)
                            }
                        }
                    }
                    .toggleStyle(.checkbox)
                    Spacer(minLength: Theme.Spacing.gutterSM)
                    SettingsSourceTypePill(kind: source.kind, title: source.kind.shortTitle)
                }.padding(Theme.Spacing.gutterMD)
            }
            ForEach(Array(missing.enumerated()), id: \.element) { index, id in
                if !available.isEmpty || index > 0 { SettingsCardDivider() }
                Toggle(isOn: Binding(get: { draft.members.contains(id) }, set: { if !$0 { draft.members.remove(id) } })) {
                    Text("Unavailable source: \(id.uuidString)").font(Theme.Typography.bodyMD)
                }
                .toggleStyle(.checkbox)
                .padding(Theme.Spacing.gutterMD)
            }
        }
    }

    private func save() {
        do {
            if let original = draft.original {
                try store.update(id: original.id, name: draft.name, risk: draft.risk, memberIDs: draft.members, expected: original)
            } else {
                try store.create(name: draft.name, risk: draft.risk, memberIDs: draft.members)
            }
            dismiss()
        } catch { self.error = error.localizedDescription }
    }
}
