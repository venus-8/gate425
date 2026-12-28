import SwiftUI

struct SettingsLabelOption: Identifiable {
    let id: UUID
    let name: String
    let risk: SourceGroupRisk
    let sourceCount: Int

    init(id: UUID, name: String, risk: SourceGroupRisk, sourceCount: Int) {
        self.id = id
        self.name = name
        self.risk = risk
        self.sourceCount = sourceCount
    }

    init(_ group: SourceGroup) {
        self.init(id: group.id, name: group.label, risk: group.risk, sourceCount: group.sourceIDs.count)
    }
}

/// A selected label or a label badge in a Settings row.
struct SettingsLabelChip: View {
    let name: String
    var risk: SourceGroupRisk = .ordinary
    var onClear: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            Label(name, systemImage: "tag")
                .lineLimit(1)
            if let onClear {
                Button(action: onClear) {
                    Image(systemName: "xmark")
                }
                .buttonStyle(.plain)
                .help("Clear label")
                .accessibilityLabel(Text("Clear label"))
            }
        }
        .font(Theme.Typography.labelSM)
        .foregroundStyle(risk == .highRisk ? Theme.Colors.onWarningContainer : Theme.Colors.onSurfaceVariant)
        .padding(.horizontal, Theme.Spacing.gutterSM)
        .padding(.vertical, Theme.Spacing.gutterXXS)
        .background(risk == .highRisk ? Theme.Colors.warningContainer : Theme.Colors.surfaceContainer, in: Capsule())
        .overlay {
            Capsule()
                .strokeBorder(
                    risk == .highRisk ? Theme.Colors.warning : Theme.Colors.outlineVariant,
                    lineWidth: Theme.Layout.hairline
                )
        }
    }
}

enum SettingsLabelFormatting {
    static func sourceCount(_ count: Int) -> String {
        count == 1 ? String(localized: "1 source") : String(localized: "\(String(count)) sources")
    }

    static func deselectedCount(_ count: Int) -> String {
        count == 1
            ? String(localized: "1 source was deselected after changing risk.")
            : String(localized: "\(String(count)) sources were deselected after changing risk.")
    }
}

struct SettingsLabelRiskChange {
    private(set) var suspended: SettingsLabelSelection?
    private var suspendedRisk: SourceGroupRisk?

    mutating func selectionAfterChange(
        from previousRisk: SourceGroupRisk, to risk: SourceGroupRisk,
        selection: SettingsLabelSelection?, options: [SettingsLabelOption]
    ) -> SettingsLabelSelection? {
        if let selection {
            if case .existing(let id) = selection, options.contains(where: { $0.id == id && $0.risk == risk }) {
                return selection
            }
            suspended = selection
            suspendedRisk = previousRisk
            return nil
        }
        guard let suspended, suspendedRisk == risk else { return nil }
        clearSuspended()
        if case .existing(let id) = suspended, !options.contains(where: { $0.id == id && $0.risk == risk }) {
            return nil
        }
        return suspended
    }

    mutating func clearSuspended() {
        suspended = nil
        suspendedRisk = nil
    }
}

/// Selects a stored label or stages a name until the provider import succeeds.
struct SettingsLabelPicker: View {
    @Binding var selection: SettingsLabelSelection?
    let risk: SourceGroupRisk
    let options: [SettingsLabelOption]
    var canCreate = true

    @State private var showsPopover = false
    @State private var riskChange = SettingsLabelRiskChange()
    @State private var name = ""
    @State private var optionsHeight = Theme.Layout.settingsLabelOptionsMaxHeight
    @FocusState private var nameFocused: Bool

    var body: some View {
        VStack(alignment: .trailing, spacing: Theme.Spacing.gutterXS) {
            if let selectedName {
                SettingsLabelChip(name: selectedName, risk: risk) { choose(nil) }
            } else {
                addButton
            }
            if riskChange.suspended != nil {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    SettingsChrome.sectionCaption(String(localized: "Label removed for this risk level."))
                    Button("Clear Label") { choose(nil) }
                        .buttonStyle(.link)
                        .font(Theme.Typography.labelSM)
                }
            }
        }
        .onChange(of: risk) { oldRisk, newRisk in
            selection = riskChange.selectionAfterChange(from: oldRisk, to: newRisk, selection: selection, options: options)
        }
    }

    private var selectedName: String? {
        switch selection {
        case .existing(let id): options.first { $0.id == id }?.name
        case .draft(let name): name
        case nil: nil
        }
    }

    private var addButton: some View {
        Button {
            name = ""
            showsPopover = true
        } label: {
            Label("Add label…", systemImage: "tag")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.surfaceContainerLow, in: Capsule())
                .overlay {
                    Capsule()
                        .strokeBorder(
                            Theme.Colors.outline,
                            style: StrokeStyle(
                                lineWidth: Theme.Layout.hairline,
                                dash: [Theme.Layout.settingsLabelDashLength]
                            )
                        )
                }
        }
        .buttonStyle(.plain)
        .popover(isPresented: $showsPopover, arrowEdge: .bottom) {
            popover
        }
    }

    private var compatibleOptions: [SettingsLabelOption] {
        options.filter { $0.risk == risk }.sorted {
            $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    private var nameForCreation: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var exactMatch: SettingsLabelOption? {
        let key = SourceGroupConfiguration.labelKey(name)
        return options.first { SourceGroupConfiguration.labelKey($0.name) == key }
    }

    private var popover: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack(spacing: Theme.Spacing.gutterXS) {
                Image(systemName: "tag").accessibilityHidden(true)
                TextField("Type label name…", text: $name)
                    .textFieldStyle(.plain)
                    .focused($nameFocused)
                    .onSubmit(commitName)
            }
            .font(Theme.Typography.monoSM)
            .padding(Theme.Spacing.gutterSM)
            .background(Theme.Colors.card, in: RoundedRectangle(cornerRadius: Theme.Radius.sm))
            .overlay {
                RoundedRectangle(cornerRadius: Theme.Radius.sm)
                    .strokeBorder(
                        nameFocused ? Theme.Colors.primary : Theme.Colors.outlineVariant,
                        lineWidth: Theme.Layout.hairline
                    )
            }

            if let exactMatch, exactMatch.risk != risk {
                SettingsChrome.sectionCaption(String(localized: "A label with this name has a different risk level."))
            } else if canCreate, exactMatch == nil, !nameForCreation.isEmpty {
                Button(action: commitName) {
                    HStack(spacing: Theme.Spacing.gutterSM) {
                        Label("Create \(nameForCreation)", systemImage: "plus.circle")
                            .lineLimit(1)
                        Spacer(minLength: Theme.Spacing.gutterXS)
                        Text(risk == .highRisk ? "High-risk" : "Ordinary")
                            .foregroundStyle(
                                risk == .highRisk ? Theme.Colors.onWarningContainer : Theme.Colors.onSurfaceVariant
                            )
                    }
                    .font(Theme.Typography.labelSM)
                    .padding(Theme.Spacing.gutterSM)
                    .background(Theme.Colors.surfaceContainerHigh, in: RoundedRectangle(cornerRadius: Theme.Radius.sm))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            SettingsChrome.sectionHeader(String(localized: "Existing labels"))
                .padding(.top, Theme.Spacing.gutterXS)

            if compatibleOptions.isEmpty {
                SettingsChrome.sectionCaption(String(localized: "No compatible labels."))
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(compatibleOptions) { option in
                            optionButton(option)
                        }
                    }
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { optionsHeight = $0 }
                }
                .frame(height: min(optionsHeight, Theme.Layout.settingsLabelOptionsMaxHeight))
                .accessibilityLabel(Text("Compatible labels"))
            }
        }
        .padding(Theme.Spacing.gutterSM)
        .frame(width: Theme.Layout.settingsLabelPopoverWidth)
        .foregroundStyle(Theme.Colors.onSurface)
        .background(Theme.Colors.surfaceContainerLow)
        .onAppear { nameFocused = true }
        .onExitCommand { showsPopover = false }
    }

    private func optionButton(_ option: SettingsLabelOption) -> some View {
        Button {
            choose(.existing(option.id))
        } label: {
            HStack(spacing: Theme.Spacing.gutterSM) {
                Label(option.name, systemImage: "tag")
                    .font(Theme.Typography.monoSM)
                    .lineLimit(1)
                Spacer(minLength: Theme.Spacing.gutterXS)
                Text(SettingsLabelFormatting.sourceCount(option.sourceCount))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            .padding(.horizontal, Theme.Spacing.gutterXS)
            .padding(.vertical, Theme.Spacing.gutterXS)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func commitName() {
        guard !nameForCreation.isEmpty else { return }
        if let exactMatch {
            guard exactMatch.risk == risk else { return }
            choose(.existing(exactMatch.id))
        } else if canCreate {
            choose(.draft(nameForCreation))
        }
    }

    private func choose(_ label: SettingsLabelSelection?) {
        showsPopover = false
        riskChange.clearSuspended()
        selection = label
    }
}

struct SettingsRiskAndLabelRow: View {
    @Binding var isHighRisk: Bool
    @Environment(\.settingsSourceImportContext) private var context

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterSM) {
            Toggle(isOn: $isHighRisk) {
                Label("High-risk secret", systemImage: "exclamationmark.triangle")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onWarningContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.warningContainer, in: Capsule())
                    .overlay {
                        Capsule().strokeBorder(Theme.Colors.warning, lineWidth: Theme.Layout.hairline)
                    }
            }
            .toggleStyle(.checkbox)
            .accessibilityIdentifier(HighRiskAccessibility.field)

            Spacer(minLength: Theme.Spacing.gutterSM)

            if let context, context.kind.wrappedValue != .github, let label = context.label {
                SettingsLabelPicker(
                    selection: label,
                    risk: isHighRisk ? .highRisk : .ordinary,
                    options: context.labelOptions
                )
            }
        }
    }
}
