import SwiftUI

/// Provider metadata shared by the Add Source flow and its type selector.
enum SettingsSourceKind: String, CaseIterable, Identifiable {
    case github
    case kubernetes
    case infisical
    case aws
    case kv

    var id: String { rawValue }

    /// The kind the add flow starts on for the selected filter; `nil` for "All" (the type chooser).
    init?(filter: SourceFilter) {
        switch filter {
        case .all: return nil
        case .github: self = .github
        case .kubernetes: self = .kubernetes
        case .infisical: self = .infisical
        case .aws: self = .aws
        case .kv: self = .kv
        }
    }

    var title: String {
        switch self {
        case .github: String(localized: "GitHub")
        case .kubernetes: String(localized: "Kubernetes")
        case .infisical: String(localized: "Infisical")
        case .aws: String(localized: "AWS")
        case .kv: String(localized: "KV")
        }
    }

    var shortTitle: String { title }

    var systemImage: String {
        switch self {
        case .github: "key"
        case .kubernetes: "shippingbox"
        case .infisical: "server.rack"
        case .aws: "cloud"
        case .kv: "curlybraces"
        }
    }
}

typealias AddSourceKind = SettingsSourceKind

struct SettingsSourceDescriptor: Identifiable {
    let id: UUID
    let kind: SettingsSourceKind
    let displayName: String
    var uid: String? = nil
}

struct SettingsSourceTypePill: View {
    let kind: SettingsSourceKind
    let title: String

    var body: some View {
        Text(title)
            .font(Theme.Typography.labelSM)
            .foregroundStyle(kind == .github ? Theme.Colors.onSecondaryContainer : Theme.Colors.onSurfaceVariant)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXXS)
            .background(kind == .github ? Theme.Colors.secondaryContainer : Theme.Colors.surfaceVariant, in: Capsule())
    }
}

struct SettingsSourceImportContext {
    let kind: Binding<SettingsSourceKind>
    let label: Binding<SettingsLabelSelection?>?
    let labelOptions: [SettingsLabelOption]
}

extension EnvironmentValues {
    @Entry var settingsSourceImportContext: SettingsSourceImportContext? = nil
}

struct SettingsSourceTypeSelector: View {
    @Binding var selection: SettingsSourceKind
    var isEnabled = true

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            SettingsChrome.sectionHeader(String(localized: "Source type"))
            HStack(spacing: Theme.Spacing.gutterXS) {
                ForEach(SettingsSourceKind.allCases) { kind in
                    tile(kind)
                }
            }
        }
        .disabled(!isEnabled)
    }

    private func tile(_ kind: SettingsSourceKind) -> some View {
        let selected = kind == selection
        return Button {
            selection = kind
        } label: {
            VStack(spacing: Theme.Spacing.gutterXS) {
                Image(systemName: kind.systemImage)
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .frame(width: Theme.Layout.settingsSourceTypeGlyphSide, height: Theme.Layout.settingsSourceTypeGlyphSide)
                    .accessibilityHidden(true)
                Text(kind.shortTitle)
                    .font(Theme.Typography.labelSM)
                    .lineLimit(1)
            }
            .foregroundStyle(selected ? Theme.Colors.primary : Theme.Colors.onSurfaceVariant)
            .frame(maxWidth: .infinity)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(
                selected ? Theme.Colors.surfaceContainerHigh : Theme.Colors.surfaceContainerLow,
                in: RoundedRectangle(cornerRadius: Theme.Radius.sm)
            )
            .overlay {
                RoundedRectangle(cornerRadius: Theme.Radius.sm)
                    .strokeBorder(
                        selected ? Theme.Colors.primary : Theme.Colors.outlineVariant,
                        lineWidth: Theme.Layout.hairline
                    )
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(kind.title))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}
