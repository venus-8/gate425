import SwiftUI

struct FilterSearchField: View {
    @Binding var query: String
    let prompt: String

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            Image(systemName: "magnifyingglass")
                .accessibilityHidden(true)
            TextField(prompt, text: $query)
                .textFieldStyle(.plain)
                .foregroundStyle(Theme.Colors.onSurface)
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Clear search"))
            }
        }
        .font(Theme.Typography.bodySM)
        .foregroundStyle(Theme.Colors.onSurfaceVariant)
        .padding(.horizontal, Theme.Spacing.gutterSM)
        .padding(.vertical, Theme.Spacing.gutterXS)
        .background(Theme.Colors.surfaceContainerLowest)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        }
    }
}

/// Shared Settings chrome for Stitch screens 3–6: section headers and inset grouped cards.
enum SettingsChrome {
    static func sectionHeader(_ title: String) -> some View {
        Text(title.uppercased())
            .font(Theme.Typography.labelSM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .tracking(Theme.Layout.settingsSectionTracking)
    }

    static func sectionCaption(_ text: String) -> some View {
        Text(text)
            .font(Theme.Typography.bodySM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .monospacedDigit()
    }
}

/// Inset grouped card: `Theme.Colors.card` fill, outline-variant hairline, md radius.
struct SettingsGroupedCard<Content: View>: View {
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }
}

/// Compact outline control used for Check / Replace / Add / Copy in Settings.
struct SettingsOutlineButton: View {
    let title: String
    var systemImage: String? = nil
    var role: ButtonRole? = nil
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.Spacing.gutterXS) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                }
                Text(title)
                    .font(Theme.Typography.labelSM)
            }
            .foregroundStyle(role == .destructive ? Theme.Colors.error : Theme.Colors.onSurface)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXXS)
            .background(Theme.Colors.settingsActionFill)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
        }
        .buttonStyle(.plain)
    }
}

/// Primary filled action (Seal & Import).
struct SettingsPrimaryButton: View {
    let title: String
    var systemImage: String? = nil
    var isEnabled: Bool = true
    let action: () -> Void

    @Environment(\.isEnabled) private var isParentEnabled

    var body: some View {
        let enabled = isEnabled && isParentEnabled
        Button(action: action) {
            HStack(spacing: Theme.Spacing.gutterXS) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                }
                Text(title)
                    .font(Theme.Typography.labelSM)
            }
            .foregroundStyle(enabled ? Theme.Colors.onPrimary : Theme.Colors.onDisabledPrimary)
            .padding(.horizontal, Theme.Spacing.gutterMD)
            .padding(.vertical, Theme.Spacing.gutterXS)
            .background(enabled ? Theme.Colors.primary : Theme.Colors.disabledPrimary)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        }
        .buttonStyle(SettingsPrimaryButtonStyle())
        .disabled(!isEnabled)
    }
}

private struct SettingsPrimaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        // PlainButtonStyle also dims disabled controls, reducing the theme's text contrast.
        configuration.label
            .opacity(configuration.isPressed ? Theme.Opacity.pressedPrimary : 1)
            .contentShape(Rectangle())
    }
}

/// Hairline divider inside a grouped card.
struct SettingsCardDivider: View {
    var body: some View {
        Rectangle()
            .fill(Theme.Colors.outlineVariant)
            .frame(height: Theme.Layout.hairline)
    }
}
