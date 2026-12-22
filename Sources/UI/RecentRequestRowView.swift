import SwiftUI

/// Shared recent-request row for gate (/ Stitch 2e /) and relay (/ Stitch 1r)
/// main windows. Callers supply already-formatted primary / detail strings; outcome uses
/// ``RecentRequestOutcomeBadge``. Whole row is tappable when `onSelect` is set (hover + chevron).
struct RecentRequestRowView: View {
    let time: Date
    let primaryLabel: String
    let detailLine: String
    let outcome: RelayCallOutcome?
    var providerGlyph: String? = nil
    var onSelect: (() -> Void)? = nil

    @State private var isHovered = false

    var body: some View {
        let content = HStack(spacing: Theme.Spacing.gutterMD) {
            HStack(spacing: Theme.Spacing.gutterSM) {
                Text(UIFormatting.clockTimeText(at: time))
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
                if let providerGlyph {
                    Image(systemName: providerGlyph)
                        .font(.system(size: Theme.Layout.statusGlyphPointSize))
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .accessibilityHidden(true)
                }
                Text(primaryLabel)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .lineLimit(1)
                Text(detailLine)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: Theme.Spacing.gutterXS) {
                if let outcome {
                    RecentRequestOutcomeBadge(outcome: outcome)
                }
                if onSelect != nil {
                    Image(systemName: "chevron.right")
                        .font(.system(size: Theme.Layout.grantRowChevronPointSize, weight: .regular))
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                }
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterXS)
        .background(isHovered && onSelect != nil ? Theme.Colors.surfaceContainer : Color.clear)
        .contentShape(Rectangle())
        .onHover { hovering in
            isHovered = hovering
        }

        if let onSelect {
            Button(action: onSelect) {
                content
            }
            .buttonStyle(.plain)
        } else {
            content
        }
    }
}

/// Outcome pill for a finished token op (Served / Denied / Gate unreachable / Error).
struct RecentRequestOutcomeBadge: View {
    let outcome: RelayCallOutcome

    var body: some View {
        let label = UIFormatting.relayOutcomeLabel(outcome)
        switch outcome {
        case .served:
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSuccessContainer)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.successContainer)
                .clipShape(Capsule())
        case .denied:
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onErrorContainer)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.errorContainer)
                .clipShape(Capsule())
        case .gateUnreachable:
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onWarningContainer)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.warningContainer)
                .clipShape(Capsule())
        case .error:
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.surfaceContainer)
                .clipShape(Capsule())
                .overlay(Capsule().stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
        }
    }
}
